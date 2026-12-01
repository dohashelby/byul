"""Lock official public image metadata without downloading layers or starting an engine."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

REGISTRY = 'https://registry-1.docker.io/v2/lmsysorg/sglang'
AUTH = 'https://auth.docker.io/token?'
ACCEPT = ', '.join(('application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
    'application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json'))
_DIGEST = re.compile(r'sha256:[0-9a-f]{64}')


class _Redirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != 'https':
            raise ValueError('IMAGE_METADATA_INSECURE_REDIRECT')
        result = super().redirect_request(req, fp, code, msg, headers, newurl)
        if result is not None and urlsplit(req.full_url).netloc != urlsplit(newurl).netloc:
            result.remove_header('Authorization')
        return result


def _get(url, *, token=None, digest=None):
    headers = {'Accept': ACCEPT, 'User-Agent': 'byul-sglang-image-metadata/1'}
    if token is not None:
        headers['Authorization'] = 'Bearer ' + token
    with build_opener(_Redirect()).open(Request(url, headers=headers), timeout=20) as stream:
        raw = stream.read(4 * 1024**2 + 1)
        declared = stream.headers.get('Docker-Content-Digest')
    if len(raw) > 4 * 1024**2:
        raise ValueError('IMAGE_METADATA_SIZE_BOUND')
    actual = 'sha256:' + hashlib.sha256(raw).hexdigest()
    if digest is not None and actual != digest or declared is not None and declared != actual:
        raise ValueError('IMAGE_METADATA_DIGEST_MISMATCH')
    document = json.loads(raw)
    if type(document) is not dict:
        raise ValueError('IMAGE_METADATA_SHAPE_INVALID')
    return document, actual


def _descriptor(value):
    if (type(value) is not dict or type(value.get('digest')) is not str or not _DIGEST.fullmatch(value['digest'])
            or type(value.get('size')) is not int or not 0 < value['size'] <= 100 * 1024**3):
        raise ValueError('IMAGE_METADATA_DESCRIPTOR_INVALID')
    return value['digest']


def resolve(tag, version):
    if tag != 'lmsysorg/sglang:v' + version or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None:
        raise ValueError('SGLANG_IMAGE_TAG_INVALID')
    # Anonymous public pull scope only; never persist or print the bearer token.
    auth, _ = _get(AUTH + urlencode({'service': 'registry.docker.io', 'scope': 'repository:lmsysorg/sglang:pull'}))
    token = auth.get('token')
    if type(token) is not str or not 1 <= len(token) <= 16384:
        raise ValueError('IMAGE_METADATA_PUBLIC_AUTH_UNAVAILABLE')
    document, index_digest = _get(REGISTRY + '/manifests/v' + version, token=token)
    manifest_digest = index_digest
    if 'manifests' in document:
        if type(document['manifests']) is not list or len(document['manifests']) > 128:
            raise ValueError('IMAGE_METADATA_INDEX_INVALID')
        selected = [row for row in document['manifests'] if type(row) is dict
                    and type(row.get('platform')) is dict and row['platform'].get('os') == 'linux'
                    and row.get('platform', {}).get('architecture') == 'amd64'
                    and not row.get('platform', {}).get('variant')]
        if len(selected) != 1:
            raise ValueError('IMAGE_METADATA_PLATFORM_MISSING_OR_AMBIGUOUS')
        manifest_digest = _descriptor(selected[0])
        document, _ = _get(REGISTRY + '/manifests/' + manifest_digest, token=token, digest=manifest_digest)
    if document.get('schemaVersion') != 2 or type(document.get('layers')) is not list or len(document['layers']) > 256:
        raise ValueError('IMAGE_METADATA_MANIFEST_INVALID')
    config_digest = _descriptor(document.get('config'))
    config, _ = _get(REGISTRY + '/blobs/' + config_digest, token=token, digest=config_digest)
    if (config.get('os'), config.get('architecture')) != ('linux', 'amd64'):
        raise ValueError('IMAGE_METADATA_PLATFORM_UNVERIFIED')
    for layer in document['layers']:
        _descriptor(layer)
    settings = config.get('config')
    labels = settings.get('Labels') if type(settings) is dict else None
    commit = labels.get('org.opencontainers.image.revision') if type(labels) is dict else None
    return {'version': version, 'tag': tag, 'index_digest': index_digest, 'manifest_digest': manifest_digest,
            'pinned_image': 'lmsysorg/sglang@' + manifest_digest, 'config_digest': config_digest,
            'platform': 'linux/amd64', 'compressed_layer_bytes': sum(row['size'] for row in document['layers']),
            'layer_count': len(document['layers']),
            'source_commit_label_claim': commit if type(commit) is str and re.fullmatch('[0-9a-f]{40}', commit) else None,
            'installed_source_verified': False, 'runtime_qualified': False, 'gpu_execution': False}


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec', type=Path, default=Path(__file__).resolve().parents[1] / 'examples/sglang-aws/campaign.json')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        raise SystemExit('SGLANG_IMAGE_LOCK_OUTPUT_EXISTS')
    spec = json.loads(args.spec.read_bytes())
    if spec.get('engine') != 'sglang' or set(spec.get('releases', {})) != {'baseline', 'candidate'}:
        raise ValueError('SGLANG_IMAGE_LOCK_SPEC_INVALID')

    def collect(side):
        row = spec['releases'][side]
        try:
            return side, {'status': 'RESOLVED', **resolve(row['image_tag'], row['version'])}
        except HTTPError as exc:
            return side, {'status': 'UNRESOLVED', 'version': row['version'], 'error_code': 'REGISTRY_HTTP_' + str(exc.code)}
        except (OSError, URLError, ValueError, KeyError, TypeError):
            return side, {'status': 'UNRESOLVED', 'version': row['version'], 'error_code': 'REGISTRY_METADATA_UNVERIFIED'}

    with ThreadPoolExecutor(max_workers=2) as pool:
        releases = dict(pool.map(collect, ('baseline', 'candidate')))
    result = {'schema': 'guard-sglang-public-image-lock/1', 'registry': REGISTRY,
              'observed_at': datetime.now(timezone.utc).isoformat(),
              'reader_source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'spec_sha256': hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
              'releases': releases, 'image_layers_downloaded': False, 'engine_started': False, 'gpu_execution': False}
    with args.out.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'out': str(args.out), 'status': {side: row['status'] for side, row in releases.items()},
                      'engine_started': False, 'gpu_execution': False}))


if __name__ == '__main__':
    main()
