"""Pin the public lab model without fetching weights or executing model code."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from urllib.request import Request, urlopen

MODEL = 'Qwen/Qwen2.5-0.5B-Instruct'
ENV_S_MODEL = 'Qwen/Qwen2.5-VL-3B-Instruct'
HUB = 'https://huggingface.co'
SMALL_LIMIT = 12 * 1024**2
REQUIRED = frozenset({'config.json', 'generation_config.json', 'tokenizer.json',
    'tokenizer_config.json', 'vocab.json', 'merges.txt', 'model.safetensors', 'LICENSE'})
ENV_S_REQUIRED = (REQUIRED - {'model.safetensors'}) | {'chat_template.json', 'preprocessor_config.json',
    'model.safetensors.index.json', 'model-00001-of-00002.safetensors', 'model-00002-of-00002.safetensors'}
PROFILES = {MODEL: (REQUIRED, 'Qwen2ForCausalLM', 'qwen2'),
            ENV_S_MODEL: (ENV_S_REQUIRED, 'Qwen2_5_VLForConditionalGeneration', 'qwen2_5_vl')}


def _get(url, limit):
    with urlopen(Request(url, headers={'User-Agent': 'byul-sglang-lab-model-lock/1'}),
                 timeout=25) as response:
        if not response.url.startswith('https://'):
            raise ValueError('MODEL_METADATA_INSECURE_REDIRECT')
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('MODEL_METADATA_SIZE_BOUND')
    return raw


def lock(metadata, fetch):
    """Verify small Git blobs; retain the Hub's expected LFS weight digest."""
    if (type(metadata) is not dict or metadata.get('id') not in PROFILES
            or metadata.get('private') is not False or metadata.get('gated') is not False
            or type(metadata.get('sha')) is not str
            or re.fullmatch('[0-9a-f]{40}', metadata['sha']) is None
            or type(metadata.get('siblings')) is not list
            or not 1 <= len(metadata['siblings']) <= 64):
        raise ValueError('LAB_MODEL_METADATA_UNVERIFIED')
    required, architecture, model_type = PROFILES[metadata['id']]
    files, seen, configs = [], set(), {}
    for row in metadata['siblings']:
        name = row.get('rfilename') if type(row) is dict else None
        if (type(name) is not str or name in seen or '\\' in name
                or PurePosixPath(name).is_absolute() or '..' in name.split('/')
                or name not in required | {'.gitattributes', 'README.md'}):
            raise ValueError('LAB_MODEL_FILE_UNAPPROVED')
        seen.add(name)
        size = row.get('size')
        if type(size) is not int or not 0 < size <= 8 * 1024**3:
            raise ValueError('LAB_MODEL_FILE_SIZE_UNVERIFIED')
        if name.endswith('.safetensors'):
            digest = row.get('lfs', {}).get('sha256')
            if type(digest) is not str or re.fullmatch('[0-9a-f]{64}', digest) is None:
                raise ValueError('LAB_MODEL_WEIGHT_DIGEST_UNVERIFIED')
            origin, fetched = 'PUBLIC_HUB_LFS_METADATA', False
        else:
            if size > SMALL_LIMIT:
                raise ValueError('LAB_MODEL_SMALL_FILE_SIZE_BOUND')
            raw = fetch(name, metadata['sha'])
            oid = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
            if len(raw) != size or oid != row.get('blobId'):
                raise ValueError('LAB_MODEL_GIT_BLOB_MISMATCH')
            digest = hashlib.sha256(raw).hexdigest()
            origin, fetched = 'PUBLIC_FILE_BYTES_AT_PINNED_REVISION', True
            if name in {'config.json', 'tokenizer_config.json', 'model.safetensors.index.json'}:
                configs[name] = json.loads(raw)
        files.append({'path': name, 'bytes': size, 'sha256': digest,
                      'digest_origin': origin, 'bytes_fetched_for_lock': fetched})
    if not required <= seen:
        raise ValueError('LAB_MODEL_REQUIRED_FILE_MISSING')
    if 'model.safetensors.index.json' in configs:
        index = configs['model.safetensors.index.json']
        mapping = index.get('weight_map') if type(index) is dict else None
        weights = {name for name in seen if name.endswith('.safetensors')}
        if type(mapping) is not dict or not mapping or set(mapping.values()) != weights:
            raise ValueError('LAB_MODEL_SHARD_INDEX_MISMATCH')
    config, tokenizer = configs['config.json'], configs['tokenizer_config.json']
    if (type(config) is not dict or type(tokenizer) is not dict
            or config.get('architectures') != [architecture]
            or config.get('model_type') != model_type
            or config.get('auto_map') or tokenizer.get('auto_map')):
        raise ValueError('LAB_MODEL_REMOTE_CODE_OR_ARCHITECTURE_UNAPPROVED')
    return {'schema': 'guard-sglang-public-lab-model-lock/1', 'model_id': metadata['id'],
            'revision': metadata['sha'], 'architecture': architecture,
            'trust_remote_code': False, 'policy_origin': 'EXAMPLE',
            'files': sorted(files, key=lambda row: row['path']),
            'total_bytes': sum(row['bytes'] for row in files),
            'weight_bytes_downloaded': False, 'engine_started': False,
            'installed_snapshot_verified': False, 'gpu_execution': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--model', choices=sorted(PROFILES), default=ENV_S_MODEL)
    args = parser.parse_args(argv)
    if args.out.exists():
        raise FileExistsError(args.out)
    metadata = json.loads(_get(HUB + '/api/models/' + args.model + '?blobs=true', 1024**2))
    result = lock(metadata, lambda name, revision: _get(
        HUB + '/' + args.model + '/resolve/' + revision + '/' + name, SMALL_LIMIT))
    result['observed_at'] = datetime.now(timezone.utc).isoformat()
    result['reader_source_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    with args.out.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'out': str(args.out), 'model_id': args.model, 'revision': result['revision'],
                      'total_bytes': result['total_bytes'], 'weight_bytes_downloaded': False,
                      'gpu_execution': False}))


if __name__ == '__main__':
    main()
