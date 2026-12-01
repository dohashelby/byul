"""Public metadata shape/integrity contracts without network, layers or engines."""
import hashlib
import io
import json
from unittest.mock import patch

import pytest

from tools import sglang_images as images


def fixture(monkeypatch, damage=None):
    digest = 'sha256:' + 'a' * 64
    config = 'sha256:' + 'b' * 64
    calls = []

    def get(url, **kwargs):
        calls.append((url, kwargs))
        if url.startswith(images.AUTH):
            return {'token': 'EXAMPLE-public-bearer-private-to-reader'}, 'sha256:' + 'c' * 64
        if '/blobs/' in url:
            assert kwargs['digest'] == config
            return {'os': 'windows' if damage == 'platform' else 'linux', 'architecture': 'amd64', 'config': None}, config
        if url.endswith('/v0.5.23'):
            rows = [{'digest': digest, 'size': 500, 'platform': {'os': 'linux', 'architecture': 'amd64'}}]
            if damage == 'ambiguous':
                rows *= 2
            if damage == 'null-platform':
                rows[0]['platform'] = None
            return {'schemaVersion': 2, 'manifests': rows}, 'sha256:' + 'd' * 64
        assert kwargs['digest'] == digest
        return {'schemaVersion': 2, 'config': {'digest': config, 'size': 200},
                'layers': [{'digest': 'sha256:' + 'e' * 64, 'size': 1000}]}, digest

    monkeypatch.setattr(images, '_get', get)
    return calls


def test_tag_resolves_to_exact_amd64_manifest_without_layer_requests(monkeypatch):
    calls = fixture(monkeypatch)
    result = images.resolve('lmsysorg/sglang:v0.5.23', '0.5.23')
    assert result['pinned_image'] == 'lmsysorg/sglang@sha256:' + 'a' * 64
    assert result['compressed_layer_bytes'] == 1000 and result['layer_count'] == 1
    assert result['source_commit_label_claim'] is None
    assert result['runtime_qualified'] is result['gpu_execution'] is result['installed_source_verified'] is False
    assert len(calls) == 4 and 'EXAMPLE-public-bearer' not in repr(result)


@pytest.mark.parametrize('damage', ['ambiguous', 'null-platform', 'platform'])
def test_ambiguous_or_incorrect_platform_has_no_resolution(monkeypatch, damage):
    fixture(monkeypatch, damage)
    with pytest.raises(ValueError, match='IMAGE_METADATA_PLATFORM'):
        images.resolve('lmsysorg/sglang:v0.5.23', '0.5.23')


@pytest.mark.parametrize('tag,version', [('lmsysorg/sglang:latest', '0.5.23'),
    ('other/sglang:v0.5.23', '0.5.23'), ('lmsysorg/sglang:vfuture', 'future')])
def test_only_exact_scoped_official_tags_are_queried(monkeypatch, tag, version):
    monkeypatch.setattr(images, '_get', lambda *a, **k: pytest.fail('invalid tag reached network'))
    with pytest.raises(ValueError, match='SGLANG_IMAGE_TAG_INVALID'):
        images.resolve(tag, version)


@pytest.mark.parametrize('damage', ['declared-hash', 'expected-hash', 'oversize', 'non-object'])
def test_metadata_bytes_are_bounded_and_both_digests_checked(damage):
    raw = json.dumps([] if damage == 'non-object' else {'schemaVersion': 2}).encode()
    if damage == 'oversize':
        raw = b'x' * (4 * 1024**2 + 1)
    digest = 'sha256:' + hashlib.sha256(raw).hexdigest()

    class Response(io.BytesIO):
        headers = {'Docker-Content-Digest': 'sha256:' + '0' * 64 if damage == 'declared-hash' else digest}

    with patch.object(images, 'build_opener') as opener:
        opener.return_value.open.return_value = Response(raw)
        with pytest.raises(ValueError, match='IMAGE_METADATA_'):
            images._get('https://registry-1.docker.io/v2/lmsysorg/sglang/manifests/fixture',
                        digest='sha256:' + '0' * 64 if damage == 'expected-hash' else digest)
