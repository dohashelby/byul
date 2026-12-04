"""A public metadata lock cannot execute code or substitute fetched weight bytes."""
from copy import deepcopy
import hashlib
import json

import pytest

from tools import sglang_model_lock as model


def fixture():
    data = {name: b'public fixture' for name in model.REQUIRED - {'model.safetensors'}}
    data['config.json'] = json.dumps({'architectures': ['Qwen2ForCausalLM'], 'model_type': 'qwen2'}).encode()
    data['tokenizer_config.json'] = b'{}'
    siblings = [{'rfilename': name, 'size': len(raw), 'blobId': hashlib.sha1(
        b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()} for name, raw in data.items()]
    siblings.append({'rfilename': 'model.safetensors', 'size': 988097824,
                     'lfs': {'sha256': 'a' * 64}})
    return {'id': model.MODEL, 'sha': 'b' * 40, 'private': False, 'gated': False,
            'siblings': siblings}, data


def test_lock_never_fetches_weights_and_binds_small_file_bytes():
    metadata, data = fixture()
    calls = []
    def fetch(name, revision):
        calls.append((name, revision))
        return data[name]
    result = model.lock(metadata, fetch)
    assert all(name != 'model.safetensors' and revision == 'b' * 40 for name, revision in calls)
    assert result['trust_remote_code'] is False
    assert result['installed_snapshot_verified'] is False
    assert result['weight_bytes_downloaded'] is False
    assert result['gpu_execution'] is False


@pytest.mark.parametrize('change', ['traversal', 'code', 'duplicate', 'missing', 'weight-digest', 'gated'])
def test_unapproved_repository_contents_cannot_become_a_model_lock(change):
    metadata, data = fixture()
    if change == 'traversal': metadata['siblings'][0]['rfilename'] = '../escape'
    if change == 'code': metadata['siblings'][0]['rfilename'] = 'modeling_qwen.py'
    if change == 'duplicate': metadata['siblings'].append(deepcopy(metadata['siblings'][0]))
    if change == 'missing': metadata['siblings'].pop(0)
    if change == 'weight-digest': metadata['siblings'][-1]['lfs']['sha256'] = 'not-a-sha'
    if change == 'gated': metadata['gated'] = 'manual'
    with pytest.raises(ValueError): model.lock(metadata, lambda name, _: data[name])


def test_changed_small_file_is_not_accepted_under_original_hub_blob_identity():
    metadata, data = fixture()
    with pytest.raises(ValueError, match='LAB_MODEL_GIT_BLOB_MISMATCH'):
        model.lock(metadata, lambda name, _: data[name] + b'changed')


@pytest.mark.parametrize('bad_index', [False, True])
def test_environment_s_model_has_two_pinned_shards_and_no_remote_code(bad_index):
    required = model.ENV_S_REQUIRED
    weights = sorted(name for name in required if name.endswith('.safetensors'))
    data = {name: b'public fixture' for name in required if name not in weights}
    data['config.json'] = json.dumps({'architectures': ['Qwen2_5_VLForConditionalGeneration'],
                                     'model_type': 'qwen2_5_vl'}).encode()
    data['tokenizer_config.json'] = b'{}'
    data['model.safetensors.index.json'] = json.dumps({'weight_map': {
        'first': weights[0], 'second': '../unapproved' if bad_index else weights[1]}}).encode()
    metadata = {'id': model.ENV_S_MODEL, 'sha': 'c' * 40, 'private': False, 'gated': False,
        'siblings': [{'rfilename': name, 'size': len(raw), 'blobId': hashlib.sha1(
            b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()} for name, raw in data.items()]
        + [{'rfilename': name, 'size': 3982649232, 'lfs': {'sha256': 'd'*64}} for name in weights]}
    fetch = lambda name, _: data[name]
    if bad_index:
        with pytest.raises(ValueError, match='LAB_MODEL_SHARD_INDEX_MISMATCH'):
            model.lock(metadata, fetch)
    else:
        result = model.lock(metadata, fetch)
        assert result['model_id'] == model.ENV_S_MODEL
        assert len([f for f in result['files'] if not f['bytes_fetched_for_lock']]) == 2
        assert result['trust_remote_code'] is False
