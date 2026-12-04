"""Real closed HTTP validator with EXAMPLE transport, no live engine."""
import json

import pytest

from guard.adapters import sglang_log_integrity_control as control
from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_log_integrity_sensor import KEY_FILE, fingerprint
from guard.adapters.sglang_request_identity_sensor import decode_key
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_candidate_log import KubernetesCandidateLogHTTP, CASES
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP
from tests.test_sglang_graph_capture import inputs


def world(tmp_path, monkeypatch, version):
    env, target, _, fallback, calls = inputs(tmp_path, version, bootstrap_mode=True)
    _, private, prepared = candidate_session(version, include_log_integrity=True)
    target['engine']['command'][:] = prepared['launch_command']
    path = tmp_path / 'candidate-session.json'
    path.write_bytes(canonical_json(prepared))
    monkeypatch.setattr(control, 'read_key', lambda path: private[path.name])
    strategy = get_provider('sglang').evidence_contract('candidate_log_integrity_control', env, prepared, str(path))
    calls['http'] = []
    def runner(argv, **kwargs):
        if 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            calls['http'].append(request)
            assert request['body']['prompt'] == 'guard log control' and request['body']['max_tokens'] == 1
            assert request['body']['temperature'] == 0 and request['headers'] == {}
            assert set(request['body']) == {'model', 'prompt', 'max_tokens', 'temperature', 'rid'}
            text = json.dumps({'id': request['body']['rid'], 'model': 'fixture-model',
                               'choices': [{'text': 'EXAMPLE-private-output'}]})
            row = {'id': request['id'], 'method': 'POST', 'mode': 'json', 'outcome': 200,
                'body': text, 'body_sha256': sha256_hex(text.encode()), 'body_bytes': len(text.encode()),
                'capture_complete': True, 'eof': True, 'utf8_valid': True, 'body_truncated': False}
            return {'returncode': 0, 'stdout_bytes': canonical_json([row]), 'stderr_bytes': b'', 'capture': {'complete': True}}
        return fallback(argv, **kwargs)
    transport = KubernetesCandidateLogHTTP(target, env, strategy=strategy['http'], runner=runner, duration=120)
    return env, target, prepared, private, strategy, transport, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_all_seven_body_rid_trials_use_the_owned_normal_probe_and_never_headers(tmp_path, monkeypatch, version):
    env, target, prepared, private, strategy, transport, calls = world(tmp_path, monkeypatch, version)
    token = 'a' * 32
    _, key, _ = decode_key(private[KEY_FILE])
    for case in CASES:
        result = transport.perform(case, token)
        assert result['outcome'] == 200 and result['capture_complete'] is True
        assert result['normal_shape_verified'] is True and result['response_id_matches_body'] is True
        body = calls['http'][-1]['body']
        assert strategy['fingerprint'](case, token) == fingerprint(key, body['rid'])
        assert body['rid'] == 'byul-obs09-' + token + control.SUFFIXES[case]
    assert [r['id'] for r in calls['http']] == ['obs09-' + c for c in CASES]
    assert len(transport.report()['requests']) == 7
    assert 'EXAMPLE-private-output' not in repr(transport.report())
    assert transport._expected is None


def test_bare_repeat_reordered_or_changed_token_calls_are_rejected(tmp_path, monkeypatch):
    _, _, _, _, _, transport, calls = world(tmp_path, monkeypatch, '0.5.23')
    with pytest.raises(KubernetesBindingError): transport('kubernetes-probe', [], 1)
    with pytest.raises(KubernetesBindingError): transport.perform('multiline', 'a' * 32)
    with pytest.raises(KubernetesBindingError): transport.perform('before', '../bad-token')
    assert calls['http'] == []
    transport.perform('before', 'a' * 32)
    with pytest.raises(KubernetesBindingError): transport.perform('before', 'a' * 32)
    with pytest.raises(KubernetesBindingError): transport.perform('multiline', 'b' * 32)
    with pytest.raises(KubernetesBindingError): transport.perform('multiline', 'a' * 32, 31)
    transport.perform('multiline', 'a' * 32)
    assert len(calls['http']) == 2
    with pytest.raises(KubernetesBindingError): transport._log_integrity_request(calls['http'][0])
    # The existing production INFO validator keeps its original request_id
    # gate. The new subclass never broadens that native/vLLM entry point.
    with pytest.raises(KubernetesBindingError): KubernetesHTTP._log_integrity_request(transport, calls['http'][0])


@pytest.mark.parametrize('damage', ['key', 'session', 'sealed', 'mode', 'uid', 'extra'])
def test_preflight_binds_private_key_session_permissions_and_unsealed_state(tmp_path, monkeypatch, damage):
    _, _, prepared, private, strategy, transport, calls = world(tmp_path, monkeypatch, '0.5.23')
    selected = prepared['log_integrity']
    packet = {'schema': 'guard-sglang-request-control-preflight/1', 'session': selected['session'],
        'settings_sha256': selected['assets']['log-integrity-settings.json']['sha256'], 'uid': 1000,
        'directory_identity': [1, 2, 1000, 0o40700], 'observer_session_unsealed': True, 'private_directory_verified': True}
    assert strategy['validate_preflight'](packet)['observer_session_unsealed'] is True
    if damage == 'key': monkeypatch.setattr(control, 'read_key', lambda path: private['request-identity-lif10-key.json'])
    elif damage == 'session': packet['session'] = prepared['profiler']['session']
    elif damage == 'sealed': packet['observer_session_unsealed'] = False
    elif damage == 'mode': packet['directory_identity'][3] = 0o40755
    elif damage == 'uid': packet['directory_identity'][2] = 0
    else: packet['EXAMPLE-extra'] = 'EXAMPLE-private'
    with pytest.raises(ValueError): strategy['validate_preflight'](packet)
    assert calls['http'] == []


def test_response_id_and_shape_must_both_match_without_retaining_output(tmp_path, monkeypatch):
    _, _, _, _, strategy, _, _ = world(tmp_path, monkeypatch, '0.5.23')
    request = strategy['http']['request']('before', 'a' * 32, 'fixture-model', 'http://example.test')
    raw = {'outcome': 200, 'capture_complete': True, 'eof': True, 'utf8_valid': True,
        'body_truncated': False, 'body': json.dumps({'id': 'different-id', 'model': 'fixture-model', 'choices': [{'text': 'private'}]})}
    assert strategy['http']['response'](raw, 'fixture-model', 'before', 'a' * 32) == {
        'normal_shape_verified': True, 'response_id_matches_body': False}
    raw['body'] = json.dumps({'id': request['body']['rid'], 'model': 'wrong-model', 'choices': [{'text': 'private'}]})
    assert strategy['http']['response'](raw, 'fixture-model', 'before', 'a' * 32)['normal_shape_verified'] is False



@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_normal_log_scope_accepts_only_the_named_request_id_header(tmp_path, monkeypatch, version):
    env, target, _, _, _ = inputs(tmp_path, version, bootstrap_mode=True)
    _, _, prepared = candidate_session(version, include_log_integrity=True)
    real_collection = control.collection_contract

    def collection(*args):
        return {**real_collection(*args), 'verify_launch': lambda *_: None}

    monkeypatch.setattr(control, 'collection_contract', collection)
    provider = get_provider('sglang')
    paths = ['candidate_log_integrity_control', env, prepared, str(tmp_path / 'candidate-session.json')]
    normal = provider.evidence_contract(*paths, True)['collection']['verify_launch']
    default = provider.evidence_contract(*paths)['collection']['verify_launch']
    args = ['--log-requests', '--log-requests-format', 'json', '--log-requests-level', '0']
    header = {'name': 'SGLANG_LOG_REQUEST_HEADERS', 'value': 'x-request-id'}
    normal(target, {'args': args, 'env': [header]})
    normal(target, {'args': args, 'env': []})
    default(target, {'args': args, 'env': []})
    for rows in ([dict(header, value='x-unapproved')], [header, header], [
            {'name': header['name'], 'valueFrom': {'fieldRef': {'fieldPath': 'metadata.name'}}}]):
        with pytest.raises(ValueError, match='SGLANG_LOG_SETTINGS_UNVERIFIED'):
            normal(target, {'args': args, 'env': rows})
    with pytest.raises(ValueError, match='SGLANG_LOG_SETTINGS_UNVERIFIED'):
        default(target, {'args': args, 'env': [header]})
