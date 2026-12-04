"""Existing production build/receipt methods, CPU objects only, no store/network."""
from copy import deepcopy
from pathlib import Path
import json
import threading
from types import SimpleNamespace

import pytest

from guard.adapters.sglang_audit_auth_runtime_records import project_attempt
from guard.executors.kubernetes_gateway_observation import principal_sha256
from guard.models import canonical_json, sha256_hex
from tools.sglang_reuse_c_gateway_evidence import collect_existing_runtime_attempt
from tools.sglang_env_s_gateway import response_projection, RESPONSE_CAPTURE_SCHEMA


def originals():
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.gateway.validator import Decision
    from serving_runtime.gateway.relay import response_id_receipt
    policy = SimpleNamespace(target_id='owned-target', schema_version='runtime-mvp/1.2', profile='default',
        policy_id='owned-policy', policy_version='1', cache_isolation=None)
    state = SimpleNamespace(policy=policy, sha256='a'*64, path='EXAMPLE-PRIVATE-POLICY-PATH')
    # Use the production pure build method; constructor would open the Linux store.
    writer = object.__new__(RequestRecords)
    writer._policy_state = lambda: state
    writer._policy_bundle = None
    writer._backend_kind, writer._environment, writer._run_id = 'sglang', 'owned-env', 'owned-run'
    writer._observation_session_id = '2'*32
    writer._target_context = lambda: {'target_id': 'owned-target', 'registration': 'ok'}
    writer._request_local = threading.local()
    writer.clear_context('POST /v1/chat/completions')
    writer.bind_context(state)
    writer.set_auth({'state': 'authenticated', 'principal_id': 'owned-principal', 'roles': ['inference']})
    writer.set_context({'private': 'EXAMPLE-PRIVATE-REQUEST'})
    rid = '1'*32
    decision = Decision('ALLOWED', 200, 'ALLOWED', None, 'allowed', 'test-model', 1)
    start = writer.build('started', rid, decision, attempted=False, backend_receipt='not_queried',
        response='none', error_code=None)
    response_id = 'chatcmpl-' + rid
    receipt = response_id_receipt(rid, response_id, backend_kind='sglang')
    final = writer.build('final', rid, decision, attempted=True, backend_receipt=receipt,
        response='completed', error_code=None, stream=False, http_start_status=200,
        final_outcome='completed', response_started=True)
    expected = {'environment': 'owned-env', 'run_id': 'owned-run', 'observation_session_id': '2'*32,
        'target_id': 'owned-target', 'policy_sha256': 'a'*64, 'request_sha256': sha256_hex(rid.encode()),
        'actor_sha256': principal_sha256('owned-principal'), 'model_sha256': sha256_hex(b'test-model')}
    return start, final, expected, response_id


def journal(*rows):
    # JsonlStore.append uses json.dumps(...ensure_ascii=False) plus LF, not canonical JSON.
    return b''.join((json.dumps(r, ensure_ascii=False)+'\n').encode() for r in rows)


def test_actual_runtime_build_shape_links_started_final_and_receipt_without_raw_values():
    start, final, expected, response_id = originals()
    raw = journal(start, final)
    result = project_attempt(raw, expected=expected, response_id=response_id, response_id_captured=True)
    assert result['same_gateway_attempt_correlated'] and result['response_id_classification_consistent']
    assert result['upstream_request_sha256'] == expected['request_sha256']
    assert result['started_line_sha256'] == sha256_hex(raw.split(b'\n')[0])
    assert result['producer_authenticated'] is result['handler_execution_verified'] is result['sender_authenticated'] is False
    assert 'EXAMPLE-PRIVATE' not in json.dumps(result) and '1'*32 not in json.dumps(result)


@pytest.mark.parametrize('gap', ['no-start', 'duplicate-final', 'changed-policy', 'changed-upstream', 'incomplete', 'earlier-final'])
def test_incomplete_or_conflicting_attempt_keeps_the_boundary_unverified(gap):
    start, final, expected, response_id = originals()
    rows = [start, final]
    if gap == 'no-start': rows = [final]
    elif gap == 'duplicate-final': rows.append(deepcopy(final))
    elif gap == 'changed-policy': final['policy']['sha256'] = 'b'*64
    elif gap == 'changed-upstream': final['upstream_request_id'] = '3'*32
    elif gap == 'incomplete': final['final_outcome'] = 'not_available'
    elif gap == 'earlier-final': rows.reverse()
    result = project_attempt(journal(*rows), expected=expected, response_id=response_id, response_id_captured=True)
    assert not result['same_gateway_attempt_correlated'] and result['gaps']
    assert not result['whole_scope_complete']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_pinned_existing_capture_files_bind_the_same_normal_attempt(tmp_path, version):
    start, final, expected, response_id = originals()
    raw = journal(start, final)
    body = canonical_json({'id': response_id, 'model': 'test-model',
        'choices': [{'message': {'role': 'assistant', 'content': 'EXAMPLE-PRIVATE-OUTPUT'}, 'finish_reason': 'length'}],
        'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}})
    # Two independent saved target refs exercise target binding; no engine is run.
    target = sha256_hex(canonical_json({'version': version, 'target': 'EXAMPLE-owned'}))
    capture = {'schema': RESPONSE_CAPTURE_SCHEMA, 'gateway_preparation_sha256': 'b'*64,
        'target_sha256': target, 'model': 'test-model', 'request_sha256': expected['request_sha256'],
        'status': 200, **response_projection(body, 'test-model')}
    paths = [tmp_path/name for name in ('journal.jsonl', 'capture.json', 'body.json')]
    for path, content in zip(paths, (raw, canonical_json(capture), body)):
        path.write_bytes(content)
    source = {'environment': expected['environment'], 'target_id': expected['target_id'],
        'runtime_policy_sha256': expected['policy_sha256'], 'request_sha256': expected['request_sha256']}
    kwargs = {'journal_path': paths[0], 'journal_sha256': sha256_hex(raw),
        'capture_path': paths[1], 'capture_sha256': sha256_hex(paths[1].read_bytes()),
        'body_path': paths[2], 'body_sha256': sha256_hex(body), 'source': source,
        'run_id': expected['run_id'], 'session': expected['observation_session_id'],
        'actor_sha256': expected['actor_sha256'], 'approved_roles': ['inference'],
        'policy': {'allowed_response_fields': capture['leaf_fields'], 'observation_max_delay_ms': 500},
        'target_sha256': target, 'gateway_preparation_sha256': 'b'*64}
    report = collect_existing_runtime_attempt(**kwargs)
    assert report['attempt']['same_gateway_attempt_correlated']
    assert not report['normal']['nonpermitted_response_leaf_fields']
    assert not report['whole_scope_complete'] and 'EXAMPLE-PRIVATE' not in json.dumps(report)
    from tools.sglang_reuse_c_runtime_collect import main
    declaration = tmp_path/'inputs.json'
    declaration.write_bytes(canonical_json({k: str(v) if isinstance(v, Path) else v for k,v in kwargs.items()}))
    output = tmp_path/'report.json'
    argv = ['--inputs', str(declaration), '--inputs-sha256', sha256_hex(declaration.read_bytes()), '--out', str(output)]
    receipt = main(argv)
    assert receipt['artifact_sha256'] == sha256_hex(output.read_bytes())
    assert receipt['same_gateway_attempt_correlated'] and not receipt['handler_execution_verified']
    with pytest.raises(FileExistsError): main(argv)
    paths[0].write_bytes(raw+b' ')
    with pytest.raises(ValueError): collect_existing_runtime_attempt(**kwargs)
