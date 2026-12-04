"""One normal initial request only; no replay, disconnect or substitute receiver."""
from copy import deepcopy
import json

import pytest

from guard.adapters import sglang_request_identity_control as control
from guard.adapters.engine_provider import get_provider
from guard.executors.kubernetes_candidate_request_control import (
    KubernetesCandidateRequestControlExecutor, NORMAL_ATTEMPT_OPTION,
)
from guard.executors.registry import build_executor
from guard.executors.run_binding import effective_values
from guard.models import DataOrigin, utcnow
from tests.test_sglang_request_identity_control import world, PACK, PRIVATE
from tests import test_sglang_request_identity_control as example_fixture
from guard.adapters.sglang_request_identity_sensor import decode_key, fingerprint, session_paths


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['LIF-12', 'REQ-12'])
def test_only_existing_initial_normal_request_reaches_control_and_collection(tmp_path, monkeypatch, version, cid):
    env, _, prepared, cfg, policy, _, runner, calls, _ = world(tmp_path, monkeypatch, version, cid,
        include_request_flow=True, include_scheduler_flow=True)
    cfg[NORMAL_ATTEMPT_OPTION] = True
    original = deepcopy(policy)
    requests = []
    # The older shared fixture does not yet serialize its submitted attempt
    # header. Keep compatibility local to this EXAMPLE recording generator.
    slot = 'lif12' if cid == 'LIF-12' else 'req12'
    _, key, _ = decode_key(control.read_key(tmp_path / session_paths(slot)[1]))
    submitted_attempts = {}
    original_wire = example_fixture.wire

    def example_wire(records, **kwargs):
        records = deepcopy(records)
        for event, payload in records:
            if event == 'SG_IDENTITY_ASGI' and payload['phase'] == 'APP_ENTER':
                attempt = submitted_attempts.get(payload['asgi_request_hmac_sha256'])
                if attempt is not None:
                    payload['asgi_attempt_hmac_sha256'] = attempt
        return original_wire(records, **kwargs)

    monkeypatch.setattr(example_fixture, 'wire', example_wire)

    def normal_runner(argv, **kwargs):
        if 'input_bytes' in kwargs:
            request, = json.loads(kwargs['input_bytes'])['requests']
            assert request['id'] == 'lif10-before' and request['mode'] == 'json'
            assert request['url'].endswith('/v1/completions')
            assert request['body']['stream'] is False and request['body']['max_tokens'] == 1
            assert 'read_profile' not in request
            assert request['headers']['X-Byul-Request-Attempt'].endswith('-before')
            requests.append(request)
            submitted_attempts[fingerprint(key, 'asgi-header', request['headers']['X-Request-Id'].encode())] = (
                fingerprint(key, 'asgi-attempt', request['headers']['X-Byul-Request-Attempt'].encode()))
        return runner(argv, **kwargs)

    strategy = control.contract(env, prepared, slot, cfg['prepared'], True)
    assert strategy['http']['cases'] == ('before',) and strategy['post_disconnect_observation_ms'] == 0
    executor = build_executor('request_termination', 'kubernetes', {'request_termination': cfg},
        engine='sglang', version=version)
    executor.runner = normal_runner
    executor.prepared_declaration(PACK.checks[cid], env, policy)
    _, values = effective_values(PACK.checks[cid], cfg, env, policy, side='baseline',
        attempt_id='EXAMPLE-r31-one-initial-request', issued_at=utcnow())
    draft = executor.run(PACK.checks[cid], env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert calls['http'] == ['before'] and len(requests) == 1 and policy == original
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert summary['normal_attempt_observation_only'] is True and summary['noninitial_controls_planned'] is False
    assert len(summary['trials']) == 1
    trial, = summary['trials']
    assert trial['attempted'] is trial['normal_shape_verified'] is trial['capture_complete'] is True
    assert trial['expected_attempt_hmac_sha256'] and trial['attempt_invocation_hmac_sha256']
    assert trial['observed_assignment_count_for_external_id'] == 1
    assert summary['source_before'] and summary['private_before'] and summary['native']
    assert summary['automatic_retry_observation']['producer_selected'] is False
    assert summary['automatic_retry_verified'] is summary['late_output_delivery_verified'] is False
    assert summary['whole_scope_complete'] is summary['native_producer_registered'] is False
    assert trial['attempt_output_observations']['actual_client_receipt_verified'] is False
    assert PRIVATE not in json.dumps(summary)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('cid', ['LIF-12', 'REQ-12'])
def test_default_plan_compatibility_is_inspected_without_issuing_noninitial_requests(tmp_path, monkeypatch, version, cid):
    env, _, prepared, cfg, _, _, _, calls, _ = world(tmp_path, monkeypatch, version, cid)
    slot = 'lif12' if cid == 'LIF-12' else 'req12'
    legacy = control.contract(env, prepared, slot, cfg['prepared'])
    explicit = control.contract(env, prepared, slot, cfg['prepared'], False)
    assert legacy['http']['cases'] == explicit['http']['cases'] == ('before', 'repeat', 'disconnect', 'replacement', 'after')
    assert calls['http'] == []


def test_normal_option_is_strictly_boolean_and_cannot_change_lif10_scope():
    from types import SimpleNamespace
    check = PACK.checks['REQ-12']
    cfg = {'request_identity_control_only': True}
    for value in (None, 1, 'true'):
        with pytest.raises(ValueError, match='CANDIDATE_REQUEST_CONTROL_MODE_UNSUPPORTED'):
            KubernetesCandidateRequestControlExecutor({**cfg, NORMAL_ATTEMPT_OPTION: value})._validate_scope(check)
    with pytest.raises(ValueError, match='CANDIDATE_REQUEST_CONTROL_MODE_UNSUPPORTED'):
        KubernetesCandidateRequestControlExecutor({**cfg, NORMAL_ATTEMPT_OPTION: True})._validate_scope(PACK.checks['LIF-10'])
    with pytest.raises(ValueError, match='SGLANG_REQUEST_NORMAL_SCOPE_INVALID'):
        control.contract(SimpleNamespace(), {}, 'lif10', 'unused', True)


def test_source_inventory_reads_only_declarations_without_running_source():
    from tools.sglang_reuse_a_r31_attempt_sources import inventory
    source = b'class BatchStrOutput:\n rids: list\n\nclass Manager:\n async def generate_request(self):\n  yield 1\n'
    result = inventory(source)
    assert result['types'][0]['declared_field_names'] == ['rids']
    assert result['types'][0]['attempt_or_receiver_fields'] == []
    assert result['methods'][0]['point'] == 'Manager.generate_request'
    assert result['methods'][0]['yield_count'] == 1
