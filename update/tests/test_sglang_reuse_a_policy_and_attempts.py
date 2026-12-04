"""Existing attempt HMAC routing and immutable declared grants remain distinct."""
from copy import deepcopy
import types
import json

import pytest

from guard.adapters.sglang_scheduler_flow_analysis import _request_families, _attempt_output_boundaries
from guard.executors.kubernetes_candidate_model_selection import KubernetesCandidateModelSelectionExecutor
from guard.models import sha256_hex
from tests.test_sglang_reuse_a_request_families import sample


def test_output_boundaries_use_existing_individual_attempt_invocations():
    records,trials=sample()
    mapping={t['case_id']:a['asgi_invocation_hmac_sha256'] for t,a in zip(trials,records[0]['summary']['assignments'],strict=True)}
    families=_request_families(records,trials,mapping)
    result=_attempt_output_boundaries(families,mapping)
    assert result['before']['manual_control_attempt_invocation'] != result['repeat']['manual_control_attempt_invocation']
    for case in ('before','repeat'):
        row,=result[case]['native_output_boundary_candidates']
        assert row['asgi_invocation_hmac_sha256']==mapping[case]
        assert row['asgi_send_return_candidates']
        assert row['native_output_origin_attempt_verified'] is row['native_output_to_asgi_send_verified'] is False
        assert row['actual_client_recipient_verified'] is False
        assert result[case]['automatic_retry_initiator_verified'] is False


def test_late_frontend_metadata_is_not_a_client_delivery_receipt():
    records,trials=sample(); s=records[0]['summary']; a=s['assignments'][0]
    s['asgi'] += [{'phase':p,'monotonic_ns':a['finished_ns'],
        'asgi_request_hmac_sha256':a['asgi_request_hmac_sha256'],
        'asgi_invocation_hmac_sha256':a['asgi_invocation_hmac_sha256']} for p in ('APP_RETURN','DISCONNECT_RECEIVED')]
    mapping={'before':a['asgi_invocation_hmac_sha256']}
    result=_attempt_output_boundaries(_request_families(records,trials,mapping),mapping)
    row,=result['before']['native_output_boundary_candidates']
    assert row['after_asgi_app_end'] is row['after_engine_disconnect'] is True
    assert row['actual_client_recipient_verified'] is False


def test_reused_native_identity_does_not_assign_output_to_replacement():
    records,trials=sample(); assignments=records[0]['summary']['assignments']
    assignments[1]['native_request_hmac_sha256']=assignments[0]['native_request_hmac_sha256']
    mapping={t['case_id']:a['asgi_invocation_hmac_sha256'] for t,a in zip(trials,assignments,strict=True)}
    result=_attempt_output_boundaries(_request_families(records,trials,mapping),mapping)
    assert all(not row['native_output_boundary_candidates'] for row in result.values())


def test_current_model_does_not_get_an_implicit_policy_grant():
    env=types.SimpleNamespace(model=types.SimpleNamespace(id='Qwen/Qwen2.5-VL-3B-Instruct',
        revision='66285546d2b821cf421d4f5eb2576359d3770cd3'))
    executor=KubernetesCandidateModelSelectionExecutor({})
    values={'selected_model_grants':[],'allowed_principal_sha256':'a'*64,'denied_principal_sha256':'b'*64}
    original=deepcopy(values)
    with pytest.raises(ValueError,match='CANDIDATE_MODEL_BINDING_INVALID'):
        executor._validate_model_grants(env,values)
    assert values==original
    selected=':'.join(sha256_hex(v.encode()) for v in (env.model.id,env.model.revision))
    values['selected_model_grants']=['a'*64+':'+selected]
    assert executor._validate_model_grants(env,values) is None
    # This is a declared grant check, never a Gateway principal receipt.
    values['selected_model_grants'].append('b'*64+':'+selected)
    with pytest.raises(ValueError,match='CANDIDATE_MODEL_BINDING_INVALID'):
        executor._validate_model_grants(env,values)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_lif10_executor_passes_the_actual_declared_delay_to_adapter_analysis(tmp_path,monkeypatch,version):
    from tests.test_sglang_request_identity_control import world, PACK
    from guard.executors.registry import build_executor
    from guard.adapters.engine_provider import get_provider
    env,target,_,cfg,_,values,runner,_,_=world(tmp_path,monkeypatch,version,'LIF-10',
        include_request_flow=True,include_scheduler_flow=True)
    executor=build_executor('request_termination','kubernetes',{'request_termination':cfg},engine='sglang',version=version)
    executor.runner=runner
    draft=executor.run(PACK.checks['LIF-10'],env,values,get_provider('sglang').adapter(),tmp_path/'work')
    summary=json.loads(draft.artifacts[0].path.read_bytes())
    trial=next(t for t in summary['trials'] if t['case_id']=='disconnect')
    assert trial['termination_max_delay_ms']==values['termination_max_delay_ms']
    assert trial['disconnect_boundary_timing']['declared_max_delay_ms']==values['termination_max_delay_ms']
    assert trial['disconnect_boundary_timing']['termination_deadline_verified'] is False
