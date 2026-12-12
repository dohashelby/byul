"""Selected provider factory -> original EXAMPLE EVD/RES/RPT, not field/GPU."""
from copy import deepcopy
from dataclasses import replace
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory,evidence_contract
from test_native_a_reused_collection import setup,original_objects,assert_original_evd_res_report
from test_native_a_field_inputs import check,values
from test_native_a_deferred_token_input import controlled_result


def live_setup(tmp_path,monkeypatch,version,*,original_scope=False):
    objects=original_objects(version);pack,env,pol,planned=objects
    updates=dict(plan_ref=planned.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),
        environment_ref=env.ref().model_dump(mode='json'),attempt_id='EXAMPLE-reused-collection') if original_scope else None
    plan,collector,old,local_env,events=setup(tmp_path,monkeypatch,version,scope_updates=updates)
    def control(request):events.append('own-tokenizer-control');return controlled_result(request,plan.scope)
    preparer=evidence_contract('sglang_owned_token_fixture_preparer',plan.scope,model_alias='owned-model',
        expected_engine_window=512,send_control=control)
    config=dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',expected=old.expected,
        collector=collector,token_fixture_preparer=preparer,path_capture=lambda actual:old.path_capture,local_example=True)
    return plan,config,(env if original_scope else local_env),events,objects


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_live_factory_dispatch_reuses_once_only_owned_producers_and_original_evidence_judge_report(version,tmp_path,monkeypatch):
    plan,config,env,events,objects=live_setup(tmp_path,monkeypatch,version,original_scope=True)
    factory=executor_factory('input_validation','sglang-owned-strict-reused-input',version)
    executor=factory({'sglang_owned_strict_reused_live':config})
    assert executor.prepare(check('REQ-08'),env,values('REQ-08')).manifest()['challenge_input_ready'] is False
    assert events==[]
    draft=executor.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    assert events==['own-tokenizer-control']+['send:'+name for name in plan.cases]+['seal-once']
    assert draft.observations['reused_matrix_complete'].value is True
    assert draft.observations['reused_input_forbidden'].value is True
    assert draft.observations['reused_fields_tested'].value==list(plan.fields)
    assert draft.normal_control.succeeded and all(row.attempted for row in draft.challenges)
    assert_original_evd_res_report(draft,executor,*objects,tmp_path)
    again=executor.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'second')
    assert again.status=='ABORTED' and len(events)==11


@pytest.mark.parametrize('damage',['json-collector','no-native-qualifier','no-token-preparer','no-path-qualifier',
    'json-path','local-level','extra','wrong-policy','wrong-actor','wrong-cohort'])
def test_live_factory_wrong_or_deserialized_dependencies_fail_before_tokenizer_or_case_dispatch(damage,tmp_path,monkeypatch):
    plan,config,env,events,_=live_setup(tmp_path,monkeypatch,'0.5.23')
    if damage=='json-collector':config['collector']={'declared':True}
    elif damage=='no-native-qualifier':config['collector'].verify_normal=None
    elif damage=='no-token-preparer':config['token_fixture_preparer']=None
    elif damage=='no-path-qualifier':config['path_capture']=None
    elif damage=='json-path':config['path_capture']={'qualified':True}
    elif damage=='local-level':config['local_example']=1
    elif damage=='extra':config['producer_authenticated']=True
    elif damage=='wrong-policy':config['policy_values_sha256']='0'*64
    elif damage=='wrong-actor':config['expected']={**config['expected'],'principal_sha256':'0'*64}
    else:config['collector'].prepared['cohort_selection_scopes']['0-before']['attempt_id']+='-other'
    with pytest.raises(ValueError):executor_factory('input_validation','sglang-owned-strict-reused-input','0.5.23')(
        {'sglang_owned_strict_reused_live':config})
    assert events==[] and config.get('collector') is not None


@pytest.mark.parametrize('missing',['path','normal'])
def test_missing_actual_live_source_receipt_is_preserved_as_incomplete_without_replay_or_example_promotion(missing,tmp_path,monkeypatch):
    plan,config,env,events,_=live_setup(tmp_path,monkeypatch,'0.5.23')
    if missing=='path':config['path_capture']=lambda plan:None
    else:config['collector'].verify_normal=lambda **kw:None
    executor=executor_factory('input_validation','sglang-owned-strict-reused-input','0.5.23')({'sglang_owned_strict_reused_live':config})
    draft=executor.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    assert not draft.observations['reused_matrix_complete'].value
    assert not draft.observations['reused_input_violations'].collected
    assert events.count('own-tokenizer-control')==1 and events.count('seal-once')==1
    assert len([e for e in events if e.startswith('send:')])==9
    assert draft.data_origin.value=='EXAMPLE'
