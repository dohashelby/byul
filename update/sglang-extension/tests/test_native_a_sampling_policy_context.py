"""Current policy-byte context before local callbacks; no HTTP or engine."""
from copy import deepcopy
from types import SimpleNamespace
import pytest
from guard.models import Ref,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    SglangReuseASamplingTrialCollector,SglangReuseASamplingTrialsExecutor)
from test_native_a_sampling_exposure_inputs import phase
from test_native_a_sampling_trials import source_files,definition


def executor_args(tmp_path,version,*,exposure):
    base,plan,prepared,raw,expected,validator=phase(tmp_path,version);sent=[];health=[]
    collector=SglangReuseASamplingTrialCollector(expected=expected,
        send_case=lambda request:sent.append(request.case_id),capture_health=lambda request:health.append(True))
    args=dict(scope=base.scope,policy_values_sha256=base.policy_sha,model_alias='owned-model',
        policy_original=raw,installed_gateway_files=source_files(),expected=expected,collector=collector,
        local_example=True,exposed_field_phase=exposure,policy_validator=validator)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),
        ref=lambda:Ref.model_validate(base.scope['environment_ref']))
    return base,args,env,sent,health


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('exposure',[False,True])
def test_matching_original_context_prepares_existing_core_or_seed_stop_without_callback(version,exposure,tmp_path):
    base,args,env,sent,health=executor_args(tmp_path,version,exposure=exposure)
    result=SglangReuseASamplingTrialsExecutor(**args).prepare(definition(),env,base.values)
    assert result.probe['runtime_policy_sha256']==args['expected']['runtime_policy_sha256']
    assert result.probe['runtime_policy_sha256']==sha256_hex(args['policy_original'])
    assert sent==health==[] and not result.probe['producer_authenticated']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('exposure',[False,True])
@pytest.mark.parametrize('damage',['other-original-bytes','missing','wrong-type'])
def test_wrong_original_is_stopped_before_policy_validator_collector_or_transport(version,exposure,damage,tmp_path):
    base,args,env,sent,health=executor_args(tmp_path,version,exposure=exposure);validated=[]
    args['policy_validator']=lambda body:validated.append(True)
    if damage=='other-original-bytes':args['policy_original']+=b' '
    elif damage=='missing':args['policy_original']=b''
    else:args['policy_original']={}
    ex=SglangReuseASamplingTrialsExecutor(**args)
    with pytest.raises(ValueError,match='POLICY_ORIGINAL_CONTEXT_UNMATCHED'):
        ex.run(definition(),env,base.values,None,tmp_path/'must-not-write')
    assert sent==health==validated==[] and not (tmp_path/'must-not-write').exists()
    assert args['collector'].snapshot()['attempted'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_direct_collector_also_refuses_wrong_policy_without_new_try_or_callback(version,tmp_path):
    base,args,env,sent,health=executor_args(tmp_path,version,exposure=False)
    plan=SglangReuseASamplingTrialsExecutor(**args).prepare(definition(),env,base.values)
    plan.probe=deepcopy(plan.probe);plan.probe['runtime_policy_sha256']='0'*64
    with pytest.raises(ValueError,match='POLICY_ORIGINAL_CONTEXT_UNMATCHED'):args['collector'](plan)
    assert sent==health==[]
    # Preserve the original collector's one-shot semantics on failed admission.
    assert args['collector'].snapshot()['attempted'] is True
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):args['collector'](plan)
