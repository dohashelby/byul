"""Original FORBID policy and strict validator fixtures, not runtime retries."""
from copy import deepcopy
from pathlib import Path
import os
import pytest,yaml
from guard.models import CheckDef,canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_retry_preparation import SglangReuseARetryInputPlan,ROLES
from guard_sglang.native_a.sglang_reuse_a_identity_preparation import candidate_session
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import session_paths
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from test_native_a_exact_asgi import fixture
from test_native_a_input_gateway_support import files
from test_native_a_req08_strict_normal import validator


def args(version):
    path=Path(os.environ['BYUL_A_LIF12_CHECK'])
    check=CheckDef.model_validate(yaml.safe_load(path.read_bytes()))
    limits=dict(max_attempts=None,max_overlap_ms=None,max_remaining_ms=None,remaining_anchor=None,
        max_return_ms=None,return_anchor=None,max_cost=None)
    values=dict(retry_limits=limits,retry_policy_mode='FORBID',retry_max_record_delay_ms=1000)
    _,_,prepared=candidate_session(version,slot='lif12')
    scope=deepcopy(fixture(version)[0].scope)
    scope['identity_session_sha256']=prepared['private_files'][session_paths('lif12')[1]]['sha256']
    return [check,values,scope,prepared],dict(model_alias='owned-model',policy_original=canonical_json(dict(
        schema_version='runtime-mvp/1.2',profile='default',allowed_models=['owned-model'],output_max_tokens=1)),
        installed_gateway_files=files('BYUL_A_GATEWAY_IMAGE_RAW_ROOT'),gateway_image=IMAGE_REFERENCE)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_FORBID_limits_and_three_strict_normal_inputs_use_one_session_and_distinct_manual_attempts(version,tmp_path):
    positional,kw=args(version);plan=SglangReuseARetryInputPlan(*positional,**kw)
    before=canonical_json(positional[0].model_dump(mode='json'));manifest=plan.manifest();boot=plan.bootstrap()
    validate,state=validator(tmp_path,version)
    assert manifest['limits']==positional[1]['retry_limits'] and all(v is None for v in manifest['limits'].values())
    assert manifest['planned_initiators']=={'normal-before':'INITIAL','manual-recall':'MANUAL','normal-after':'INITIAL'}
    assert manifest['sequence']==list(ROLES) and len(set(manifest['case_bindings'].values()))==3
    assert boot['prepared']['schema'].endswith('/2') and len(boot['observer']['recipe']['scopes'])==3
    assert boot['prepared']['session']==positional[3]['session']
    assert boot['prepared']['private_files']==positional[3]['private_files']
    attempts=set()
    for role,name in ROLES.items():
        r=plan.request(role);assert r.case_id==name and r.method=='POST'
        assert set(r.body)=={'model','messages','max_tokens'} and r.body['max_tokens']==1
        assert validate(canonical_json(r.body),'application/json',state).result=='ALLOWED'
        assert r.body_sha256==sha256_hex(canonical_json(r.body))
        assert 'hello' not in repr(r) and 'hello' not in str(manifest)
        attempts.add(boot['prepared']['cohort_selection_scopes'][name]['attempt_id'])
        r.body.clear();assert plan.request(role).body
    assert len(attempts)==3 and canonical_json(positional[0].model_dump(mode='json'))==before
    assert not any(manifest[k] for k in ('planned_initiator_is_actual','automatic_retry_generated',
        'requests_sent','four_layer_effective_retry_verified','automatic_retry_nonoccurrence_verified',
        'previous_work_or_cost_verified','whole_scope_complete'))
    assert not boot['installed'] and not boot['automatic_retry_enabled']
    boot['prepared']['cohort_selection_scopes'].clear();assert len(plan.bootstrap()['observer']['recipe']['scopes'])==3


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing','unknown','mode','bool-limit','bad-anchor','delay','source','key','route','model'])
def test_missing_changed_and_unselected_policy_or_sources_fail_before_inputs(version,damage):
    p,k=args(version)
    if damage=='missing':p[1].pop('retry_limits')
    elif damage=='unknown':p[1]['retry_extra']=0
    elif damage=='mode':p[1]['retry_policy_mode']='ALLOW'
    elif damage=='bool-limit':p[1]['retry_limits']['max_attempts']=True
    elif damage=='bad-anchor':p[1]['retry_limits']['return_anchor']='TRIGGER'
    elif damage=='delay':p[1]['retry_max_record_delay_ms']=True
    elif damage=='source':k['installed_gateway_files'].pop(next(iter(k['installed_gateway_files'])))
    elif damage=='key':p[2]['identity_session_sha256']='0'*64
    elif damage=='route':p[2]['path']='/v1/completions'
    else:k['model_alias']='other-model'
    with pytest.raises((ValueError,TypeError)):SglangReuseARetryInputPlan(*p,**k)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['policy','scope','source'])
def test_prepared_controls_are_frozen_and_do_not_gain_authority_through_mutation(version,damage):
    p,k=args(version);plan=SglangReuseARetryInputPlan(*p,**k)
    if damage=='policy':plan.values['retry_policy_mode']='ALLOW'
    elif damage=='scope':plan.prepared['cohort_selection_scopes']['1-before']['target_sha256']='0'*64
    else:plan.source['catalog_sha256']='0'*64
    with pytest.raises(ValueError,match='CONFIGURATION_CHANGED'):plan.request('manual-recall')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_owned_factory_preserves_original_policy_validation_and_nullable_limits(version):
    p,k=args(version)
    p[1]['retry_limits'].update(max_attempts=1,max_return_ms=1000,return_anchor='TRIGGER',
        max_cost=dict(unit='attempt',amount=1,counter_source_sha256='a'*64,epoch_id='b'*32))
    plan=evidence_contract('sglang_owned_retry_inputs',*p,**k)
    assert plan.manifest()['limits']==p[1]['retry_limits']
    assert plan.manifest()['limits']['max_remaining_ms'] is None
    assert not plan.manifest()['previous_work_or_cost_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('flow',[False,True])
def test_lifetime_input_plan_requires_the_existing_worker_analysis_source_flags(version,flow):
    p,k=args(version)
    _,_,p[3]=candidate_session(version,slot='lif12',include_flow=flow,include_scheduler=False)
    p[2]['identity_session_sha256']=p[3]['private_files'][session_paths('lif12')[1]]['sha256']
    with pytest.raises(ValueError,match='CURRENT_SESSION_UNMATCHED'):SglangReuseARetryInputPlan(*p,**k)
