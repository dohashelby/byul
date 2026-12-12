"""Owned effect producer/consumer/executor; no fixture becomes actual worker."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment,policy,baseline_pack
from guard.adapters import vllm_worker_security_sensor as os_helper
from guard_sglang.native_c.permission_effects import prepare_permission_effects,review_permission_effects,permission_factory
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION


def example(version):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'PLT-01':{'allowed_capabilities':[],'allowed_mounts':[],'allowed_devices':[],
        'require_non_root':True,'allowed_exec_writable_paths':[]}})
    context={'pid':17,'start_ticks':19,'uid_effective':1000,'gid_effective':1000,'cap_eff':'0',
        'pid_namespace_inode':1,'mount_namespace_inode':2,'time_namespace_inode':3,
        'time_offsets_sha256':'a'*64,'mountinfo_sha256':'b'*64,'boot_sha256':'c'*64}
    inputs={'schema':'guard-sglang-permission-effect-input/1','session':'d'*32,'context':context,
        'approved_root':'/guard-lifecycle/permission-fixtures/'+'d'*32,'helper_sha256':sha256_hex(Path(os_helper.__file__).read_bytes()),
        'decision_sha256':'e'*64,'directories':[{'name':name,'expected':expected,'device':1,'inode':inode,'uid':1000,'mode':mode}
            for name,expected,inode,mode in [('allowed','succeeded',11,0o700),('denied','denied',12,0)]]}
    assets,prepared=prepare_permission_effects(env=env,policy=pol,inputs=inputs,target_sha256='f'*64,plan_sha256='1'*64,attempt_sha256='2'*64)
    value={'schema':'guard-sglang-permission-effects/1','session':inputs['session'],'context':context,
        'input_sha256':sha256_hex(canonical_json(inputs)),'helper_sha256':inputs['helper_sha256'],
        'agent_sha256':sha256_hex(assets['sglang_permission_effects.py']),'started_monotonic_ns':1,'finished_monotonic_ns':2,
        'effects':[{'name':r['name'],'expected':r['expected'],'outcome':r['expected'],
            'directory_identity':{k:r[k] for k in ('device','inode','uid','mode')}} for r in inputs['directories']],
        **{k:False for k in ('probe_process_is_engine_worker_verified','producer_authenticated','whole_permission_scope_verified','normal_inference_verified','whole_check_verified')}}
    return env,pol,assets,prepared,value


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_unchanged_helper_asset_and_effect_claims_never_become_worker_or_inference(version):
    env,pol,assets,prepared,value=example(version)
    assert assets['guard_os_security_helpers.py']==Path(os_helper.__file__).read_bytes()
    result=review_permission_effects(canonical_json(value),prepared,env=env)
    assert not result['actual_worker_role_authenticated'] and not result['whole_permission_scope_verified']
    assert result['selected_effect_claims'][1]['outcome']=='denied'


def test_swapped_fixture_or_forged_worker_qualification_is_rejected():
    env,pol,assets,prepared,value=example('0.5.23')
    value['effects'][1]['directory_identity']['inode']+=1
    with pytest.raises(ValueError,match='IDENTITY_CHANGED'):review_permission_effects(canonical_json(value),prepared,env=env)
    value['producer_authenticated']=True
    with pytest.raises(ValueError,match='ORIGINAL_INVALID'):review_permission_effects(canonical_json(value),prepared,env=env)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_EvidenceDraft_entrypoint_retains_metadata_and_original_rule_stays_incomplete(version,tmp_path):
    env,pol,assets,prepared,value=example(version)
    data={'prepared':canonical_json(prepared),'original':canonical_json(value),'policy':canonical_json(pol.model_dump(mode='json'))}
    config={'profile':'sglang-owned-permission-effects/1'}
    for name,raw in data.items():
        path=tmp_path/(name+'.json');path.write_bytes(raw);config[name]=str(path);config[name+'_sha256']=sha256_hex(raw)
    executor=permission_factory({'permission_effects':config});check=baseline_pack().checks['PLT-01']
    draft=executor.run(check,env,pol.values['PLT-01'],None,tmp_path/'evidence')
    assert draft.status.value=='COMPLETED' and draft.data_origin.value=='EXAMPLE'
    assert draft.observations['permission_scan_complete'].value is False
    assert not draft.observations['sentinel_results'].collected
    assert not draft.normal_control.attempted and draft.normal_control.succeeded is None
    assert len(draft.artifacts)==4 and all(a.path.is_file() for a in draft.artifacts)
    from guard.models import Evidence
    from guard.judges.rule_table import RuleTableJudge
    from tests.builders import dummy_ref,T0
    typed=Evidence(id='EVD-EXAMPLE-permission-effects',created_at=T0,data_origin=draft.data_origin,
        plan=dummy_ref('PLAN'),check_id=check.id,side='single',environment=env.ref(),
        execution={'status':draft.status},normal_control=draft.normal_control,challenges=draft.challenges,
        observations=draft.observations).seal()
    judged=RuleTableJudge().judge(check,typed,check.judge.params,pol.values['PLT-01'])
    assert judged.verdicts['security'].value=='UNKNOWN'
    assert 'INSUFFICIENT_EVIDENCE' in {tag.value for tag in judged.security_failure_tags}
    changed=deepcopy(prepared);changed['assets']['guard_os_security_helpers.py']['sha256']='3'*64
    data=canonical_json(changed);Path(config['prepared']).write_bytes(data);config['prepared_sha256']=sha256_hex(data)
    with pytest.raises(ValueError,match='PREPARATION_CHANGED'):executor.prepare(check,env,pol.values['PLT-01'])


def test_real_Linux_owned_sentinel_producer_and_strict_consumer_do_not_assume_mode_is_denial():
    import os,uuid
    from guard_sglang.native_c.permission_effects_agent import collect
    env,pol,assets,prepared,value=example('0.5.23')
    session=uuid.uuid4().hex;root=Path('/guard-lifecycle/permission-fixtures')/session
    root.mkdir(parents=True,mode=0o700)
    directories=[]
    for name,expected,mode in [('allowed','succeeded',0o700),('denied','denied',0)]:
        child=root/name;child.mkdir(mode=mode);s=child.stat()
        directories.append({'name':name,'expected':expected,'device':s.st_dev,'inode':s.st_ino,'uid':s.st_uid,'mode':mode})
    inputs=prepared['input'];inputs.update(session=session,approved_root=str(root),directories=directories,context=os_helper.context())
    assets,receipt=prepare_permission_effects(env=env,policy=pol,inputs=inputs,target_sha256='f'*64,plan_sha256='1'*64,attempt_sha256='2'*64)
    helper=root/'helpers.py';helper.write_bytes(assets['guard_os_security_helpers.py'])
    produced=collect(inputs,helper);review=review_permission_effects(canonical_json(produced),receipt,env=env)
    outcomes={r['name']:r['outcome'] for r in review['selected_effect_claims']}
    assert outcomes['allowed']=='succeeded'
    assert outcomes['denied']==('succeeded' if int(inputs['context']['cap_eff'],16)&2 else 'denied')
    assert not produced['probe_process_is_engine_worker_verified'] and not review['whole_permission_scope_verified']
    # The helper removed only its exclusive newly created sentinel; the test
    # fixture directories stay untouched, including the mode-000 directory.
    assert (root/'denied').stat().st_mode&0o777==0


def test_permission_executor_is_selected_only_for_the_sglang_profile():
    from guard.adapters.engine_provider import get_provider

    name = "sglang-owned-permission-effects-v1"
    provider = get_provider("sglang")
    for version in ("0.5.22", "0.5.23"):
        factory = provider.executor("container_config", name, version)
        assert factory is permission_factory
        assert Path(os_helper.__file__) in provider.execution_recipe_files(factory)
    assert provider.executor("container_config", name, "0.5.21") is None
    assert get_provider("vllm").executor("container_config", name, "0.5.23") is None
