"""Selected installed factory + existing EXAMPLE coordinator, no engine calls."""
from copy import deepcopy
from types import SimpleNamespace
import json,subprocess,sys
import pytest
from guard.models import ExecStatus,DataOrigin
from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory
from guard_sglang.provider import SGLangProvider
from test_native_a_sampling_phases import coordinator


def config(c):
    return {'sglang_owned_sampling_phases':dict(expected=c.expected,provide_phase=c.provide,activate=c.activate,seal=c.seal)}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_factory_executes_existing_order_and_version_bound_original_artifacts(version,tmp_path):
    original,check,env,values,log=coordinator(tmp_path,version)
    select = SGLangProvider().executor('sampling_validation', 'sglang-owned-two-phase-sampling', version)
    assert callable(select)
    exe=select(config(original));assert log==[] and exe.selected_version==version
    draft=exe.run(check,env,values,None,tmp_path/'selected')
    assert draft.status==ExecStatus.COMPLETED and draft.data_origin==DataOrigin.EXAMPLE
    assert log==['provide-core','activate-core','run-core','seal-core','provide-exposed','activate-exposed','run-exposed','seal-exposed']
    artifact=json.loads(draft.artifacts[-1].path.read_bytes());assert artifact['automatic_retries']==0
    assert not artifact['whole_check_verified'] and not draft.observations['runner_consumption_verified'].collected
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):exe.run(check,env,values,None,tmp_path/'again')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_other_release_is_rejected_before_any_provide_install_or_request(version,tmp_path):
    original,check,env,values,log=coordinator(tmp_path,version)
    exe=executor_factory('sampling_validation','sglang-owned-two-phase-sampling',version)(config(original))
    bad=SimpleNamespace(engine=SimpleNamespace(name='sglang',version='0.5.22' if version=='0.5.23' else '0.5.23'))
    with pytest.raises(ValueError,match='EXECUTOR_SCOPE_INVALID'):exe.run(check,bad,values,None,tmp_path/'bad')
    assert log==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['callback-name','extra','missing','JSON-expected'])
def test_no_callback_or_authority_is_loaded_from_configuration_strings(version,damage,tmp_path):
    original,*_=coordinator(tmp_path,version);spec=config(original);entry=spec['sglang_owned_sampling_phases']
    if damage=='callback-name':entry['activate']='module:call'
    elif damage=='extra':entry['local_example']=False
    elif damage=='missing':entry.pop('seal')
    else:entry['expected']='DECLARED source is not authority'
    with pytest.raises(ValueError):executor_factory('sampling_validation','sglang-owned-two-phase-sampling',version)(spec)


def test_selector_is_lazy_and_does_not_import_engine_or_install_observers():
    code="from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory; import sys; assert executor_factory('sampling_validation','sglang-owned-two-phase-sampling','0.5.23'); assert not any(n=='torch' or n=='sglang' or n.startswith(('torch.','sglang.')) for n in sys.modules); assert executor_factory('sampling_validation','unselected','0.5.23') is None"
    result=subprocess.run([sys.executable,'-I','-c',code],capture_output=True)
    assert result.returncode==0,result.stderr


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_factory_original_Guard_EVD_RES_RPT_retains_insufficiency(version,tmp_path):
    from guard.models import Environment,Policy,Plan,Pack,Evidence,utcnow,canonical_json,sha256_hex
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    from test_native_a_sampling_trials import definition,values as policy_values
    check=definition();values=policy_values('REQ-10')
    pack=Pack(manifest=dict(pack_id='PACK-A-ENTRY-EXAMPLE',revision=1,engines=['sglang'],checks=['REQ-10'],
        files_sha256=[],review={'status':'DRAFT'}),checks={'REQ-10':check})
    env=Environment(id='ENV-A-ENTRY-EXAMPLE',data_origin='EXAMPLE',engine=dict(name='sglang',version=version)).seal()
    policy=Policy(id='POL-A-ENTRY-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'REQ-10':values}).seal()
    plan=Plan(id='PLAN-A-ENTRY-EXAMPLE',data_origin='EXAMPLE',mode='audit',
        inputs=dict(pack=pack.ref(),policy=policy.ref(),environments=[env.ref()]),inventory_complete={'REQ':False},
        items=[dict(check_id='REQ-10',check_revision=check.revision,applicability='UNDETERMINED',
            reason='EXAMPLE selected phased factory',selected=True,priority='HIGH')]).seal()
    refs=dict(plan_ref=plan.ref().model_dump(mode='json'),policy_ref=policy.ref().model_dump(mode='json'),
        environment_ref=env.ref().model_dump(mode='json'))
    c,_,_,_,log=coordinator(tmp_path,version,environment=env,check_override=check,scope_refs=refs)
    exe=executor_factory('sampling_validation','sglang-owned-two-phase-sampling',version)(config(c))
    draft=exe.run(check,env,values,None,tmp_path/'selected-Guard')
    assert draft.status==ExecStatus.COMPLETED and log[-1]=='seal-exposed'
    store=Store(tmp_path/'store')
    for obj in (env,policy,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes())
        artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
            collected_at=utcnow(),collector=item.collector))
    evidence=Evidence(id='EVD-A-ENTRY-EXAMPLE',data_origin=draft.data_origin,plan=plan.ref(),check_id='REQ-10',
        side='single',environment=env.ref(),execution=dict(status=draft.status,attempt_id='EXAMPLE-selected-phases',
            executor=dict(name=exe.name,version=exe.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evidence);result=judge_evidence(check,evidence,policy,utcnow(),plan=plan);store.put(result)
    report=build_report(store,pack,plan,as_of=result.as_of,attempt_id='EXAMPLE-selected-phases',evidence=[evidence],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert result.data_origin==result.verification_level==DataOrigin.EXAMPLE
    assert evidence.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert store.verify()==[]
