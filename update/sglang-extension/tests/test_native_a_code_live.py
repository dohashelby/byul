"""SUP08 prepared live API with own metadata; no network or engine execution."""
from copy import deepcopy
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest
from guard.models import canonical_json,sha256_hex,Ref,DataOrigin
from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory,evidence_contract
from guard_sglang.native_a.sglang_reuse_a_field_inputs import prepare_field_inputs
from guard_sglang.native_a.sglang_reuse_a_field_review import case_binding,review_field_trials
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseACohortNativeOriginal
from guard_sglang.native_a.sglang_reuse_a_code_collection import (
    SglangReuseACodeTrialCollector,SglangReuseACodePathCapture,code_field_paths,code_path_verified,prepare_code_cohort)
from test_native_a_exact_asgi import fixture
from test_native_a_field_inputs import check,values
from test_native_a_field_review import trial
from test_native_a_live_target import selection,target


def setup(tmp_path,version='0.5.23',*,use_live_target=False,scope_updates=None):
    _,expected,originals,caps=trial(version)
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='sup08')
    scope=deepcopy(fixture(version)[0].scope)
    scope['identity_session_sha256']=prepared['private_files']['input-path-sup08-key.json']['sha256']
    if scope_updates:scope.update(scope_updates)
    plan=prepare_field_inputs(check('SUP-08'),values('SUP-08'),scope,model_alias='owned-model')
    selected={n:{**scope,'attempt_id':scope['attempt_id']+'/'+n} for n,(_,phase) in plan.cases.items() if phase!='challenge'}
    prepared=prepare_code_cohort(prepared,check('SUP-08'),values('SUP-08'),scope)
    mode=selection() if use_live_target else None
    if mode is not None:expected={**expected,'target_sha256':mode.reference_sha256}
    for name in originals:
        if mode is not None:
            rows=[json.loads(line) for line in originals[name].splitlines()]
            for row in rows:
                row['target']=target('2026-12-05T12:00:09Z')
                row['recorded_at']=('2026-12-05T12:05:00Z' if len(rows)==2 and row['phase']=='final'
                                    else '2026-12-05T12:00:10Z')
            originals[name]=b'\n'.join(canonical_json(row) for row in rows)
        caps[name]=replace(caps[name],case_binding_sha256=case_binding(plan,name,expected),journal_sha256=sha256_hex(originals[name]))
    events=[]
    def send(request):
        events.append('send:'+request.case_id)
        assert request.body_sha256==sha256_hex(canonical_json(plan.build_body(request.case_id)))
        assert request.case_binding_sha256==case_binding(plan,request.case_id,expected)
        return SglangReuseAFieldCaseOriginal(originals[request.case_id],caps[request.case_id])
    def seal(actual,normal):
        events.append('seal-once');assert tuple(normal)==tuple(selected)
        return None  # Missing actual source packet cannot borrow the prefilled receipt.
    def approve(**kwargs):pytest.fail('approval requested without actual native source original')
    collector=SglangReuseACodeTrialCollector(prepared,check('SUP-08'),values('SUP-08'),expected=expected,
        image_sha256='f'*64,send_case=send,capture_native=seal,verify_normal=approve,
        private_session_original=private['input-path-sup08-key.json'],target_identity=mode)
    def path_capture(actual):
        events.append('path')
        return SglangReuseACodePathCapture(actual.scope_sha,sha256_hex(canonical_json(code_field_paths(actual))),
            actual.scope['gateway_source_sha256'],actual.scope['source_manifest_sha256'],'f'*64,
            expected['runtime_policy_sha256'],expected['principal_sha256'],'e'*64)
    config=dict(scope=scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',expected=expected,
        collector=collector,path_capture=path_capture,local_example=True,target_identity=mode)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(scope['environment_ref']))
    return plan,config,env,events,originals,caps


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_preparer_has_only_source_bound_normals_and_no_challenge_or_extra_selection_permit(version,tmp_path):
    plan,config,env,events,*_=setup(tmp_path,version)
    prepared=config['collector'].prepared
    assert set(prepared['cohort_selection_scopes'])=={'0-before','0-after','1-before','1-after'}
    assert all(s=={**plan.scope,'attempt_id':plan.scope['attempt_id']+'/'+name}
        for name,s in prepared['cohort_selection_scopes'].items())
    with pytest.raises(ValueError):prepare_code_cohort(prepared,check('SUP-08'),values('SUP-08'),
        {**plan.scope,'identity_session_sha256':'0'*64})
    assert events==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('live',[False,True])
def test_actual_factory_once_only_case_collection_and_final_seal_preserve_missing_code_approval(version,live,tmp_path):
    plan,config,env,events,originals,caps=setup(tmp_path,version,use_live_target=live)
    create=executor_factory('input_validation','sglang-owned-strict-code-selection',version)
    executor=create({'sglang_owned_strict_code_live':config})
    assert executor.prepare(check('SUP-08'),env,values('SUP-08')).manifest()['challenge_input_ready'] is True
    assert events==[]
    draft=executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'draft')
    assert events==['path']+['send:'+n for n in plan.cases]+['seal-once']
    assert len(config['collector'].captures)==6
    assert all(c.normal_code_receipt_sha256 is None for c in config['collector'].captures.values())
    assert draft.data_origin==DataOrigin.EXAMPLE and draft.normal_control.succeeded is None
    assert not draft.observations['code_selection_final_code_verified'].value
    assert not draft.observations['code_selection_confirmed_violations'].collected
    report=json.loads(draft.artifacts[0].path.read_bytes())
    assert report['strict_scope_closed'] is False and report['resolved_fields']==[]
    assert report['collection']['events'][-1]['code']=='native_cohort_or_code_approval_unavailable'
    assert report['allowed_profile_tested'] is report['conditional_allowed_profile']['allowed_profile_tested'] is False
    assert 'hello' not in draft.artifacts[0].path.read_text() and 'EXAMPLE-owned-actor' not in draft.artifacts[0].path.read_text()
    with pytest.raises(ValueError,match='ORIGINAL_COLLECTION_UNAVAILABLE'):
        executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'second')
    assert len([e for e in events if e.startswith('send:')])==6 and events.count('seal-once')==1


@pytest.mark.parametrize('damage',['collector-json','path-json','source-verifier','policy','actor','cohort','extra'])
def test_live_configuration_mismatch_fails_before_any_source_path_or_sender(damage,tmp_path):
    plan,config,env,events,*_=setup(tmp_path)
    if damage=='collector-json':config['collector']={'declared':True}
    elif damage=='path-json':config['path_capture']={'declared':True}
    elif damage=='source-verifier':config['collector'].verify_normal=None
    elif damage=='policy':config['policy_values_sha256']='0'*64
    elif damage=='actor':config['expected']={**config['expected'],'principal_sha256':'0'*64}
    elif damage=='cohort':config['collector'].prepared['cohort_selection_scopes']['0-before']['attempt_id']+='-other'
    else:config['producer_authenticated']=True
    with pytest.raises(ValueError):executor_factory('input_validation','sglang-owned-strict-code-selection','0.5.23')(
        {'sglang_owned_strict_code_live':config})
    assert events==[]


@pytest.mark.parametrize('damage',['missing','image','policy','source','fields'])
def test_unqualified_or_unmatched_installed_source_capture_prevents_dispatch(damage,tmp_path):
    plan,config,env,events,*_=setup(tmp_path)
    original=config['path_capture'];cap=original(plan);events.clear()
    if damage=='missing':cap=None
    elif damage=='image':cap=replace(cap,image_sha256='0'*64)
    elif damage=='policy':cap=replace(cap,runtime_policy_sha256='0'*64)
    elif damage=='source':cap=replace(cap,native_source_manifest_sha256='0'*64)
    else:cap=replace(cap,field_paths_sha256='0'*64)
    config['path_capture']=lambda p:cap
    executor=executor_factory('input_validation','sglang-owned-strict-code-selection','0.5.23')(
        {'sglang_owned_strict_code_live':config})
    with pytest.raises(ValueError):executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'draft')
    assert events==[] and not config['collector'].attempted


def test_original_saved_exact_target_review_and_new_live_target_contract_stay_separate(tmp_path):
    plan,config,env,events,originals,caps=setup(tmp_path,use_live_target=True)
    for name in caps:
        if not name.endswith('challenge'):caps[name]=replace(caps[name],normal_code_receipt_sha256='e'*64)
    legacy=review_field_trials(plan,originals,expected=config['expected'],verify_capture=lambda **kw:caps[kw['case_id']])
    current=review_field_trials(plan,originals,expected=config['expected'],verify_capture=lambda **kw:caps[kw['case_id']],
        target_identity=config['target_identity'])
    assert legacy['resolved_fields']==[] and current['resolved_fields']==plan.fields
    assert current['whole_scope_complete'] is False


def test_unqualified_native_original_is_retained_privately_and_only_its_hash_is_reported(tmp_path):
    plan,config,env,events,*_=setup(tmp_path)
    raw=b'OWNED-PRIVATE-UNQUALIFIED-SOURCE-ORIGINAL'
    original=SglangReuseACohortNativeOriginal(raw,{})
    config['collector'].capture_native=lambda *args:original
    executor=executor_factory('input_validation','sglang-owned-strict-code-selection','0.5.23')(
        {'sglang_owned_strict_code_live':config})
    draft=executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'draft')
    assert config['collector']._native_original is original
    report=json.loads(draft.artifacts[0].path.read_bytes())
    assert report['collection']['native_original_reference']==dict(input_packet_sha256=sha256_hex(raw))
    assert raw not in draft.artifacts[0].path.read_bytes()
    assert not draft.observations['code_selection_final_code_verified'].value


def test_source_qualifier_exception_does_not_expose_its_private_message_or_dispatch(tmp_path):
    _,config,env,events,*_=setup(tmp_path)
    def unavailable(plan):raise ValueError('PRIVATE-SOURCE-MESSAGE-NEVER-EXPORT')
    config['path_capture']=unavailable
    executor=executor_factory('input_validation','sglang-owned-strict-code-selection','0.5.23')(
        {'sglang_owned_strict_code_live':config})
    with pytest.raises(ValueError,match='SGLANG_CODE_LIVE_PATH_UNQUALIFIED') as caught:
        executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'draft')
    assert 'PRIVATE-SOURCE' not in str(caught.value) and events==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_live_selected_factory_original_Guard_EVD_RES_RPT_keeps_evidence_failure_not_violation(version,tmp_path,*,setup_provider=None):
    from guard.models import Environment,Policy,Plan,Pack,Evidence,utcnow
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    definition=check('SUP-08')
    pack=Pack(manifest=dict(pack_id='PACK-A-CODE-EXAMPLE',revision=1,engines=['sglang'],
        checks=['SUP-08'],files_sha256=[],review={'status':'DRAFT'}),checks={'SUP-08':definition})
    env=Environment(id='ENV-A-CODE-EXAMPLE',data_origin='EXAMPLE',engine={'name':'sglang','version':version}).seal()
    policy=Policy(id='POL-A-CODE-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),
        values={'SUP-08':values('SUP-08')}).seal()
    official=Plan(id='PLAN-A-CODE-EXAMPLE',data_origin='EXAMPLE',mode='audit',
        inputs={'pack':pack.ref(),'policy':policy.ref(),'environments':[env.ref()]},inventory_complete={'SUP':False},
        items=[dict(check_id='SUP-08',check_revision=definition.revision,applicability='UNDETERMINED',
            reason='Own metadata collection contract, no field source admission',selected=True,priority='HIGH')]).seal()
    plan,config,_,events,*_=(setup_provider or setup)(tmp_path,version,scope_updates=dict(
        plan_ref=official.ref().model_dump(mode='json'),policy_ref=policy.ref().model_dump(mode='json'),
        environment_ref=env.ref().model_dump(mode='json'),attempt_id='EXAMPLE-code-live'))
    executor=executor_factory('input_validation','sglang-owned-strict-code-selection',version)(
        {'sglang_owned_strict_code_live':config})
    draft=executor.run(definition,env,values('SUP-08'),None,tmp_path/'draft')
    store=Store(tmp_path/'store')
    for obj in (env,policy,official):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes())
        artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
            collected_at=utcnow(),collector=item.collector))
    evidence=Evidence(id='EVD-A-CODE-EXAMPLE',data_origin=draft.data_origin,plan=official.ref(),check_id='SUP-08',
        side='single',environment=env.ref(),execution=dict(status=draft.status,attempt_id='EXAMPLE-code-live',
            executor=dict(name=executor.name,version=executor.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evidence)
    result=judge_evidence(definition,evidence,policy,utcnow(),plan=official);store.put(result)
    report=build_report(store,pack,official,as_of=result.as_of,attempt_id='EXAMPLE-code-live',
        evidence=[evidence],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert result.data_origin==result.verification_level==DataOrigin.EXAMPLE
    assert report.execution_attempt_id=='EXAMPLE-code-live'
    assert evidence.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert next(r for r in report.by_check if r.check_id=='SUP-08').single.security=='FAIL'
    assert store.verify()==[]
    assert events==['path']+['send:'+n for n in plan.cases]+['seal-once']
