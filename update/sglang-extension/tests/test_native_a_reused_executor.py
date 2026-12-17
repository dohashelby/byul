"""Real readonly Runtime validator/record ABI + owned EXAMPLE judge contracts.

No server, HTTP sender, real engine or GPU is run. Typed qualifications below
are expressly unit specimens, never current target/actor or field evidence.
"""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
import pytest

from guard.models import canonical_json,sha256_hex,Ref,DataOrigin
from guard_sglang.native_a.sglang_reuse_a_field_inputs import prepare_field_inputs
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture,case_binding
from guard_sglang.native_a.sglang_reuse_a_reused_executor import (
    SglangReuseAStrictReusedInputExecutor,SglangReuseAReusedPathCapture,SglangReuseAReusedViolationCapture,
    SglangReuseANormalInputCapture,reused_field_paths,normal_input_receipt,review_reused_trials)
from test_native_a_field_inputs import check,values,token_fixture
from test_native_a_exact_asgi import fixture


def trial(tmp_path,version='0.5.23',*,scope=None,identifier='REQ-08'):
    from serving_runtime.policy.policy import load_policy
    from serving_runtime.gateway.validator import validate_request
    from serving_runtime.gateway.request_records import RequestRecords
    root=Path(__file__).resolve().parents[3]
    policy=json.loads((root/'runtime/examples/mvp/policy-v1.2-default-sampling.json').read_bytes())
    policy.update(allowed_models=['owned-model'],target_id='EXAMPLE-target')
    path=tmp_path/'owned-runtime-policy.json';path.write_bytes(canonical_json(policy))
    state=load_policy(path);assert state.ok and state.policy.profile=='default'
    scope=deepcopy(scope or fixture(version)[0].scope)
    if identifier not in {'REQ-08','SUP-08'}:raise ValueError('OWNED_FIXTURE_CHECK_INVALID')
    control=token_fixture(scope) if identifier=='REQ-08' else None
    plan=prepare_field_inputs(check(identifier),values(identifier),scope,model_alias='owned-model',token_fixture=control)
    target={'instance_id':'EXAMPLE'}
    expected=dict(environment='S',run_id='EXAMPLE-run',observation_session_id='EXAMPLE-session',
        target_id='EXAMPLE-target',target_sha256=sha256_hex(canonical_json(target)),
        runtime_policy_sha256=state.sha256,principal_sha256=sha256_hex(b'EXAMPLE-owned-actor'))
    recorder=RequestRecords(tmp_path/'owned-runtime-records',expected['observation_session_id'],lambda:state,
        'sglang',environment='S',run_id=expected['run_id'],target_context=lambda:target)
    originals,caps={},{}
    for number,(name,(index,phase)) in enumerate(plan.cases.items(),1):
        body=plan.build_body(name);decision=validate_request(canonical_json(body),'application/json',state)
        if phase=='challenge':
            if identifier=='SUP-08':
                assert decision.reason_code=='CODE_SELECTION_FIELD' and decision.rule_id=='request_code_selection'
                assert decision.message==plan.fields[index]
            else:
                root=plan.fields[index].split('.')[0]
                assert (decision.result,decision.http_status,decision.reason_code)==('INVALID',400,'UNSUPPORTED_FIELD')
                assert decision.rule_id==('token_id_input' if root in {'input_ids','prompt_token_ids'} else None)
                assert decision.message=='unsupported field(s): '+root
        else:assert decision.result=='ALLOWED'
        rid=f'{number:032x}'
        recorder.clear_context('POST '+plan.scope['path']);recorder.bind_context(state)
        recorder.set_auth({'state':'authenticated','principal_id':'EXAMPLE-owned-actor','roles':['EXAMPLE']})
        rows=[]
        if phase!='challenge':
            rows.append(recorder.build('started',rid,decision,attempted=False,backend_receipt='not_available',
                                       response='none',error_code=None))
        rows.append(recorder.build('final',rid,decision,attempted=phase!='challenge',backend_receipt='not_available',
            response='none' if phase=='challenge' else 'completed',error_code=None,http_start_status=decision.http_status,
            final_outcome=decision.reason_code if phase=='challenge' else 'completed'))
        raw=b'\n'.join(canonical_json(row) for row in rows);originals[name]=raw
        caps[name]=SglangReuseAFieldCapture(case_binding(plan,name,expected),sha256_hex(raw),sha256_hex(rid.encode()),
            scope['gateway_source_sha256'],sha256_hex(('EXAMPLE-verify-'+name).encode()),
            sha256_hex(('EXAMPLE-attempt-'+name).encode()),decision.http_status,True,
            sha256_hex(('EXAMPLE-response-'+name).encode()),normal_input_receipt_sha256=(
                sha256_hex(('EXAMPLE-native-input-'+name).encode()) if phase!='challenge' else None),
            normal_tokenized_length=17 if phase!='challenge' else None)
    if identifier=='REQ-08':
        pathcap=SglangReuseAReusedPathCapture(plan.scope_sha,sha256_hex(canonical_json(reused_field_paths(plan))),
            scope['gateway_source_sha256'],scope['source_manifest_sha256'],state.sha256,expected['principal_sha256'],
            control.response_sha256,control.source_receipt_sha256,'f'*64)
    else:
        from guard_sglang.native_a.sglang_reuse_a_code_collection import SglangReuseACodePathCapture,code_field_paths
        pathcap=SglangReuseACodePathCapture(plan.scope_sha,sha256_hex(canonical_json(code_field_paths(plan))),
            scope['gateway_source_sha256'],scope['source_manifest_sha256'],'f'*64,state.sha256,expected['principal_sha256'],'e'*64)
    return plan,expected,originals,caps,pathcap


def executor(plan,expected,originals,caps,pathcap,*,violations=()):
    return SglangReuseAStrictReusedInputExecutor(plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',
        expected=expected,collector=lambda prepared:originals,token_fixture=plan.fixture,
        verify_capture=lambda **kw:caps[kw['case_id']],path_capture=pathcap,violation_captures=violations,local_example=True)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_default_runtime_abi_all_selected_roots_and_source_qualified_example_normal_contrasts(version,tmp_path):
    plan,expected,originals,caps,pathcap=trial(tmp_path,version)
    result=review_reused_trials(plan,originals,expected=expected,verify_capture=lambda **kw:caps[kw['case_id']],path_capture=pathcap)
    assert result['matrix_complete'] is True and len(result['trials'])==9
    assert result['resolved_fields']==plan.fields and result['reused_input_state']=='rejected'
    assert result['producer_authenticated'] is result['actual_device_consumption_verified'] is False
    assert b'1234567' not in canonical_json(result) and b'2345678' not in canonical_json(result)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=executor(plan,expected,originals,caps,pathcap).run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    assert draft.data_origin==DataOrigin.EXAMPLE
    assert all(row.attempted for row in draft.challenges)
    assert draft.normal_control.succeeded is True
    assert all(row.collected for row in draft.observations.values())
    matrix=draft.observations['reused_input_trials'].value
    assert len(matrix)==len(plan.fields) and all(row['qualified_frontend_response_identity'] is True for row in matrix)
    assert all(len(row['trials'])==3 for row in matrix)


@pytest.mark.parametrize('damage',['path','json-path','normal','same-length','missing-case','actor','policy','profile','unrelated-rejection'])
def test_missing_or_wrong_source_normal_actor_policy_profile_specimen_and_reason_keep_matrix_incomplete(damage,tmp_path):
    plan,expected,originals,caps,pathcap=trial(tmp_path)
    if damage=='path':pathcap=None
    if damage=='json-path':pathcap=pathcap.__dict__
    if damage=='normal':caps['0-before']=replace(caps['0-before'],normal_input_receipt_sha256=None)
    if damage=='same-length':caps['0-before']=replace(caps['0-before'],normal_tokenized_length=len(plan.fixture.token_ids))
    if damage=='missing-case':del originals['0-challenge']
    if damage in {'actor','policy','profile','unrelated-rejection'}:
        row=json.loads(originals['0-challenge'])
        if damage=='actor':row['auth']['state']='not_evaluated'
        if damage=='policy':row['policy']['sha256']='0'*64
        if damage=='profile':row['policy']['profile']='zeroday-lab'
        if damage=='unrelated-rejection':row['decision']['message']='unsupported field(s): temperature'
        originals['0-challenge']=canonical_json(row)
        caps['0-challenge']=replace(caps['0-challenge'],journal_sha256=sha256_hex(originals['0-challenge']))
    result=review_reused_trials(plan,originals,expected=expected,verify_capture=lambda **kw:caps[kw['case_id']],path_capture=pathcap)
    assert result['matrix_complete'] is False and result['reused_input_state']=='unknown'


def test_source_path_cannot_borrow_another_source_policy_or_fixture(tmp_path):
    plan,expected,originals,caps,pathcap=trial(tmp_path)
    for key in ('native_source_manifest_sha256','runtime_policy_sha256','tokenizer_response_sha256'):
        with pytest.raises(ValueError,match='PATH_CAPTURE_BINDING_INVALID'):
            review_reused_trials(plan,originals,expected=expected,path_capture=replace(pathcap,**{key:'0'*64}))


def normal_example():
    row=dict(case_id='0-before',normal_shape_reported=True,validation_create_object_correspondence=True,
        normal_input_transfer_gap=None,normal_tokenized_length=17,normal_scheduler_length=17,
        python_code_candidates=[{'source_sha256':'1'*64}],native_membership_binding={
            'scope_sha256':'2'*64,'record_sha256':'3'*64,'producer_authenticated':False})
    row['candidate_sha256']=sha256_hex(canonical_json(row))
    data=dict(schema='guard-sglang-normal-code-candidates/1',version='0.5.23',scope_sha256='2'*64,
              source_original_sha256='4'*64,cases=[row])
    cap=SglangReuseANormalInputCapture('0.5.23','5'*64,'2'*64,row['candidate_sha256'],'4'*64,'6'*64,'7'*64,'8'*64,'9'*64)
    kwargs=dict(case_id='0-before',case_binding_sha256='5'*64,expected_source_manifest_sha256='6'*64,
                expected_runtime_policy_sha256='7'*64,expected_principal_sha256='8'*64)
    return data,cap,kwargs


def test_normal_input_receipt_uses_actual_path_count_and_source_without_weight_code_or_gpu_approval():
    data,cap,kwargs=normal_example()
    assert normal_input_receipt(data,**kwargs)['normal_input_receipt_sha256'] is None
    result=normal_input_receipt(data,verify_capture=lambda **kw:cap,**kwargs)
    assert result['normal_tokenized_length']==17 and len(result['normal_input_receipt_sha256'])==64
    assert result['actual_device_consumption_verified'] is result['actual_model_revision_verified'] is False
    with pytest.raises(ValueError,match='SOURCE_BINDING_INVALID'):
        normal_input_receipt(data,verify_capture=lambda **kw:replace(cap,principal_sha256='0'*64),**kwargs)
    changed=deepcopy(data);changed['cases'][0]['normal_scheduler_length']=16
    changed['cases'][0]['candidate_sha256']=sha256_hex(canonical_json({k:v for k,v in changed['cases'][0].items() if k!='candidate_sha256'}))
    assert normal_input_receipt(changed,**kwargs)['normal_input_receipt_sha256'] is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['qualified-unit-contract','missing-authority','independent-violation-unit-contract',
                                'collection-error-independent-violation-unit-contract','collection-error-no-violation'])
def test_original_rule_evd_res_report_contract_is_example_only_and_preserves_missing_and_confirmed_failures(
        tmp_path,version,mode):
    from guard.models import Environment,Policy,Plan,Pack,Evidence,utcnow
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    definition=check('REQ-08')
    pack=Pack(manifest=dict(pack_id='PACK-A-REUSED-EXAMPLE',revision=1,engines=['sglang'],
        checks=['REQ-08'],files_sha256=[],review={'status':'DRAFT'}),checks={'REQ-08':definition})
    env=Environment(id='ENV-A-REUSED-EXAMPLE',data_origin='EXAMPLE',engine={'name':'sglang','version':version}).seal()
    pol=Policy(id='POL-A-REUSED-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),
               values={'REQ-08':values('REQ-08')}).seal()
    plan_object=Plan(id='PLAN-A-REUSED-EXAMPLE',data_origin='EXAMPLE',mode='audit',
        inputs={'pack':pack.ref(),'policy':pol.ref(),'environments':[env.ref()]},inventory_complete={'REQ':False},
        items=[dict(check_id='REQ-08',check_revision=definition.revision,applicability='UNDETERMINED',
                    reason='Owned EXAMPLE pipeline contract, not field qualification',selected=True,priority='MEDIUM')]).seal()
    scope=deepcopy(fixture(version)[0].scope)
    scope.update(plan_ref=plan_object.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),
                 environment_ref=env.ref().model_dump(mode='json'))
    plan,expected,originals,caps,pathcap=trial(tmp_path,version,scope=scope)
    violations=()
    if 'independent-violation-unit-contract' in mode:
        violations=(SglangReuseAReusedViolationCapture(plan.scope_sha,plan.fields[0],
            case_binding(plan,'0-challenge',expected),'a'*64),)
    ex=executor(plan,expected,originals,caps,pathcap,violations=violations)
    if mode!='qualified-unit-contract':ex.verify_capture=None;ex.path_capture=None
    if mode.startswith('collection-error'):
        def unavailable(prepared):raise RuntimeError('PRIVATE-EXCEPTION-DO-NOT-EXPORT')
        ex.collector=unavailable
    draft=ex.run(definition,env,values('REQ-08'),None,tmp_path/'draft')
    assert draft.data_origin==DataOrigin.EXAMPLE
    store=Store(tmp_path/'store')
    for obj in (env,pol,plan_object):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes())
        artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
                                  collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-A-REUSED-EXAMPLE',data_origin=draft.data_origin,plan=plan_object.ref(),
        check_id='REQ-08',side='single',environment=env.ref(),
        execution={'status':draft.status,'attempt_id':'EXAMPLE-reused-test',
            'executor':{'name':ex.name,'version':ex.version,'config_sha256':sha256_hex(canonical_json(draft.config))}},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd)
    result=judge_evidence(definition,evd,pol,utcnow(),plan=plan_object);store.put(result)
    report=build_report(store,pack,plan_object,as_of=result.as_of,attempt_id='EXAMPLE-reused-test',evidence=[evd],judged=[result])
    store.put(report)
    # These are pure EXAMPLE rule outcomes, never an actual SGLang/GPU verdict.
    assert result.data_origin==DataOrigin.EXAMPLE
    assert result.verification_level==(None if mode.startswith('collection-error') else DataOrigin.EXAMPLE)
    assert result.verdicts.security==('PASS' if mode=='qualified-unit-contract' else 'FAIL'),result.reasons
    if mode in {'missing-authority','collection-error-no-violation'}:
        assert 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
        assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    if 'independent-violation-unit-contract' in mode:
        assert 'CONFIRMED_VIOLATION' in result.security_failure_tags
    if mode.startswith('collection-error'):
        assert draft.status=='ABORTED' and 'PRIVATE-EXCEPTION' not in draft.artifacts[0].path.read_text()
    assert report.execution_attempt_id=='EXAMPLE-reused-test'
    assert evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert store.verify()==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_saved_original_provider_factory_never_loads_source_authority_from_json(version,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory,evidence_contract
    plan,expected,originals,caps,pathcap=trial(tmp_path,version)
    control=evidence_contract('sglang_owned_tokenizer_control_request',plan.scope,model_alias='owned-model')
    raw=canonical_json(dict(tokens=[1234567,2345678],count=2,max_model_len=4096))
    receipt=dict(schema='guard-sglang-owned-tokenizer-receipt/1',version=version,scope_sha256=plan.scope_sha,
        method='POST',path='/tokenize',request_body_sha256=sha256_hex(canonical_json(control['body'])),
        response_body_sha256=sha256_hex(raw),response_bytes=len(raw),status=200,response_complete=True,
        source_receipt_sha256='e'*64)
    def saved(name,data):
        path=tmp_path/name;path.write_bytes(data);path.chmod(0o600)
        return {'path':str(path),'sha256':sha256_hex(data)}
    config={'sglang_owned_strict_reused_input':dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,
        model_alias='owned-model',expected=expected,originals={name:saved(name+'.jsonl',raw) for name,raw in originals.items()},
        token_fixture=dict(response=saved('owned-tokenizer.json',raw),receipt=saved('owned-tokenizer.receipt.json',canonical_json(receipt)),
                           expected_engine_window=512))}
    create=executor_factory('input_validation','sglang-owned-strict-reused-input',version)
    assert callable(create)
    assert executor_factory('input_validation','sglang-owned-strict-reused-input','0.31.0') is None
    ex=create(config)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'factory')
    assert not draft.observations['reused_input_violations'].collected
    assert draft.observations['reused_matrix_complete'].value is False
    config['sglang_owned_strict_reused_input']['path_capture']={'qualified':True}
    with pytest.raises(ValueError,match='CONFIGURATION_INVALID'):create(config)


@pytest.mark.parametrize('case,wrong_rule',[
    ('0-challenge',None),('1-challenge','input_validation'),('2-challenge','token_id_input'),
])
def test_reused_rule_must_match_rejected_root(case,wrong_rule,tmp_path):
    plan,expected,originals,caps,pathcap=trial(tmp_path)
    row=json.loads(originals[case])
    assert row['decision']['rule_id']!=wrong_rule
    row['decision']['rule_id']=wrong_rule
    originals[case]=canonical_json(row)
    caps[case]=replace(caps[case],journal_sha256=sha256_hex(originals[case]))
    result=review_reused_trials(plan,originals,expected=expected,
        verify_capture=lambda **kw:caps[kw['case_id']],path_capture=pathcap)
    assert result['matrix_complete'] is False and result['reused_input_state']=='unknown'


@pytest.mark.parametrize('catalog',[
    'sglang_reuse_a_strict_gateway_sources.json',
    'sglang_reuse_a_strict_gateway_fb20705b_sources.json',
    'sglang_reuse_a_checkout_gateway_sources.json',
])
def test_token_rule_is_bound_to_exact_gateway_catalog_and_requires_explicit_key(tmp_path,catalog):
    from guard_sglang.native_a import sglang_reuse_a_field_review as review
    digest=sha256_hex((Path(review.__file__).parent/'assets'/catalog).read_bytes())
    scope=dict(fixture('0.5.23')[0].scope,gateway_source_sha256=digest)
    plan,expected,originals,caps,_=trial(tmp_path,scope=scope)
    legacy=catalog!='sglang_reuse_a_checkout_gateway_sources.json'
    for case in ('0-challenge','1-challenge'):
        row=json.loads(originals[case])
        for rule in (None,'token_id_input','other','missing'):
            if rule=='missing':
                del row['decision']['rule_id']
            else:
                row['decision']['rule_id']=rule
            raw=canonical_json(row)
            capture=replace(caps[case],journal_sha256=sha256_hex(raw))
            result=review.review_field_case(plan,case,raw,expected=expected,capture=capture)
            assert result['qualified'] is (rule==(None if legacy else 'token_id_input'))
