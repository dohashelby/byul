"""Real read-only Runtime validator/record ABI; no HTTP, engine or GPU.

Typed source/transport captures here are explicitly EXAMPLE unit contracts,
never actual actor, deployment, runner or field qualification.
"""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import threading
import os
from types import SimpleNamespace
import pytest
from guard.models import canonical_json,sha256_hex,Ref,DataOrigin
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract,executor_factory,recipe_files
from guard_sglang.native_a.sglang_reuse_a_field_review import gateway_source_candidates,SglangReuseAFieldCapture
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    SglangReuseASamplingPlan,SglangReuseASamplingOriginal,SglangReuseASamplingTrialCollector,
    SglangReuseASamplingTrialsExecutor,sampling_route_probe,review_sampling_case)
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingResponseCapture
from test_native_a_exact_asgi import fixture
from test_native_a_options_preparation import policy as values


def source_files(*,gateway_image=None,version='0.5.23'):
    if gateway_image is not None:
        root=Path(os.environ['BYUL_A_GATEWAY_IMAGE_RAW_ROOT'])
        return {r['path']:(root/r['path']).read_bytes()
            for r in gateway_source_candidates(gateway_image=gateway_image,version=version)['sources']}
    archived=os.environ.get('BYUL_A_GATEWAY_LF_ROOT')
    root=Path(archived) if archived else Path(__file__).resolve().parents[3]/'runtime/src'
    return {r['path']:(root/r['path']).read_bytes() for r in gateway_source_candidates()['sources']}


def setup(tmp_path,version='0.5.23',*,scope=None,gateway_image=None):
    from serving_runtime.policy.policy import load_policy
    from serving_runtime.gateway.request_records import RequestRecords
    root=Path(__file__).resolve().parents[3]
    pol=json.loads((root/'runtime/examples/mvp/policy-v1.2-default-sampling.json').read_bytes())
    pol.update(allowed_models=['owned-model'],target_id='EXAMPLE-target')
    policy_raw=canonical_json(pol);path=tmp_path/'policy.json';path.write_bytes(policy_raw)
    state=load_policy(path);assert state.ok
    selected=deepcopy(scope or fixture(version)[0].scope);selected['path']='/v1/completions'
    plan=SglangReuseASamplingPlan(selected,values('REQ-10'),model_alias='owned-model',
        policy_original=policy_raw,installed_gateway_files=source_files(gateway_image=gateway_image,version=version),gateway_image=gateway_image)
    target={'instance_id':'EXAMPLE'}
    expected=dict(environment='S',run_id='EXAMPLE-run',observation_session_id='EXAMPLE-session',
        target_id='EXAMPLE-target',target_sha256=sha256_hex(canonical_json(target)),
        runtime_policy_sha256=state.sha256,principal_sha256=sha256_hex(b'EXAMPLE-owned-actor'))
    recorder=RequestRecords(tmp_path/'records',expected['observation_session_id'],lambda:state,'sglang',
        environment='S',run_id='EXAMPLE-run',target_context=lambda:target)
    lock=threading.Lock();sent=[]
    def send(request):
        from serving_runtime.gateway.validator import validate_request
        with lock:
            sent.append(request.case_id);rid=f'{len(sent):032x}'
        assert request.body_sha256==sha256_hex(canonical_json(request.body))
        assert request.case_binding_sha256==plan.binding(request.case_id,expected)
        decision=validate_request(canonical_json(request.body),'application/json',state,request_kind='completions')
        recorder.clear_context(request.method+' '+request.path);recorder.bind_context(state)
        recorder.set_auth({'state':'authenticated','principal_id':'EXAMPLE-owned-actor','roles':['EXAMPLE']})
        allowed=decision.result=='ALLOWED';rows=[]
        if allowed:rows.append(recorder.build('started',rid,decision,attempted=False,
            backend_receipt='not_available',response='none',error_code=None))
        elif gateway_image is None and request.case_id in {'temperature-single-invalid','top_p-single-invalid'}:
            field = plan.cases[request.case_id]['option']
            constraint = 'min_exclusive' if field == 'top_p' else 'min'
            assert (decision.http_status, decision.reason_code, decision.message) == (
                400, 'INVALID_EXTRA_FIELD', f'extra field {field} violates {constraint}')
        else:assert decision.reason_code=='UNSUPPORTED_FIELD'
        rows.append(recorder.build('final',rid,decision,attempted=allowed,backend_receipt='not_available',
            response='completed' if allowed else 'none',error_code=None,http_start_status=decision.http_status,
            final_outcome='completed' if allowed else decision.reason_code))
        raw=b'\n'.join(canonical_json(row) for row in rows)
        cap=SglangReuseAFieldCapture(plan.binding(request.case_id,expected),sha256_hex(raw),sha256_hex(rid.encode()),
            plan.scope['gateway_source_sha256'],sha256_hex(('verify-'+request.case_id).encode()),
            sha256_hex(('attempt-'+request.case_id).encode()),decision.http_status,True,
            sha256_hex(('response-'+request.case_id).encode()))
        response=canonical_json(dict(model='owned-model',choices=[dict(text='OWNED-PRIVATE-OUTPUT',finish_reason='length')],
            usage=dict(completion_tokens=1))) if allowed else None
        response_capture=SglangReuseASamplingResponseCapture(cap.case_binding_sha256,sha256_hex(response),
            cap.response_receipt_sha256) if allowed else None
        return SglangReuseASamplingOriginal(raw,cap,response,response_capture)
    return plan,expected,policy_raw,send,sent


def exe(plan,expected,policy_raw,collector):
    return SglangReuseASamplingTrialsExecutor(plan.scope,policy_values_sha256=plan.policy_sha,
        model_alias='owned-model',policy_original=policy_raw,
        installed_gateway_files=source_files(gateway_image=plan.probe.get('selected_gateway_image'),version=plan.scope['version']),
        gateway_image=plan.probe.get('selected_gateway_image'),
        expected=expected,collector=collector,local_example=True)


def definition():
    import yaml
    from guard.models import CheckDef
    path=Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE/checks/REQ-10.yaml'
    return CheckDef.model_validate(yaml.safe_load(path.read_bytes()))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_completions_uses_builtin_sampling_and_one_shot_collector_keeps_originals(version,tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path,version)
    assert {k for k,r in plan.probe['options'].items() if r['gateway_exposed']} == {'temperature','top_p'}
    assert len(plan.cases)==17 and 'min_tokens-active-boundary' not in plan.cases
    assert not any(plan.probe['structural_fields'].values())
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=send)
    originals=collector(plan)
    rows=[review_sampling_case(plan,n,o,expected=expected) for n,o in originals.items()]
    assert len(sent)==len(set(sent))==17 and all(r['qualified'] for r in rows)
    assert sum(r['rejected_before_relay'] for r in rows)==7
    assert len([r for r in rows if r['normal_completed']])==10
    assert all(r['normal_completed'] for r in rows if r['role'] in {'normal','parallel-normal','normal-after'})
    assert collector.snapshot()['automatic_retries']==0
    assert collector.snapshot()['actual_worker_overlap_verified'] is False
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)
    assert len(sent)==17
    public=canonical_json(plan.public())
    assert b'guard owned sampling control' not in public and b'"prompt"' not in public
    assert 'guard owned sampling control' not in repr(next(iter(originals.values())))


def test_same_policy_chat_exposure_is_separate_and_active_min_token_input_not_fabricated(tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path)
    scope=deepcopy(plan.scope);scope['path']='/v1/chat/completions'
    probe=sampling_route_probe(scope,values('REQ-10'),policy_original=pol,installed_gateway_files=source_files())
    assert probe['options']['temperature']['gateway_exposed'] is True
    assert probe['options']['top_p']['gateway_exposed'] is True
    assert probe['options']['min_tokens']['gateway_exposed'] is False
    changed=json.loads(pol);changed['extra_fields']['min_tokens']={'mode':'validate','type':'integer','min':0,'max':1}
    # Explicit unit input, never activation/change of a selected field policy.
    other=SglangReuseASamplingPlan(scope,values('REQ-10'),model_alias='owned-model',
        policy_original=canonical_json(changed),installed_gateway_files=source_files())
    assert other.body('min_tokens-active-boundary')['min_tokens']==1
    assert other.body('min_tokens-active-boundary')['max_tokens']==1
    assert probe['installed_target_qualified'] is False


@pytest.mark.parametrize('damage',['source','profile','extras','unknown-option'])
def test_probe_source_policy_and_unimplemented_selected_option_not_silently_omitted(damage,tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path);files=source_files();v=values('REQ-10')
    if damage=='source':files[next(iter(files))]+=b'\n'
    if damage in {'profile','extras'}:
        p=json.loads(pol);p['profile' if damage=='profile' else 'extra_fields']='wrong';pol=canonical_json(p)
    if damage=='unknown-option':
        v['allowed_sampling_options'].append('stop')
        p=SglangReuseASamplingPlan(plan.scope,v,model_alias='owned-model',policy_original=pol,installed_gateway_files=files)
        assert 'stop' in p.probe['options'] and 'selected_option_vector_unimplemented:stop' in p.gaps
    else:
        with pytest.raises(ValueError):sampling_route_probe(plan.scope,v,policy_original=pol,installed_gateway_files=files)


@pytest.mark.parametrize('damage',['missing-cap','json-cap','actor','policy','response-id','relay','wrong-field'])
def test_unqualified_or_other_request_decision_never_establishes_non_arrival(damage,tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path);collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=send)
    original=collector(plan)['temperature-single-invalid'];cap=original.capture;row=json.loads(original.journal)
    if damage=='missing-cap':cap=None
    elif damage=='json-cap':cap=cap.__dict__
    elif damage=='response-id':cap=replace(cap,request_id_sha256='0'*64)
    elif damage=='actor':row['auth']['state']='not_evaluated'
    elif damage=='policy':row['policy']['sha256']='0'*64
    elif damage=='relay':row['delivery']['attempted']=True
    elif damage=='wrong-field':row['decision']['message']='unsupported field(s): tools'
    raw=canonical_json(row)
    if type(cap) is SglangReuseAFieldCapture:cap=replace(cap,journal_sha256=sha256_hex(raw))
    result=review_sampling_case(plan,'temperature-single-invalid',SglangReuseASamplingOriginal(raw,cap),expected=expected)
    assert not result['qualified'] and not result['rejected_before_relay']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('gateway_image',[None,'docker.io/library/serving-gateway@sha256:fb20705b05ec83218682d1256f6d126435a90992d8fe53ca50458dfee2bfa33f'])
def test_actual_original_observations_evd_res_rpt_keep_exposure_and_runner_gap(version,gateway_image,tmp_path):
    from guard.models import Environment,Policy,Plan,Pack,Evidence,utcnow
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    check=definition();pack=Pack(manifest=dict(pack_id='PACK-A-SAMPLING-EXAMPLE',revision=1,
        engines=['sglang'],checks=['REQ-10'],files_sha256=[],review={'status':'DRAFT'}),checks={'REQ-10':check})
    env=Environment(id='ENV-A-SAMPLING-EXAMPLE',data_origin='EXAMPLE',engine={'name':'sglang','version':version}).seal()
    policy=Policy(id='POL-A-SAMPLING-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'REQ-10':values('REQ-10')}).seal()
    plan=Plan(id='PLAN-A-SAMPLING-EXAMPLE',data_origin='EXAMPLE',mode='audit',
        inputs={'pack':pack.ref(),'policy':policy.ref(),'environments':[env.ref()]},inventory_complete={'REQ':False},
        items=[dict(check_id='REQ-10',check_revision=check.revision,applicability='UNDETERMINED',
            reason='EXAMPLE direct contract only',selected=True,priority='MEDIUM')]).seal()
    scope=deepcopy(fixture(version)[0].scope)
    scope.update(environment_ref=env.ref().model_dump(mode='json'),policy_ref=policy.ref().model_dump(mode='json'),
                 plan_ref=plan.ref().model_dump(mode='json'))
    p,expected,raw,send,sent=setup(tmp_path,version,scope=scope,gateway_image=gateway_image)
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=send)
    ex=exe(p,expected,raw,collector);draft=ex.run(check,env,values('REQ-10'),None,tmp_path/'draft')
    assert draft.status=='COMPLETED' and draft.data_origin==DataOrigin.EXAMPLE
    assert draft.observations['sampling_options_tested'].value==values('REQ-10')['allowed_sampling_options']
    assert not draft.observations['runner_consumption_verified'].collected
    assert draft.observations['sampling_accepted_options'].value==[]
    results=draft.observations['functional_probe_results'].value
    denied = {'min_tokens-boundary'} if gateway_image is None else {
        'min_tokens-boundary', 'temperature-boundary', 'top_p-boundary'}
    assert {k for k,v in results.items() if v=='no_response'} == denied
    assert all(v==('no_response' if k in denied else 'pass') for k,v in results.items())
    assert not draft.observations['sampling_health_results'].collected
    assert all(c.attempted for c in draft.challenges)
    store=Store(tmp_path/'store')
    for obj in (env,policy,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes())
        artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
                                  collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-A-SAMPLING-EXAMPLE',data_origin=draft.data_origin,plan=plan.ref(),check_id='REQ-10',side='single',
        environment=env.ref(),execution={'status':draft.status,'attempt_id':'EXAMPLE-sampling-attempt',
            'executor':{'name':ex.name,'version':ex.version,'config_sha256':sha256_hex(canonical_json(draft.config))}},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result=judge_evidence(check,evd,policy,utcnow(),plan=plan);store.put(result)
    report=build_report(store,pack,plan,as_of=result.as_of,attempt_id='EXAMPLE-sampling-attempt',evidence=[evd],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL' and result.data_origin==DataOrigin.EXAMPLE
    assert 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert store.verify()==[]
    review=json.loads(draft.artifacts[0].path.read_bytes())
    assert review['whole_scope_complete'] is False and review['probe']['installed_target_qualified'] is False
    assert b'OWNED-PRIVATE-OUTPUT' not in canonical_json(review)


@pytest.mark.parametrize('damage',['missing','json-cap','body-hash','receipt','model','zero-tokens','missing-text'])
def test_http_complete_and_send_return_cannot_replace_private_actual_inference_shape(damage,tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path)
    original=SglangReuseASamplingTrialCollector(expected=expected,send_case=send)(plan)['normal-before']
    raw=original.response;cap=original.response_capture
    if damage=='missing':raw=None;cap=None
    elif damage=='json-cap':cap=cap.__dict__
    elif damage=='body-hash':cap=replace(cap,response_body_sha256='0'*64)
    elif damage=='receipt':cap=replace(cap,response_receipt_sha256='0'*64)
    else:
        body=json.loads(raw)
        if damage=='model':body['model']='other'
        elif damage=='zero-tokens':body['usage']['completion_tokens']=0
        else:body['choices'][0].pop('text')
        raw=canonical_json(body);cap=replace(cap,response_body_sha256=sha256_hex(raw))
    result=review_sampling_case(plan,'normal-before',replace(original,response=raw,response_capture=cap),expected=expected)
    assert result['qualified'] and not result['normal_completed']


def test_actual_callback_failure_is_not_retried_private_details_not_exported_and_after_survives(tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path);attempted=[]
    def unavailable(request):
        attempted.append(request.case_id)
        if request.case_id=='temperature-single-invalid':raise RuntimeError('PRIVATE-DO-NOT-EXPORT')
        return send(request)
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=unavailable)
    originals=collector(plan)
    assert len(attempted)==len(set(attempted))==17 and 'normal-final' in originals
    assert 'PRIVATE' not in str(collector.snapshot())
    assert len(collector.snapshot()['errors'])==1


def test_lazy_owned_factory_and_recipe_do_not_deserialize_source_authority(tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path)
    assert callable(executor_factory('sampling_validation','sglang-owned-sampling-trials','0.5.23'))
    assert executor_factory('sampling_validation','sglang-owned-sampling-trials','0.31.0') is None
    assert any(p.name=='sglang_reuse_a_sampling_trials.py' for p in recipe_files())
    assert evidence_contract('sglang_owned_sampling_route_probe',plan.scope,values('REQ-10'),
        policy_original=pol,installed_gateway_files=source_files())==plan.probe
    with pytest.raises(ValueError,match='SAVED_CONFIGURATION'):
        executor_factory('sampling_validation','sglang-owned-sampling-trials','0.5.23')({'authority':True})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_strict_normal_slots_reuse_actual_input_private_session_bootstrap_without_new_id_pattern(version,tmp_path):
    assets,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(fixture(version)[0].scope)
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    plan,expected,pol,send,sent=setup(tmp_path,version,scope=scope)
    with pytest.raises(ValueError,match='COHORT_SELECTED_ROUTE_UNSUPPORTED'):
        evidence_contract('sglang_owned_sampling_trial_cohort',plan,prepared)
    cohort=evidence_contract('sglang_owned_sampling_trial_cohort',plan,prepared,signed_body_registration=True)
    assert cohort['check_id']=='REQ-10' and cohort['input_instrumentation_slot']=='req08'
    mapping=cohort['logical_to_native_case'];assert len(mapping)==12 and mapping['normal-before']=='0-before'
    assert mapping['normal-final']=='5-after'
    assert len(cohort['prepared']['cohort_selection_scopes'])==12
    assert all(cohort['prepared']['cohort_selection_scopes'][native]['attempt_id']==plan.scope['attempt_id']+'/'+logical
               for logical,native in mapping.items())
    returned,sampling=evidence_contract('sglang_owned_sampling_session_prepare',cohort['prepared'],tool_id=3)
    assert 'owned_a/sglang_reuse_a_sampling_frontend.py' in returned
    assert sampling['installed'] is sampling['producer_authenticated'] is False
    assert cohort['source_qualified_before_relay_registration_required'] is True
    assert {n for n in mapping if n.endswith('single-invalid')} == {'temperature-single-invalid','top_p-single-invalid'}


def test_exposed_route_cannot_use_sequential_cohort_mapping_or_guess_parallel_arrival(tmp_path):
    assets,private,prepared=evidence_contract('sglang_owned_input_session','0.5.23',slot='req08')
    scope=deepcopy(fixture('0.5.23')[0].scope)
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    plan,expected,pol,send,sent=setup(tmp_path,scope=scope)
    scope['path']='/v1/chat/completions'
    chat=SglangReuseASamplingPlan(scope,values('REQ-10'),model_alias='owned-model',
        policy_original=pol,installed_gateway_files=source_files())
    with pytest.raises(ValueError,match='COHORT_SELECTED_ROUTE_UNSUPPORTED'):
        evidence_contract('sglang_owned_sampling_trial_cohort',chat,prepared)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_live_factory_binds_prepared_option_inputs_to_the_core_plan_without_dispatch(version,tmp_path):
    from serving_runtime.policy.policy import load_policy
    root=Path(__file__).resolve().parents[3]
    pol=json.loads((root/'runtime/examples/mvp/policy-v1.2-default-sampling.json').read_bytes())
    pol.update(allowed_models=['owned-model'],target_id='EXAMPLE-target')
    raw=canonical_json(pol);path=tmp_path/'policy.json';path.write_bytes(raw);state=load_policy(path)
    scope=deepcopy(fixture(version)[0].scope);scope['path']='/v1/completions'
    prepared=evidence_contract('sglang_owned_sampling_inputs',scope,values('REQ-10'),model_alias='owned-model')
    expected=dict(environment='S',run_id='EXAMPLE-run',observation_session_id='EXAMPLE-session',
        target_id='EXAMPLE-target',target_sha256=sha256_hex(canonical_json({'instance_id':'EXAMPLE'})),
        runtime_policy_sha256=state.sha256,principal_sha256=sha256_hex(b'EXAMPLE-owned-actor'))
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=lambda request:pytest.fail('no transport'))
    create=executor_factory('sampling_validation','sglang-owned-sampling-trials',version)
    ex=create({'sglang_owned_sampling_live_trials':dict(scope=scope,
        policy_values_sha256=sha256_hex(canonical_json(values('REQ-10'))),model_alias='owned-model',
        policy_original=raw,installed_gateway_files=source_files(version=version),expected=expected,
        collector=collector,local_example=True,sampling_inputs=prepared)})
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:SimpleNamespace(model_dump=lambda **kwargs:scope['environment_ref']))
    plan=ex.prepare(definition(),env,values('REQ-10'))
    assert plan.public()['sampling_inputs_sha256']==prepared['inputs_sha256']
    assert plan.option_vectors_sha256==prepared['option_vectors_sha256']
    assert not collector.snapshot()['attempted']
    with pytest.raises(ValueError,match='EXECUTOR_CONFIGURATION_INVALID'):
        create({'sglang_owned_sampling_live_trials':dict(scope=scope,
            policy_values_sha256=sha256_hex(canonical_json(values('REQ-10'))),model_alias='owned-model',
            policy_original=raw,installed_gateway_files=source_files(version=version),expected=expected,
            collector=collector,local_example=True,exposed_field_phase=True,sampling_inputs=prepared)})


def test_saved_original_selection_reads_pinned_bytes_but_cannot_supply_source_capture(tmp_path):
    plan,expected,pol,send,sent=setup(tmp_path)
    def saved(name,raw):
        path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(0o600)
        return dict(path=str(path),sha256=sha256_hex(raw))
    config={'sglang_owned_sampling_trials':dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,
        model_alias='owned-model',expected=expected,policy_original=saved('runtime-policy.json',pol),
        gateway_originals={name:saved(name,raw) for name,raw in source_files().items()},case_originals={})}
    create=executor_factory('sampling_validation','sglang-owned-sampling-trials','0.5.23')
    ex=create(config)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version='0.5.23'),data_origin=DataOrigin.EXAMPLE,
                        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=ex.run(definition(),env,values('REQ-10'),None,tmp_path/'saved')
    assert draft.observations['sampling_options_tested'].value==[]
    assert not draft.observations['runner_consumption_verified'].collected
    config['sglang_owned_sampling_trials']['path_capture']={'qualified':True}
    with pytest.raises(ValueError,match='SAVED_CONFIGURATION'):create(config)
