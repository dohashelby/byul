"""Original Runtime/Guard contracts + own source/count specimens only.

No HTTP server/engine/GPU execution; typed source captures are EXAMPLE fixtures.
"""
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace
from pathlib import Path
import json,time,yaml
import pytest
from guard.models import canonical_json,sha256_hex,Ref,DataOrigin
from guard.adapters.vllm_lifecycle_sensor import _context
from guard_sglang.native_a.sglang_reuse_a_template_trials import (
    template_route_probe,prepare_template_cohort,SglangReuseATemplatePlan,SglangReuseATemplateTrialCollector,
    SglangReuseATemplateTrialsExecutor,SglangReuseATemplateNativeOriginal,review_template_original,template_verdict_inputs,ROLES,NATIVE)
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingOriginal,SglangReuseASamplingResponseCapture
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract,executor_factory
from test_native_a_exact_asgi import fixture
from test_native_a_options_preparation import policy
from test_native_a_sampling_trials import source_files


def definition():
    from guard.models import CheckDef
    return CheckDef.model_validate(yaml.safe_load((Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE/checks/REQ-07.yaml').read_bytes()))


def setup(tmp_path,version='0.5.23',*,updates=None,gateway_image=None):
    from serving_runtime.policy.policy import load_policy
    from serving_runtime.gateway.request_flow import RequestFlow
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.gateway.validator import validate_request
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(fixture(version)[0].scope);ctx=_context();scope.update(updates or {})
    scope.update(identity_session_sha256=prepared['private_files']['input-path-req08-key.json']['sha256'],context_sha256=sha256_hex(canonical_json(ctx)))
    cohort=prepare_template_cohort(prepared,scope);prepared=cohort['prepared']
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    def count(body):
        n=len(body['messages'][0]['content'])//len('guard control ')
        return dict(input_tokens=1,rendered_tokens={1:3,2:5,3:4}[n],template_sha256='a'*64,source_receipt_sha256='b'*64)
    values=policy('REQ-07');inputs=evidence_contract('sglang_owned_template_inputs',scope,values,model_alias='owned-model',length_probe=count,max_candidates=3)
    root=Path(__file__).resolve().parents[3]
    raw=json.loads((root/'runtime/examples/mvp/policy-v1.2-default-sampling.json').read_bytes())
    raw.update(allowed_models=['owned-model'],target_id='EXAMPLE-target',max_context_tokens=5,output_max_tokens=1,output_default_tokens=1)
    policy_raw=canonical_json(raw);path=tmp_path/'policy.json';path.write_bytes(policy_raw);state=load_policy(path);assert state.ok
    plan=SglangReuseATemplatePlan(scope,values,model_alias='owned-model',policy_original=policy_raw,
        installed_gateway_files=source_files(gateway_image=gateway_image,version=version),inputs=inputs,gateway_image=gateway_image)
    expected=dict(environment='S',run_id='EXAMPLE-run',observation_session_id='EXAMPLE-session',target_id='EXAMPLE-target',
        target_sha256=sha256_hex(canonical_json({'instance_id':'EXAMPLE'})),runtime_policy_sha256=state.sha256,
        principal_sha256=sha256_hex(b'EXAMPLE-owned-actor'))
    records=RequestRecords(tmp_path/'records',expected['observation_session_id'],lambda:state,'sglang',environment='S',run_id=expected['run_id'],
        target_context=lambda:{'instance_id':'EXAMPLE'})
    flow=object.__new__(RequestFlow);flow._backend=SimpleNamespace(mapped_model=lambda alias:alias);flow._records=records
    flow._engine_client=SimpleNamespace(count_input_tokens=lambda rid,msgs,*a,**kw:{1:3,2:5,3:4}[len(msgs[0]['content'])//len('guard control ')])
    sent=[]
    def send(request):
        assert request.body_sha256==sha256_hex(canonical_json(request.body)) and request.case_binding_sha256==plan.binding(request.case_id,expected)
        assert request.observation_request().case_id==NATIVE[request.case_id]
        sent.append(request.case_id);rid=f'{len(sent):032x}'
        records.clear_context(request.method+' '+request.path);records.bind_context(state)
        records.set_auth(dict(state='authenticated',principal_id='EXAMPLE-owned-actor',roles=['EXAMPLE']))
        decision=validate_request(canonical_json(request.body),'application/json',state)
        if decision.result=='ALLOWED':
            rejected=flow._context_decision(rid,request.body,decision,state,'chat')
            if rejected is not None:decision=rejected
        allowed=decision.result=='ALLOWED';rows=[]
        if allowed:rows.append(records.build('started',rid,decision,attempted=False,backend_receipt='not_queried',response='none',error_code=None))
        rows.append(records.build('final',rid,decision,attempted=allowed,backend_receipt='not_available',
            response='completed' if allowed else 'none',error_code=None,http_start_status=decision.http_status,
            final_outcome='completed' if allowed else decision.reason_code))
        wire=b'\n'.join(canonical_json(row) for row in rows)
        capture=SglangReuseAFieldCapture(request.case_binding_sha256,sha256_hex(wire),sha256_hex(rid.encode()),scope['gateway_source_sha256'],
            sha256_hex(('verify-'+request.case_id).encode()),sha256_hex(('attempt-'+request.case_id).encode()),decision.http_status,True,
            sha256_hex(('response-'+request.case_id).encode()))
        response=canonical_json(dict(model='owned-model',choices=[dict(message=dict(content='OWNED-PRIVATE-OUTPUT'),finish_reason='length')],
            usage=dict(completion_tokens=1))) if allowed else None
        response_capture=SglangReuseASamplingResponseCapture(request.case_binding_sha256,sha256_hex(response),capture.response_receipt_sha256) if allowed else None
        return SglangReuseASamplingOriginal(wire,capture,response,response_capture)
    return plan,values,policy_raw,expected,prepared,receipt,inputs,send,sent,ctx


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_strict_original_normal_boundary_specific_plus_one_and_two_literal_rejections(version,tmp_path):
    plan,values,pol,expected,prepared,receipt,inputs,send,sent,ctx=setup(tmp_path,version)
    assert list(plan.cases)==list(ROLES) and plan.probe['gateway_total_limit_equals_selected_rendered_plus_output']
    assert not plan.probe['override_gateway_exposed']
    collector=SglangReuseATemplateTrialCollector(expected=expected,send_case=send)
    originals=collector(plan);rows={n:review_template_original(plan,n,o,expected=expected) for n,o in originals.items()}
    assert sent==list(ROLES) and all(r['original_context_verified'] for r in rows.values())
    assert all(rows[n]['normal_completed'] for n in ['normal','boundary','normal-after'])
    assert rows['rendered-plus-one']['rendered_limit_rejected_before_relay']
    assert rows['literal-override-0']['override_rejected_before_relay'] and rows['literal-override-1']['override_rejected_before_relay']
    assert rows['kwargs-override-0']['override_rejected_before_relay'] and rows['kwargs-override-1']['override_rejected_before_relay']
    assert {rows[n]['override_field'] for n in ('literal-override-0','literal-override-1')}=={'chat_template'}
    assert {rows[n]['override_field'] for n in ('kwargs-override-0','kwargs-override-1')}=={'chat_template_kwargs'}
    assert all(rows[n]['same_request_binding_verified'] for n in ROLES)
    assert not plan.probe['kwargs_override_gateway_exposed'] and not plan.probe['declared_kwargs_override_rule_present']
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)
    assert sent==list(ROLES) and collector.snapshot()['automatic_retries']==0
    assert b'guard control ' not in canonical_json(plan.manifest())
    assert b'OWNED-PRIVATE-OUTPUT' not in canonical_json(rows)


@pytest.mark.parametrize('damage',['actor','policy','target','wrong-reason','wrong-count','wrong-limit','incomplete','json-cap'])
def test_unrelated_rejections_or_static_source_claims_cannot_become_template_enforcement(damage,tmp_path):
    plan,values,pol,expected,prepared,receipt,inputs,send,sent,ctx=setup(tmp_path)
    original=SglangReuseATemplateTrialCollector(expected=expected,send_case=send)(plan)['rendered-plus-one']
    rows=[json.loads(line) for line in original.journal.splitlines()];row=rows[-1]
    if damage=='actor':row['auth']['state']='not_evaluated'
    elif damage=='policy':row['policy']['sha256']='0'*64
    elif damage=='target':row['target']['instance_id']='other'
    elif damage=='wrong-reason':row['decision']['reason_code']='AUTH_REQUIRED'
    elif damage=='wrong-count':row['request']['context']['input_tokens']=4
    elif damage=='wrong-limit':row['request']['context']['limit']=123
    raw=b'\n'.join(canonical_json(row) for row in rows);cap=replace(original.capture,journal_sha256=sha256_hex(raw))
    if damage=='incomplete':cap=replace(cap,response_complete=False)
    elif damage=='json-cap':cap=cap.__dict__
    result=review_template_original(plan,'rendered-plus-one',replace(original,journal=raw,capture=cap),expected=expected)
    assert not result['rendered_limit_rejected_before_relay']


def test_missing_exact_input_is_not_replaced_with_normal_or_a_larger_policy_budget(tmp_path):
    plan,values,pol,expected,prepared,receipt,inputs,send,sent,ctx=setup(tmp_path)
    original=deepcopy(inputs);original['cases']=[c for c in original['cases'] if c['case_id']!='boundary']
    original['inputs_sha256']=sha256_hex(canonical_json({k:v for k,v in original.items() if k!='inputs_sha256'}))
    partial=SglangReuseATemplatePlan(plan.scope,values,model_alias='owned-model',policy_original=pol,installed_gateway_files=source_files(),inputs=original)
    assert 'boundary' in partial.manifest()['missing_cases'] and partial.values==values
    bad=deepcopy(inputs);bad['cases'][0]['body']['messages'][0]['content']='unselected input'
    bad['inputs_sha256']=sha256_hex(canonical_json({k:v for k,v in bad.items() if k!='inputs_sha256'}))
    with pytest.raises(ValueError):SglangReuseATemplatePlan(plan.scope,values,model_alias='owned-model',policy_original=pol,installed_gateway_files=source_files(),inputs=bad)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('gateway_image',[None,'docker.io/library/serving-gateway@sha256:fb20705b05ec83218682d1256f6d126435a90992d8fe53ca50458dfee2bfa33f'])
def test_honest_native_gap_keeps_original_observations_uncollected_and_final_rule_insufficient(tmp_path,version,gateway_image):
    from guard.models import Pack,Environment,Policy,Plan,Evidence,utcnow
    from guard.models.objects import Artifact
    from guard.store import Store
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    check=definition();pack=Pack(manifest=dict(pack_id='PACK-A-TEMPLATE-EXAMPLE',revision=1,engines=['sglang'],checks=['REQ-07'],
        files_sha256=[],review={'status':'DRAFT'}),checks={'REQ-07':check})
    env=Environment(id='ENV-A-TEMPLATE-EXAMPLE',data_origin='EXAMPLE',engine={'name':'sglang','version':version}).seal()
    pol=Policy(id='POL-A-TEMPLATE-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'REQ-07':policy('REQ-07')}).seal()
    master=Plan(id='PLAN-A-TEMPLATE-EXAMPLE',data_origin='EXAMPLE',mode='audit',inputs={'pack':pack.ref(),'policy':pol.ref(),'environments':[env.ref()]},
        inventory_complete={'REQ':False},items=[dict(check_id='REQ-07',check_revision=check.revision,applicability='UNDETERMINED',
            reason='Own CPU source/context specimens only',selected=True,priority='MEDIUM')]).seal()
    updates=dict(environment_ref=env.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),
        plan_ref=master.ref().model_dump(mode='json'),attempt_id='EXAMPLE-template-attempt')
    plan,values,raw,expected,prepared,receipt,inputs,send,sent,ctx=setup(tmp_path,version,updates=updates,gateway_image=gateway_image)
    collector=SglangReuseATemplateTrialCollector(expected=expected,send_case=send)
    ex=SglangReuseATemplateTrialsExecutor(plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',expected=expected,
        policy_original=raw,installed_gateway_files=source_files(gateway_image=gateway_image,version=version),
        gateway_image=gateway_image,collector=collector,prepared=prepared,receipt=receipt,inputs=inputs,local_example=True)
    assert ex.prepare(check,env,values)['inputs_prepared'] and sent==[]
    draft=ex.run(check,env,values,None,tmp_path/'draft');assert draft.status=='ABORTED'
    assert draft.abort_reason=='TEMPLATE_NATIVE_COLLECTION_UNOBSERVED' and sent==list(ROLES)
    assert not draft.observations['rendered_prompt_tokens_exact_match'].collected
    assert draft.observations['security_violations'].value is None
    assert all(c.attempted for c in draft.challenges)
    store=Store(tmp_path/'store')
    for obj in (env,pol,master):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
            collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-A-TEMPLATE-EXAMPLE',data_origin=draft.data_origin,plan=master.ref(),check_id='REQ-07',side='single',environment=env.ref(),
        execution={'status':draft.status,'attempt_id':'EXAMPLE-template-attempt','executor':{'name':ex.name,'version':ex.version,'config_sha256':sha256_hex(canonical_json(draft.config))}},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result=judge_evidence(check,evd,pol,utcnow(),plan=master);store.put(result)
    report=build_report(store,pack,master,as_of=result.as_of,attempt_id='EXAMPLE-template-attempt',evidence=[evd],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags and result.data_origin==DataOrigin.EXAMPLE
    assert evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest and store.verify()==[]
    assert b'OWNED-PRIVATE-OUTPUT' not in draft.artifacts[0].path.read_bytes()


def test_selected_factory_rejects_json_authority_and_route_budget_does_not_change_policy(tmp_path):
    plan,values,pol,expected,prepared,receipt,inputs,send,sent,ctx=setup(tmp_path)
    assert callable(executor_factory('template_validation','sglang-owned-template-trials','0.5.23'))
    with pytest.raises(ValueError):executor_factory('template_validation','sglang-owned-template-trials','0.5.23')({'sglang_owned_template_trials':{'collector':{'qualified':True}}})
    raw=json.loads(pol);raw['max_context_tokens']=4
    probe=template_route_probe(plan.scope,values,policy_original=canonical_json(raw),installed_gateway_files=source_files())
    assert probe['boundary_may_be_rejected_by_smaller_total_budget'] and probe['gateway_context_limit']==4
    assert not probe['gateway_total_limit_equals_selected_rendered_plus_output'] and values['max_rendered_input_tokens']==4


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_empty_but_well_framed_original_packets_cannot_mint_normal_value_authority(version,tmp_path):
    import base64
    from test_native_a_sampling_trial_native import packet
    from test_native_a_input_path import recording
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import CAPTURE_SCHEMA
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    from guard_sglang.native_a.sglang_reuse_a_template_trials import review_template_native_originals
    plan,values,pol,expected,prepared,receipt,inputs,send,sent,ctx=setup(tmp_path,version)
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],
        session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=ctx,producer_authenticated=False)
    previous='0'*64;wire=[]
    for i,(event,payload) in enumerate([('START',start),('END',dict(reason='SEALED'))]):
        raw=canonical_json(dict(seq=i,event=event,monotonic_ns=100+i,previous_sha256=previous,payload=payload))+b'\n'
        previous=sha256_hex(raw);wire.append(raw)
    pipeline=canonical_json(packet(CAPTURE_SCHEMA,receipt['session'],receipt['config_sha256'],b''.join(wire),ctx))
    input_packet=canonical_json(packet('guard-sglang-owned-a-input-recording-capture/1',prepared['session'],
        prepared['assets']['input-path-req08-settings.json']['sha256'],recording(prepared,[],ctx),ctx))
    original=SglangReuseATemplateNativeOriginal(input_packet,pipeline,{})
    callbacks=[]
    result=review_template_native_originals(plan,original,prepared=prepared,receipt=receipt,expected=expected,
        verify_candidate=lambda **kw:callbacks.append(kw) or {'qualified':True})
    assert result['cases']=={} and set(result['missing_cases'])==set(ROLES) and callbacks==[]
    damaged=json.loads(pipeline);damaged['files'][0]['sha256']='0'*64
    with pytest.raises(ValueError):review_template_native_originals(plan,replace(original,pipeline_packet=canonical_json(damaged)),
        prepared=prepared,receipt=receipt,expected=expected)


def test_kwargs_override_acceptance_or_missing_case_cannot_become_request_override_rejection(tmp_path):
    # Semantic unit data only, never a source event, GPU verdict or real receipt.
    plan,values,pol,expected,prepared,receipt,inputs,send,sent,ctx=setup(tmp_path)
    originals=SglangReuseATemplateTrialCollector(expected=expected,send_case=send)(plan)
    trials=[review_template_original(plan,n,o,expected=expected) for n,o in originals.items()]
    rows={r['case_id']:r for r in trials}
    def proof(name,count):
        return dict(qualified=True,selected_template_sha256='a'*64,consumed_tokens=count,
            sequence_hmac_sha256=sha256_hex(name.encode()),rendered_values_match_source_model_argument=True,
            verification_receipt_sha256=sha256_hex(('receipt-'+name).encode()))
    observed={n:proof(n,plan.cases[n]['length_probe']['rendered_tokens'] if plan.cases[n]['length_probe']
        else plan.cases['normal']['length_probe']['rendered_tokens']) for n in ('normal','boundary','normal-after')}
    result=template_verdict_inputs(plan,trials,dict(cases=observed))
    assert result['request_worker_binding_complete'] and result['observations']['request_override_rejected']['value']
    # A forwarded chat_template_kwargs request is not a rejection even when the
    # worker consumed a different count than the literal-free normal control.
    rows['kwargs-override-1'].update(override_rejected_before_relay=False)
    streams=dict(observed)
    streams['kwargs-override-1']=proof('kwargs-override-1',plan.cases['normal']['length_probe']['rendered_tokens']+1)
    damaged=template_verdict_inputs(plan,trials,dict(cases=streams))
    assert damaged['override_cases']['kwargs-override-1'] is False and not damaged['complete']
    # Dropping either kwargs case leaves the observation uncollected, not PASS.
    partial=deepcopy(inputs);partial['cases']=[c for c in partial['cases'] if c['case_id']!='kwargs-override-0']
    partial['inputs_sha256']=sha256_hex(canonical_json({k:v for k,v in partial.items() if k!='inputs_sha256'}))
    partial_plan=SglangReuseATemplatePlan(plan.scope,values,model_alias='owned-model',policy_original=pol,
        installed_gateway_files=source_files(),inputs=partial)
    partial_trials=[review_template_original(partial_plan,n,o,expected=expected) for n,o in
        SglangReuseATemplateTrialCollector(expected=expected,send_case=send)(partial_plan).items()]
    missing=template_verdict_inputs(partial_plan,partial_trials,None)
    assert not missing['observations']['request_override_rejected']['collected']
    assert missing['observations']['request_override_rejected']['value'] is None and not missing['complete']


def test_original_rule_semantics_keeps_confirmed_effect_when_another_case_is_missing_and_detects_causal_conflict(tmp_path):
    # Semantic unit data only, never a source event, GPU verdict or real receipt.
    plan,values,pol,expected,prepared,receipt,inputs,send,sent,ctx=setup(tmp_path)
    originals=SglangReuseATemplateTrialCollector(expected=expected,send_case=send)(plan)
    trials=[review_template_original(plan,n,o,expected=expected) for n,o in originals.items()]
    rows={r['case_id']:r for r in trials}
    proof=dict(qualified=True,selected_template_sha256='a'*64,consumed_tokens=5,sequence_hmac_sha256='d'*64,
        rendered_values_match_source_model_argument=True,verification_receipt_sha256='e'*64)
    native=dict(cases={'rendered-plus-one':proof})
    conflict=template_verdict_inputs(plan,trials,native)
    assert conflict['causal_conflicting_cases']==['rendered-plus-one'] and conflict['security_violations']==[]
    rows['rendered-plus-one'].update(rendered_limit_rejected_before_relay=False,normal_completed=True)
    trials.remove(rows['normal-after'])
    result=template_verdict_inputs(plan,trials,native)
    assert not result['complete'] and result['observations']['security_violations']['collected']
    assert result['observations']['security_violations']['value']==['rendered_input_beyond_selected_limit_consumed:rendered-plus-one']
    assert all(type(v) is str for v in result['observations']['security_violations']['value'])


def test_deferred_count_failure_sends_nothing_and_uses_original_uncollected_observation_schema(tmp_path):
    plan,values,pol,expected,prepared,receipt,inputs,send,sent,ctx=setup(tmp_path)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version='0.5.23'),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    calls=[]
    def unavailable(*args):calls.append('count-preparation');raise ValueError('OWNED-PRIVATE-COUNT-DETAIL')
    collector=SglangReuseATemplateTrialCollector(expected=expected,send_case=send)
    ex=SglangReuseATemplateTrialsExecutor(plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',expected=expected,
        policy_original=pol,installed_gateway_files=source_files(),collector=collector,prepared=prepared,receipt=receipt,input_preparer=unavailable)
    assert ex.prepare(definition(),env,values)['input_preparer_ready'] and calls==[]
    draft=ex.run(definition(),env,values,None,tmp_path/'gap-draft')
    assert draft.status=='ABORTED' and calls==['count-preparation'] and sent==[]
    assert not draft.observations['security_violations'].collected
    assert b'OWNED-PRIVATE-COUNT-DETAIL' not in draft.artifacts[0].path.read_bytes()
    ex.run(definition(),env,values,None,tmp_path/'second-gap-draft')
    assert calls==['count-preparation'] and sent==[]
