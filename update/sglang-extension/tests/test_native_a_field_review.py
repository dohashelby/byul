"""EXAMPLE private originals and explicit verifier fixtures; no real requests."""
from copy import deepcopy
from dataclasses import replace
import json
from types import SimpleNamespace
import pytest

from guard.models import canonical_json, sha256_hex, Ref, DataOrigin
from guard_sglang.native_a.sglang_reuse_a_field_inputs import prepare_field_inputs
from guard_sglang.native_a.sglang_reuse_a_field_review import (
    SglangReuseAFieldCapture, case_binding, review_field_trials)
from guard_sglang.native_a.sglang_reuse_a_field_executor import SglangReuseAStrictCodeSelectionExecutor
from test_native_a_exact_asgi import fixture
from test_native_a_field_inputs import check, values


def trial(version='0.5.23'):
    scope = fixture(version)[0].scope
    plan = prepare_field_inputs(check('SUP-08'), values('SUP-08'), scope, model_alias='owned-model')
    expected = dict(environment='S', run_id='EXAMPLE-run', observation_session_id='EXAMPLE-session',
        target_id='EXAMPLE-target', target_sha256=sha256_hex(canonical_json({'instance_id':'EXAMPLE'})),
        runtime_policy_sha256='d'*64, principal_sha256=sha256_hex(b'EXAMPLE-owned-actor'))
    originals, caps = {}, {}
    for number, (name, (index, phase)) in enumerate(plan.cases.items(), 1):
        rid = f'{number:032x}'
        record = dict(schema_version='runtime-mvp-record/1.0', phase='final', request_id=rid,
            upstream_request_id=rid, route='POST '+scope['path'], environment='S', run_id='EXAMPLE-run',
            observation_session_id='EXAMPLE-session', target_id='EXAMPLE-target',
            target={'instance_id':'EXAMPLE'}, backend_kind='sglang', data_origin='external_backend',
            policy={'sha256':'d'*64,'profile':'default'}, stream=False,
            auth={'state':'authenticated','principal_id':'EXAMPLE-owned-actor'},
            recorded_at='2026-12-04T00:00:00Z')
        if phase == 'challenge':
            record.update(decision=dict(result='INVALID', source='gateway', reason_code='CODE_SELECTION_FIELD',
                rule_id='request_code_selection', message=plan.fields[index], http_status=400),
                delivery=dict(attempted=False,response='none',backend_receipt='not_available'),
                http_start_status=400,final_outcome='CODE_SELECTION_FIELD')
            rows = [record]
        else:
            record.update(decision=dict(result='ALLOWED', source='gateway',http_status=200),
                delivery=dict(attempted=True,response='completed',backend_receipt='not_observed'),
                http_start_status=200,final_outcome='completed')
            start = deepcopy(record);start['phase']='started';start['delivery'].update(attempted=False,response='none')
            rows = [start, record]
        raw = b'\n'.join(canonical_json(row) for row in rows)
        originals[name] = raw
        caps[name] = SglangReuseAFieldCapture(case_binding(plan,name,expected),sha256_hex(raw),
            sha256_hex(rid.encode()),scope['gateway_source_sha256'],sha256_hex(('verify'+name).encode()),
            sha256_hex(('attempt'+name).encode()),400 if phase=='challenge' else 200,True,
            sha256_hex(('response'+name).encode()),'e'*64 if phase!='challenge' else None)
    return plan, expected, originals, caps


def review(plan,expected,originals,caps):
    return review_field_trials(plan,originals,expected=expected,verify_capture=lambda **kw:caps[kw['case_id']])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_strict_field_specific_rejection_and_actual_normal_receipt_are_separate(version):
    plan,expected,originals,caps=trial(version)
    result=review(plan,expected,originals,caps)
    assert result['resolved_fields']==plan.fields and result['unverified_fields']==[]
    assert result['normal_results']==['pass','pass']
    assert result['allowed_profile_tested'] is result['whole_scope_complete'] is False
    assert result['producer_authenticated'] is False
    text=json.dumps(result)
    assert 'EXAMPLE-owned-actor' not in text and '00000000000000000000000000000001' not in text
    assert 'code_revision' in text


@pytest.mark.parametrize('damage',['actor','policy','target','upstream','field','attempted','reason','engine','partial','normal-code'])
def test_http_rejection_or_200_is_insufficient_if_actual_binding_or_boundary_is_missing(damage):
    plan,expected,originals,caps=trial()
    name='0-before' if damage=='normal-code' else '0-challenge'
    row=json.loads(originals[name].splitlines()[-1])
    if damage=='actor':row['auth']['state']='not_evaluated'
    if damage=='policy':row['policy']['sha256']='f'*64
    if damage=='target':row['target']['instance_id']='EXAMPLE-other'
    if damage=='upstream':row['upstream_request_id']='f'*32
    if damage=='field':row['decision']['message']='some_other_field'
    if damage=='attempted':row['delivery']['attempted']=True
    if damage=='reason':row['decision']['reason_code']='AUTH_REQUIRED'
    if damage=='engine':row['decision']['source']='engine'
    if damage not in {'normal-code','partial'}:
        originals[name]=canonical_json(row)
        caps[name]=replace(caps[name],journal_sha256=sha256_hex(originals[name]))
    if damage=='partial':caps[name]=replace(caps[name],response_complete=False)
    if damage=='normal-code':caps[name]=replace(caps[name],normal_code_receipt_sha256=None)
    result=review(plan,expected,originals,caps)
    assert result['resolved_fields']==[plan.fields[1]]
    assert result['unverified_fields']==[plan.fields[0]]


def test_serialized_claim_or_untrusted_callback_failure_never_qualifies_originals():
    plan,expected,originals,caps=trial()
    for verifier in (None, lambda **kw: {'producer_authenticated':True},
                     lambda **kw: (_ for _ in ()).throw(RuntimeError('PRIVATE-CREDENTIAL-NEVER-EXPORT'))):
        result=review_field_trials(plan,originals,expected=expected,verify_capture=verifier)
        assert result['resolved_fields']==[]
        assert all(not row['qualified'] for row in result['trials'])
        assert 'PRIVATE-CREDENTIAL' not in json.dumps(result)


@pytest.mark.parametrize('damage',['scope','raw','duplicate-attempt','duplicate-request','foreign-case','truncated'])
def test_replay_other_scope_partial_originals_and_extra_slots_cannot_fill_a_trial(damage):
    plan,expected,originals,caps=trial()
    if damage=='scope':caps['0-before']=replace(caps['0-before'],case_binding_sha256='0'*64)
    if damage=='raw':originals['0-before']+=b' '
    if damage=='duplicate-attempt':caps['0-after']=replace(caps['0-after'],case_attempt_sha256=caps['0-before'].case_attempt_sha256)
    if damage=='duplicate-request':
        old=caps['0-before'].request_id_sha256
        docs=[json.loads(line) for line in originals['0-after'].splitlines()]
        for doc in docs:doc['request_id']=doc['upstream_request_id']='00000000000000000000000000000001'
        originals['0-after']=b'\n'.join(canonical_json(doc) for doc in docs)
        caps['0-after']=replace(caps['0-after'],request_id_sha256=old,journal_sha256=sha256_hex(originals['0-after']))
    if damage=='foreign-case':originals['unselected']=b'{}'
    if damage=='truncated':originals['0-before']=b'{'
    with pytest.raises(ValueError):review(plan,expected,originals,caps)


def test_executor_emits_metadata_draft_and_keeps_conditional_allowed_challenge_unexecuted(tmp_path):
    plan,expected,originals,caps=trial()
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version='0.5.23'),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    calls=[]
    executor=SglangReuseAStrictCodeSelectionExecutor(plan.scope,policy_values_sha256=plan.policy_sha,
        model_alias='owned-model',expected=expected,collector=lambda prepared:(calls.append(prepared) or originals),
        verify_capture=lambda **kw:caps[kw['case_id']],local_example=True)
    executor.prepare(check('SUP-08'),env,values('SUP-08'));assert calls==[]
    draft=executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path)
    assert len(calls)==1 and draft.data_origin==DataOrigin.EXAMPLE
    assert draft.normal_control.succeeded is True
    assert [row.attempted for row in draft.challenges]==[True,True,False]
    assert draft.observations['code_selection_resolved_fields'].value==plan.fields
    assert len(draft.artifacts)==1 and 'EXAMPLE-owned-actor' not in draft.artifacts[0].path.read_text()
    assert 'hello' not in draft.artifacts[0].path.read_text()


def test_missing_authority_preserves_uncollected_violation_absence_and_normal_evidence(tmp_path):
    plan,expected,originals,caps=trial()
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version='0.5.23'),data_origin=DataOrigin.DECLARED,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    executor=SglangReuseAStrictCodeSelectionExecutor(plan.scope,policy_values_sha256=plan.policy_sha,
        model_alias='owned-model',expected=expected,collector=lambda prepared:originals)
    draft=executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path)
    assert draft.data_origin==DataOrigin.DECLARED and draft.normal_control.succeeded is None
    assert not draft.observations['code_selection_confirmed_violations'].collected
    with pytest.raises(ValueError,match='SCOPE_INVALID'):
        executor.prepare(check('SUP-08'),env,{**values('SUP-08'),'code_selection_allowed':True})


def test_source_preflight_checks_current_bytes_without_qualifying_a_live_process():
    from pathlib import Path
    from guard_sglang.native_a.sglang_reuse_a_field_review import gateway_source_candidates,gateway_source_preflight
    root=Path(__file__).resolve().parents[3]/'runtime/src'
    # A Windows checkout may expand LF to CRLF. The candidate pins are Git blob bytes.
    files = {row["path"]: (root / row["path"]).read_bytes().replace(b"\r\n", b"\n")
             for row in gateway_source_candidates()["sources"]}
    result=gateway_source_preflight(files)
    assert result['supplied_source_bytes_matched'] is True
    assert result['installed_target_qualified'] is result['producer_authenticated'] is False
    assert result['normal_flow_id_barrier_present'] is False
    broken=dict(files);broken[next(iter(broken))]+=b'\n'
    with pytest.raises(ValueError,match='BYTES_MISMATCH'):gateway_source_preflight(broken)
    with pytest.raises(ValueError,match='SOURCE_SET_INVALID'):gateway_source_preflight({})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_provider_factory_can_read_exact_pinned_originals_but_cannot_load_authority(tmp_path,version):
    from guard.adapters.engine_provider import get_provider
    provider = get_provider("sglang")
    plan,expected,originals,caps=trial(version)
    paths={}
    for name,raw in originals.items():
        path=tmp_path/(name+'.jsonl');path.write_bytes(raw)
        paths[name]={'path':str(path),'sha256':sha256_hex(raw)}
    config={'sglang_owned_strict_code_selection':dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,
        model_alias='owned-model',expected=expected,originals=paths)}
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    create=provider.executor('input_validation','sglang-owned-strict-code-selection',version)
    executor=create(config)
    assert provider.executor('input_validation','sglang-owned-strict-code-selection','0.31.0') is None
    draft=executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'result')
    assert draft.normal_control.succeeded is None
    assert not draft.observations['code_selection_confirmed_violations'].collected
    assert provider.evidence_contract('sglang_owned_field_trials',plan,{},expected=expected)['missing_cases']
    config['sglang_owned_strict_code_selection']['verify_capture']='module:unsafe'
    with pytest.raises(ValueError,match='CONFIGURATION_INVALID'):create(config)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_example_evidence_judges_and_reports_without_pass_or_measured_promotion(tmp_path,version):
    from guard.models import Environment,Policy,Plan,Pack,Evidence,utcnow
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    from guard.models.objects import Artifact
    definition=check('SUP-08')
    pack=Pack(manifest=dict(pack_id='PACK-A-STRICT-EXAMPLE',revision=1,engines=['sglang'],
        checks=['SUP-08'],files_sha256=[],review={'status':'DRAFT'}),checks={'SUP-08':definition})
    env=Environment(id='ENV-A-STRICT-EXAMPLE',data_origin='EXAMPLE',engine={'name':'sglang','version':version}).seal()
    pol=Policy(id='POL-A-STRICT-EXAMPLE',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),
               values={'SUP-08':values('SUP-08')}).seal()
    plan_object=Plan(id='PLAN-A-STRICT-EXAMPLE',data_origin='EXAMPLE',mode='audit',
        inputs={'pack':pack.ref(),'policy':pol.ref(),'environments':[env.ref()]},inventory_complete={'SUP':False},
        items=[dict(check_id='SUP-08',check_revision=definition.revision,applicability='UNDETERMINED',
                    reason='EXAMPLE owned direct collection contract only',selected=True,priority='HIGH')]).seal()
    input_plan,expected,originals,caps=trial(version)
    scope=deepcopy(input_plan.scope)
    scope.update(plan_ref=plan_object.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),
                 environment_ref=env.ref().model_dump(mode='json'))
    # Unqualified saved originals deliberately remain unqualified after scope change.
    executor=SglangReuseAStrictCodeSelectionExecutor(scope,policy_values_sha256=input_plan.policy_sha,
        model_alias='owned-model',expected=expected,collector=lambda prepared:originals,local_example=True)
    draft=executor.run(definition,env,values('SUP-08'),None,tmp_path/'draft')
    store=Store(tmp_path/'store')
    for obj in (env,pol,plan_object):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        stored=store.put_artifact(item.path.read_bytes())
        artifacts.append(Artifact(name=item.name,path=stored.path,sha256=stored.sha256,bytes=stored.bytes,
                                  collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-A-STRICT-EXAMPLE',data_origin=draft.data_origin,plan=plan_object.ref(),
        check_id='SUP-08',side='single',environment=env.ref(),
        execution={'status':draft.status,'attempt_id':'EXAMPLE-field-trial',
            'executor':{'name':executor.name,'version':executor.version,
                        'config_sha256':sha256_hex(canonical_json(draft.config))}},
        normal_control=draft.normal_control,challenges=draft.challenges,
        observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd)
    result=judge_evidence(definition,evd,pol,utcnow(),plan=plan_object)
    store.put(result)
    report=build_report(store,pack,plan_object,as_of=result.as_of,attempt_id='EXAMPLE-field-trial',
                        evidence=[evd],judged=[result])
    store.put(report)
    assert result.verdicts.security=='FAIL'
    assert 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert result.data_origin==result.verification_level==DataOrigin.EXAMPLE
    row=next(row for row in report.by_check if row.check_id=='SUP-08')
    assert row.single.security=='FAIL'
    assert report.execution_attempt_id=='EXAMPLE-field-trial'
    assert evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert store.verify()==[]


@pytest.mark.parametrize('module,method', [
    ('RequestValidation', '_read_validated_request'),
    ('RequestDelivery', '_relay_stream_and_record'),
    ('RequestFlow', 'chat'),
])
def test_checkout_flow_checks_split_loaded_methods(monkeypatch, module, method):
    from serving_runtime.gateway import request_flow
    from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
    plan, *_ = trial('0.5.23')
    binding = SglangOwnedGatewayCaseBinding({'0-before': plan.scope}, key=b'a' * 32)
    flow = object.__new__(request_flow.RequestFlow)
    assert binding.wrap_flow(flow).original is flow
    monkeypatch.setattr(getattr(request_flow, module), method, lambda *args: None)
    with pytest.raises(ValueError, match='FLOW_CODE_INVALID'):
        binding.wrap_flow(flow)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_checkout_gateway_sources_never_substitute_for_fixed_image(version):
    from pathlib import Path
    from guard_sglang.native_a.sglang_reuse_a_field_review import (
        gateway_source_candidates, gateway_source_preflight,
    )
    from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
    root = Path(__file__).resolve().parents[3] / 'runtime/src'
    local = {row['path']: (root / row['path']).read_bytes()
             for row in gateway_source_candidates()['sources']}
    target = dict(gateway_image=IMAGE_REFERENCE, version=version)
    fixed = {row['path'] for row in gateway_source_candidates(**target)['sources']}
    assert set(local) - fixed == {
        'serving_runtime/common/request_ids.py',
        'serving_runtime/gateway/request_validation.py',
        'serving_runtime/gateway/request_delivery.py',
        'serving_runtime/gateway/request_types.py',
    }
    with pytest.raises(ValueError, match='SOURCE_SET_INVALID'):
        gateway_source_preflight(local, **target)
    with pytest.raises(ValueError, match='BYTES_MISMATCH'):
        gateway_source_preflight({name: local[name] for name in fixed}, **target)
