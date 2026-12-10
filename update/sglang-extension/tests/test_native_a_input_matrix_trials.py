"""OWN EXAMPLE normal-only collector -> unchanged Guard EVD/RES/RPT."""
from copy import deepcopy
from dataclasses import replace
import json
import pytest
from guard.models import (canonical_json,sha256_hex,Environment,Policy,Plan,Pack,Evidence,utcnow)
from guard.models.objects import Artifact
from guard.core.judge import judge_evidence
from guard.core.report import build_report
from guard.store import Store
from guard_sglang.native_a.sglang_reuse_a_input_matrix_trials import (
    SglangReuseAInputMatrixNormalCollector,SglangReuseAInputMatrixNormalExecutor,factory)
from guard_sglang.native_a.sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseACohortNativeOriginal
from test_native_a_input_matrix_identity import specimen
from test_native_a_input_matrix_preparation import check,values,source
from test_native_a_field_inputs import token_fixture
from test_native_a_sampling_trial_native import packet
from test_native_a_input_path import recording


def setup(tmp_path,version,*,failed=False):
    definition=check();pack=Pack(manifest=dict(pack_id='PACK-OWN-INPUT-MATRIX',revision=1,engines=['sglang'],
        checks=['REQ-09'],files_sha256=[],review={'status':'DRAFT'}),checks={'REQ-09':definition})
    env=Environment(id='ENV-OWN-INPUT',data_origin='EXAMPLE',engine=dict(name='sglang',version=version)).seal()
    pol=Policy(id='POL-OWN-INPUT',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'REQ-09':values()}).seal()
    selected=Plan(id='PLAN-OWN-INPUT',data_origin='EXAMPLE',mode='audit',
        inputs=dict(pack=pack.ref(),policy=pol.ref(),environments=[env.ref()]),inventory_complete={'REQ':False},
        items=[dict(check_id='REQ-09',check_revision=definition.revision,applicability='UNDETERMINED',
            reason='OWN EXAMPLE normal collector plumbing only',selected=True,priority='MEDIUM')]).seal()
    args,expected=specimen(tmp_path,version);old,cohort,_,original,memberwire,keyraw=args
    scope=deepcopy(old.scope);scope.update(environment_ref=env.ref().model_dump(mode='json'),
        plan_ref=selected.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'))
    plan=SglangReuseAInputMatrixPlan(definition,values(),scope,model_alias='owned-model',
        protocol_original=source(version),token_fixture=token_fixture(scope))
    current=plan.prepare_native_cohort(cohort['prepared']);ctx=json.loads(memberwire)['reader_context'];sent=[];cuts=[]
    def send(request):
        sent.append(request.case_id)
        if failed and len(sent)==1:raise RuntimeError('OWN-PRIVATE-ERROR-MUST-NOT-EXPORT')
        rid=sha256_hex(request.case_id.encode())[:32]
        rows=[json.loads(r) for r in original.journal.splitlines()]
        for row in rows:row['request_id']=row['upstream_request_id']=rid
        raw=b'\n'.join(canonical_json(r) for r in rows)
        return replace(original,journal=raw,capture=replace(original.capture,
            case_binding_sha256=request.case_binding_sha256,journal_sha256=sha256_hex(raw),request_id_sha256=sha256_hex(rid.encode())))
    def capture(actual,names):
        assert actual is plan;cuts.append(tuple(names));members={}
        session,key,digest=decode_key(keyraw)
        for name in names:
            parent=tmp_path/('witness-'+name);parent.mkdir(mode=0o700)
            directory=parent/session;directory.mkdir(mode=0o700)
            bridge=SglangReuseANativeMembership(directory,current['prepared']['cohort_selection_scopes'][name]);bridge.bind(session,key,digest)
            rid=sha256_hex(name.encode())[:32]
            assert bridge.publish('OWN-PRIVATE-native-'+name,ctx,dict(pid=ctx['pid'],closed=False,
                request=fingerprint(key,'asgi-header',rid.encode()),invocation=sha256_hex(('OWN-'+name).encode())))
            members[name]=canonical_json(dict(schema='guard-sglang-input-native-membership-reader/1',
                reader_context=ctx,capture=bridge.capture(ctx),producer_authenticated=False))
        prepared=current['prepared'];wire=recording(prepared,[],ctx)
        raw=canonical_json(packet('guard-sglang-owned-a-input-recording-capture/1',prepared['session'],
            prepared['assets']['input-path-req08-settings.json']['sha256'],wire,ctx))
        return SglangReuseACohortNativeOriginal(raw,members)
    collector=SglangReuseAInputMatrixNormalCollector(plan,cohort['prepared'],keyraw,expected=expected,send_case=send,capture_native=capture)
    return definition,pack,env,pol,selected,collector,sent,cuts


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('failed',[False,True])
def test_finite_collection_retains_originals_seals_once_and_reports_insufficient_original_scope(version,failed,tmp_path):
    definition,pack,env,pol,selected,collector,sent,cuts=setup(tmp_path,version,failed=failed)
    selected_factory=executor_factory('input_validation','sglang-owned-input-matrix-normal',version)
    assert selected_factory.keywords['version']==version
    ex=selected_factory(dict(sglang_owned_input_matrix_normal_live=dict(collector=collector,local_example=True)))
    draft=ex.run(definition,env,values(),None,tmp_path/'draft')
    assert sent==['0-before','0-after','1-before','1-after'] and len(cuts)==1
    snap=collector.snapshot();assert not snap['requests_retried'] and not snap['boundary_trials_attempted']
    assert len(snap['original_case_ids'])==(3 if failed else 4)
    assert len(snap['reviewed_case_ids'])==(3 if failed else 4)
    assert snap['native_original_retained'] and type(collector.native_original) is SglangReuseACohortNativeOriginal
    assert snap['input_packet_sha256']==sha256_hex(collector.native_original.packet)
    assert b'OWN-PRIVATE' not in canonical_json(snap)
    assert draft.status=='ABORTED' and draft.data_origin=='EXAMPLE' and draft.normal_control.succeeded is None
    assert draft.observations['input_matrix_complete'].value is False
    assert not draft.observations['input_matrix_cases'].collected
    assert draft.observations['input_matrix_planned'].value==list(collector.plan.required_challenges)
    assert all(not c.attempted for c in draft.challenges)
    raw=draft.artifacts[0].path.read_bytes();review=json.loads(raw)
    assert all(r['identity']['identity_consistent'] and not r['actual_worker_consumption_verified'] for r in review['normal_reviews'].values())
    assert b'OWN-PRIVATE' not in raw and b'1234567' not in raw and b'2345678' not in raw
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(collector.plan)
    assert len(sent)==4 and len(cuts)==1
    store=Store(tmp_path/'store')
    for obj in (env,pol,selected):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append(Artifact(name=item.name,path=saved.path,
            sha256=saved.sha256,bytes=saved.bytes,collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-OWN-INPUT',data_origin=draft.data_origin,plan=selected.ref(),check_id='REQ-09',side='single',
        environment=env.ref(),execution=dict(status=draft.status,attempt_id='OWN-input-attempt',
            executor=dict(name=ex.name,version=ex.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result=judge_evidence(definition,evd,pol,utcnow(),plan=selected);store.put(result)
    report=build_report(store,pack,selected,as_of=result.as_of,attempt_id='OWN-input-attempt',evidence=[evd],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest and store.verify()==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_injected_collector_or_foreign_scope_fails_before_sender(version,tmp_path):
    definition,_,env,_,_,collector,sent,cuts=setup(tmp_path,version)
    with pytest.raises(ValueError):factory('input_validation',dict(sglang_owned_input_matrix_normal_live=dict(collector={},local_example=True)))
    ex=SglangReuseAInputMatrixNormalExecutor(collector,local_example=True)
    with pytest.raises(ValueError,match='SCOPE_UNMATCHED'):ex.run(definition,env,{**values(),'max_input_tokens':9},None,tmp_path/'draft')
    assert sent==cuts==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selector_binds_version_and_rejects_foreign_collector_before_sender(version,tmp_path):
    _,_,_,_,_,collector,sent,cuts=setup(tmp_path,version)
    other='0.5.22' if version=='0.5.23' else '0.5.23'
    selected=executor_factory('input_validation','sglang-owned-input-matrix-normal',other)
    with pytest.raises(ValueError,match='FACTORY_VERSION_UNMATCHED'):
        selected(dict(sglang_owned_input_matrix_normal_live=dict(collector=collector,local_example=True)))
    assert sent==cuts==[]
    for args in [('input_validation','sglang-owned-input-matrix-normal','0.5.24'),
        ('sampling_validation','sglang-owned-input-matrix-normal',version),('input_validation','unknown',version)]:
        assert executor_factory(*args) is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('stage',['constructor','before-send'])
def test_mutated_selected_policy_values_cannot_keep_old_receipt_or_reach_sender(version,stage,tmp_path):
    _,_,_,_,_,collector,sent,cuts=setup(tmp_path,version)
    # A count-only limit change does not alter normal body/case manifests.
    collector.plan.values['max_input_tokens']=9
    with pytest.raises(ValueError,match='POLICY_CHANGED'):
        if stage=='constructor':
            SglangReuseAInputMatrixNormalCollector(collector.plan,collector.cohort['prepared'],collector.private,
                expected=collector.expected,send_case=collector.send_case,capture_native=collector.capture_native)
        else:collector(collector.plan)
    assert sent==cuts==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_policy_drift_during_sender_stops_further_calls_but_preserves_first_original_and_final_seal(version,tmp_path):
    definition,_,env,_,_,collector,sent,cuts=setup(tmp_path,version)
    frozen=collector.plan.policy_sha;send=collector.send_case
    def drift(request):
        original=send(request);collector.plan.values['max_input_tokens']=9;return original
    collector.send_case=drift
    draft=SglangReuseAInputMatrixNormalExecutor(collector,local_example=True).run(definition,env,values(),None,tmp_path/'draft')
    assert sent==['0-before'] and len(cuts)==1
    assert sorted(collector.originals)==['0-before'] and collector.native_original is not None
    assert collector.reviews=={} and not collector.snapshot()['selected_policy_unchanged']
    assert draft.status=='ABORTED' and draft.config['policy_values_sha256']==frozen
    assert not draft.observations['input_matrix_complete'].value


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_optional_sampling_original_reuses_same_seal_and_missing_validation_stays_unobserved(version,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_sampling_preparation import prepare_sampling_session
    from guard_sglang.native_a.sglang_reuse_a_sampling_trial_native import SglangReuseASamplingNativeOriginal
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    definition,_,env,_,_,legacy,sent,cuts=setup(tmp_path,version)
    prepared=legacy.cohort['prepared'];_,receipt=prepare_sampling_session(prepared,tool_id=3)
    def capture(plan,names):
        native=legacy.capture_native(plan,names);context=json.loads(native.membership_wires[names[0]])['reader_context']
        start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],
            session=receipt['session'],input_session=prepared['session'],cohort_sha256=receipt['cohort_sha256'],
            settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
            writer_helper_sha256=BASE_SHA256,context=context,producer_authenticated=False)
        lines=[];previous='0'*64
        for n,(event,payload) in enumerate([('START',start),('END',dict(reason='SEALED'))]):
            raw=canonical_json(dict(seq=n,event=event,payload=payload,previous_sha256=previous,monotonic_ns=100+n))+b'\n'
            lines.append(raw);previous=sha256_hex(raw)
        sampling=canonical_json(packet('guard-sglang-owned-a-sampling-recording-capture/1',receipt['session'],
            receipt['config_sha256'],b''.join(lines),context))
        return SglangReuseASamplingNativeOriginal(native.packet,sampling,native.membership_wires)
    collector=SglangReuseAInputMatrixNormalCollector(legacy.plan,prepared,legacy.private,
        expected=legacy.expected,send_case=legacy.send_case,capture_native=capture,
        sampling_receipt=receipt,validation_source_receipt_sha256='e'*64)
    draft=SglangReuseAInputMatrixNormalExecutor(collector,local_example=True).run(definition,env,values(),None,tmp_path/'draft')
    assert len(sent)==4 and len(cuts)==1 and len(collector.reviews)==4
    assert type(collector.native_original) is SglangReuseASamplingNativeOriginal
    assert draft.config['validation_settings_capture_enabled'] and draft.config['sampling_receipt_sha256']==sha256_hex(canonical_json(receipt))
    assert all(not r['input_validation_join_consistent'] and 'same_request_validation_settings_input_pair_unobserved_or_ambiguous' in r['gaps'] for r in collector.reviews.values())
    assert draft.status=='ABORTED' and not draft.observations['input_matrix_complete'].value
    assert collector.snapshot()['sampling_packet_sha256']==sha256_hex(collector.native_original.sampling_packet)
    assert b'OWN-PRIVATE' not in draft.artifacts[0].path.read_bytes()
    with pytest.raises(ValueError,match='SOURCE_RECEIPT_REQUIRED'):
        SglangReuseAInputMatrixNormalCollector(legacy.plan,prepared,legacy.private,expected=legacy.expected,
            send_case=legacy.send_case,capture_native=capture,sampling_receipt=receipt)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_optional_rule_source_is_checked_before_sender_and_never_fills_a_missing_source(version,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_sampling_preparation import prepare_sampling_session
    from test_native_a_input_length_rules import original
    _,_,_,_,_,legacy,sent,cuts=setup(tmp_path,version)
    _,receipt=prepare_sampling_session(legacy.cohort['prepared'],tool_id=3)
    options=dict(expected=legacy.expected,send_case=legacy.send_case,capture_native=legacy.capture_native,
        sampling_receipt=receipt,validation_source_receipt_sha256='e'*64,
        validation_source_filename='/OWN-source/'+version+'/tokenizer_manager.py')
    good=SglangReuseAInputMatrixNormalCollector(legacy.plan,legacy.cohort['prepared'],legacy.private,
        **options,validation_source_original=original(version))
    assert good.snapshot()['validation_rule_sites_sha256'] and sent==cuts==[]
    with pytest.raises(ValueError,match='RULE_SOURCE_INVALID'):
        SglangReuseAInputMatrixNormalCollector(legacy.plan,legacy.cohort['prepared'],legacy.private,**options)
    with pytest.raises(ValueError,match='RULE_SOURCE_INVALID'):
        SglangReuseAInputMatrixNormalCollector(legacy.plan,legacy.cohort['prepared'],legacy.private,
            **options,validation_source_original=original(version)+b'\n')
    assert sent==cuts==[]
