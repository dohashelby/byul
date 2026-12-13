"""OWN EXAMPLE pair originals and real Guard storage/judge/report API."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import json,os,time
import pytest,yaml
from guard.models import canonical_json,sha256_hex,CheckDef,Pack,Environment,Policy,Plan,Evidence,utcnow
from guard.models.objects import Artifact
from guard.core.judge import judge_evidence
from guard.core.report import build_report
from guard.store import Store
from guard.adapters.vllm_lifecycle_sensor import _context
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_identity_trials import SglangReuseAIdentityPlan
from guard_sglang.native_a.sglang_reuse_a_identity_gateway_trials import SglangReuseAIdentityGatewayCollector,SglangReuseAIdentityGatewayExecutor,factory
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from guard_sglang.native_a.sglang_reuse_a_field_review import gateway_source_candidates
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseACohortNativeOriginal
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership
from test_native_a_identity_gateway_collection import specimen
from test_native_a_input_path import recording
from test_native_a_sampling_trial_native import packet

VERSIONS=['0.5.22','0.5.23']

def values():return dict(result_binding='originating_connection',client_request_id_trust='untrusted_correlation')

def setup(tmp_path,version,*,partial=False,drift=False,bad_native=False):
    old,originals,expected=specimen(tmp_path,version)
    check=CheckDef.model_validate(yaml.safe_load(Path(os.environ['BYUL_A_REQ11_CHECK']).read_text(encoding='utf-8')))
    pack=Pack(manifest=dict(pack_id='PACK-OWN-IDENTITY',revision=1,engines=['sglang'],checks=['REQ-11'],
        files_sha256=[],review={'status':'DRAFT'}),checks={'REQ-11':check})
    env=Environment(id='ENV-OWN-IDENTITY',data_origin='EXAMPLE',engine=dict(name='sglang',version=version)).seal()
    pol=Policy(id='POL-OWN-IDENTITY',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'REQ-11':values()}).seal()
    selected=Plan(id='PLAN-OWN-IDENTITY',data_origin='EXAMPLE',mode='audit',
        inputs=dict(pack=pack.ref(),policy=pol.ref(),environments=[env.ref()]),inventory_complete={'REQ':False},
        items=[dict(check_id='REQ-11',check_revision=check.revision,applicability='UNDETERMINED',
            reason='OWN Gateway identity diagnostic only',selected=True,priority='HIGH')]).seal()
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(old.scope);scope.update(identity_session_sha256=prepared['private_files']['input-path-req08-key.json']['sha256'],
        environment_ref=env.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),plan_ref=selected.ref().model_dump(mode='json'))
    root=Path(os.environ['BYUL_A_GATEWAY_IMAGE_RAW_ROOT'])
    files={r['path']:(root/r['path']).read_bytes() for r in gateway_source_candidates()['sources']}
    plan=SglangReuseAIdentityPlan(scope,model_alias='owned-model',installed_gateway_files=files,gateway_image=IMAGE_REFERENCE,
        policy_original=canonical_json(dict(schema_version='runtime-mvp/1.2',profile='default',extra_fields={})))
    for name,original in originals.items():
        originals[name]=replace(original,capture=replace(original.capture,case_binding_sha256=plan.request(name).case_binding_sha256))
    sent=[];cuts=[];policy=values()
    def send(requests):
        sent.append(tuple(r.case_id for r in requests))
        if drift:policy['result_binding']='OWN_CHANGED'
        names=[r.case_id for r in requests]
        if partial and names[0]=='1-before':names=names[:1]
        return {name:originals[name] for name in names}
    def capture(actual,selected_input,names):
        assert actual is plan and names==tuple(plan.cases);cuts.append(names);ctx=_context()
        raw=canonical_json(packet('guard-sglang-owned-a-input-recording-capture/1',selected_input['session'],
            selected_input['assets']['input-path-req08-settings.json']['sha256'],recording(selected_input,[],ctx),ctx))
        return SglangReuseACohortNativeOriginal(b'{}' if bad_native else raw,{})
    collector=SglangReuseAIdentityGatewayCollector(plan,prepared,private['input-path-req08-key.json'],policy_values=policy,
        expected=expected,send_pair=send,capture_native=capture)
    return check,pack,env,pol,selected,collector,sent,cuts,policy

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('partial',[False,True])
def test_pair_originals_and_single_final_seal_preserve_actual_Guard_insufficient_evidence_not_recipient_pass(tmp_path,version,partial):
    check,pack,env,pol,plan,c,sent,cuts,policy=setup(tmp_path,version,partial=partial)
    boot=c.bootstrap();assert len(boot['observer']['scopes'])==16 and sum(boot['case_stream_modes'].values())==8
    assert not boot['installed'] and not boot['independent_receiver_ready']
    ex=factory('request_binding',dict(sglang_owned_identity_gateway_live=dict(collector=c,local_example=True)),version=version)
    draft=ex.run(check,env,policy,None,tmp_path/'draft')
    assert len(sent)==8 and len(cuts)==1 and len(c.originals)==(15 if partial else 16)
    assert c.review is not None and c.native_review is not None and c.native_original.membership_wires=={}
    assert c.review['original_gateway_scope_complete'] is (not partial)
    assert all(r['exact_asgi_entry_count']==0 and not r['raw_absence_is_nonarrival'] for r in c.native_review['cases'].values())
    assert draft.status=='ABORTED' and draft.data_origin=='EXAMPLE' and draft.normal_control.succeeded is None
    assert not draft.observations['collection_complete'].value and not draft.observations['output_binding_verified'].collected
    assert len(draft.challenges)==8 and all(x.attempted and not x.observations['whole_case_verified'] for x in draft.challenges)
    assert b'guard identity' not in draft.artifacts[0].path.read_bytes()
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):c(policy)
    store=Store(tmp_path/'store')
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        a=store.put_artifact(item.path.read_bytes());artifacts.append(Artifact(name=item.name,path=a.path,sha256=a.sha256,
            bytes=a.bytes,collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-OWN-IDENTITY',data_origin=draft.data_origin,plan=plan.ref(),check_id='REQ-11',side='single',
        environment=env.ref(),execution=dict(status=draft.status,attempt_id='OWN-identity-attempt',
            executor=dict(name=ex.name,version=ex.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);res=judge_evidence(check,evd,pol,utcnow(),plan=plan);store.put(res)
    report=build_report(store,pack,plan,as_of=res.as_of,attempt_id='OWN-identity-attempt',evidence=[evd],judged=[res]);store.put(report)
    assert res.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in res.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in res.security_failure_tags
    assert evd.ref() in report.inputs_manifest and res.ref() in report.inputs_manifest and store.verify()==[]

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['policy','expected','version'])
def test_foreign_configuration_stops_before_pair_callback_or_capture(tmp_path,version,damage):
    check,_,env,_,_,c,sent,cuts,policy=setup(tmp_path,version)
    if damage=='policy':policy['client_request_id_trust']='OWN_CHANGED'
    elif damage=='expected':c.expected['principal_sha256']='0'*64
    else:
        with pytest.raises(ValueError,match='FACTORY_VERSION_UNMATCHED'):
            factory('request_binding',dict(sglang_owned_identity_gateway_live=dict(collector=c,local_example=True)),version='0.5.22' if version=='0.5.23' else '0.5.23')
        assert sent==cuts==[];return
    with pytest.raises(ValueError,match='SCOPE_UNMATCHED'):SglangReuseAIdentityGatewayExecutor(c).run(check,env,policy,None,tmp_path/'draft')
    assert sent==cuts==[]

@pytest.mark.parametrize('version',VERSIONS)
def test_mid_callback_change_keeps_first_pair_originals_and_one_final_capture_without_requalifying(tmp_path,version):
    check,_,env,_,_,c,sent,cuts,policy=setup(tmp_path,version,drift=True)
    draft=SglangReuseAIdentityGatewayExecutor(c,local_example=True).run(check,env,policy,None,tmp_path/'draft')
    assert len(sent)==1 and len(c.originals)==2 and len(cuts)==1 and c.review is None and c.native_original is not None
    assert draft.config['policy_values_sha256']==sha256_hex(canonical_json(values()))

@pytest.mark.parametrize('version',VERSIONS)
def test_changed_private_body_never_reaches_sender_even_when_old_public_body_hash_is_still_present(tmp_path,version):
    check,_,env,_,_,c,sent,cuts,policy=setup(tmp_path,version)
    c.plan._requests['0-before'].body['model']='OTHER'
    draft=SglangReuseAIdentityGatewayExecutor(c,local_example=True).run(check,env,policy,None,tmp_path/'draft')
    assert sent==[] and len(cuts)==1 and c.originals=={}
    assert 'private_case_request_changed_before_pair' in [e['code'] for e in c.events]
    assert not draft.normal_control.attempted

@pytest.mark.parametrize('version',VERSIONS)
def test_bad_native_capture_keeps_Gateway_originals_but_no_native_or_arrival_qualification(tmp_path,version):
    check,_,env,_,_,c,_,cuts,policy=setup(tmp_path,version,bad_native=True)
    draft=SglangReuseAIdentityGatewayExecutor(c,local_example=True).run(check,env,policy,None,tmp_path/'draft')
    assert len(c.originals)==16 and c.review['original_gateway_scope_complete'] and c.native_original is not None
    assert len(cuts)==1 and c.native_review is None
    assert not draft.observations['collection_complete'].value

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',[None,'header-domain','member-invocation'])
def test_nonempty_actual_private_member_and_declared_asgi_original_join_only_current_case_metadata(tmp_path,version,damage):
    check,_,env,_,_,c,_,_,policy=setup(tmp_path,version)
    def capture(plan,prepared,names):
        name='0-before';scope=prepared['cohort_selection_scopes'][name];ctx=_context()
        rid=json.loads(c.originals[name].journal.splitlines()[0])['request_id']
        header=fingerprint(decode_key(c.private)[1],'asgi-header' if damage!='header-domain' else 'native-request',rid.encode())
        invocation='e'*64;session,key,digest=decode_key(c.private)
        parent=tmp_path/'actual-private-member';parent.mkdir(mode=0o700);directory=parent/session;directory.mkdir(mode=0o700)
        member=SglangReuseANativeMembership(directory,scope);member.bind(session,key,digest)
        assert member.publish('OWN-native-fixture',ctx,dict(pid=os.getpid(),closed=False,request=header,
            invocation='f'*64 if damage=='member-invocation' else invocation))
        memberwire=canonical_json(dict(schema='guard-sglang-input-native-membership-reader/1',reader_context=ctx,
            capture=member.capture(ctx),producer_authenticated=False))
        common=dict(asgi_request_hmac_sha256=header,asgi_invocation_hmac_sha256=invocation,more_body=None,output_delivery_verified=False)
        events=[('SG_IDENTITY_ASGI',dict(**common,phase='APP_ENTER',selection_scope_sha256=sha256_hex(canonical_json(scope)))),
            ('SG_IDENTITY_ASGI',dict(**common,phase='APP_RETURN'))]
        raw=canonical_json(packet('guard-sglang-owned-a-input-recording-capture/1',prepared['session'],
            prepared['assets']['input-path-req08-settings.json']['sha256'],recording(prepared,events,ctx,start_ns=time.monotonic_ns()),ctx))
        return SglangReuseACohortNativeOriginal(raw,{name:memberwire})
    c.capture_native=capture
    SglangReuseAIdentityGatewayExecutor(c,local_example=True).run(check,env,policy,None,tmp_path/'draft')
    assert c.native_review is not None
    r=c.native_review['cases']['0-before']
    assert r['dispatch_membership_observed']
    assert r['gateway_to_asgi_member_consistent'] is (damage is None)
    assert not r['native_output_binding_verified'] and not r['independent_arrival_verified']
    assert not c.native_review['whole_scope_complete']
    assert b'OWN-native-fixture' not in canonical_json(c.native_review)

@pytest.mark.parametrize('version',VERSIONS)
def test_bound_worker_and_consumer_outputs_stay_unobserved_without_native_dispatch_and_never_pass(tmp_path,version):
    from guard_sglang.native_a.sglang_reuse_a_output_attribution import (
        SglangReuseAWorkerOutputOriginal,SglangReuseAConsumerReceiveOriginal)
    check,_,env,_,_,c,_,_,policy=setup(tmp_path,version)
    worker_context=dict(pid=101,start_ticks=101,uid=1000,boot_sha256='b'*64,pid_namespace=101,time_namespace=101,
        time_offsets_sha256='c'*64)
    consumer_context=dict(pid=202,start_ticks=202,uid=1000,boot_sha256='b'*64,pid_namespace=202,time_namespace=202,
        time_offsets_sha256='c'*64)
    def worker_capture(plan,prepared,names):
        assert plan is c.plan and names==tuple(plan.cases)
        return {name:SglangReuseAWorkerOutputOriginal(version,name,sha256_hex(canonical_json(plan.scopes[name])),
            sha256_hex(('native-'+name).encode()),worker_context,plan.request(name).stream,2,
            sha256_hex(('output-'+name).encode()),'length') for name in names}
    def consumer_capture(plan,prepared,names):
        return {name:SglangReuseAConsumerReceiveOriginal(version=version,case_id=name,
            case_binding_sha256=plan.request(name).case_binding_sha256,
            scope_sha256=sha256_hex(canonical_json(plan.scopes[name])),context=consumer_context,
            connection_sha256=sha256_hex(('connection-'+name).encode()),stream=plan.request(name).stream,status=200,
            response_id_sha256=sha256_hex(('response-'+name).encode()),content_sha256=sha256_hex(('output-'+name).encode()),
            completion_tokens=2,chunk_count=1,first_sequence=1,last_sequence=1,terminal_observed=True,complete=True)
            for name in names}
    def no_qualification(**kwargs):raise AssertionError('unobserved dispatch must not be qualified')
    before=c.configuration_sha256;c.bind_output_attribution(worker_capture,consumer_capture,no_qualification)
    assert c.configuration_sha256!=before
    with pytest.raises(ValueError,match='BIND_INVALID'):
        c.bind_output_attribution(worker_capture,consumer_capture,no_qualification)
    draft=SglangReuseAIdentityGatewayExecutor(c,local_example=True).run(check,env,policy,None,tmp_path/'draft')
    assert c.output_attribution is not None and not c.output_attribution['response_binding_verified']
    assert c.output_attribution['confirmed_violations']==[] and c.output_attribution['unobserved_cases']
    assert draft.observations['output_binding_verified'].value is False
    assert draft.observations['output_binding_verified'].collected
    assert draft.observations['output_binding_gap'].value.startswith('native_dispatch_membership_missing')
    assert not draft.observations['output_binding_cases_verified'].collected
    assert not draft.observations['security_violations'].collected
    assert c.snapshot()['output_attribution_selected'] is True
