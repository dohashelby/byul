"""Actual local metadata observer/Writer/member FD, never a live client/engine."""
import asyncio,json,subprocess,sys,types,os
from pathlib import Path
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex,Environment,Policy,Plan,Pack,Evidence,utcnow
from guard.models.objects import Artifact
from guard.store import Store
from guard.core.judge import judge_evidence
from guard.core.report import build_report
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan
from guard_sglang.native_a.sglang_reuse_a_buffer_sensor import SglangReuseABufferObserver
from guard_sglang.native_a.sglang_reuse_a_buffer_session import SglangReuseABufferSession
from guard_sglang.native_a.sglang_reuse_a_buffer_capture import prepare_buffer_session,buffer_capture_contract
from guard_sglang.native_a.sglang_reuse_a_buffer_membership_join import review_buffer_request_correspondence
from guard_sglang.native_a.sglang_reuse_a_buffer_trials import SglangReuseABufferTrialCollector
from guard_sglang.native_a.sglang_reuse_a_buffer_analysis import SglangReuseABufferRecordingExecutor
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from test_native_a_buffer_sensor import specimen
from test_native_a_buffer_preparation import args
from test_native_a_buffer_gateway_review import expected_for,original
from test_native_a_identity_collection import template

VERSIONS=['0.5.22','0.5.23']


def originals(tmp_path,version,*,before=False,references=None):
    old,site,native,parent,owner,_,active,_,kw,_=specimen(tmp_path,version,'054',references=references)
    _,private,fresh=evidence_contract('sglang_owned_input_session',version,slot='req08')
    rawkey=private['input-path-req08-key.json'];sid,key,key_sha=decode_key(rawkey)
    p,k=args(version);scope=deepcopy(old.scopes['0-before']);target=dict(example='OWN-TARGET')
    scope.update(identity_session_sha256=key_sha,target_sha256=sha256_hex(canonical_json(target)))
    plan=SglangReuseABufferInputPlan(p[0],p[1],scope,fresh,**k);prepared=plan.prepared
    active.update(selection_scope_sha256=sha256_hex(canonical_json(prepared['cohort_selection_scopes']['0-before'])),
        request=fingerprint(key,'asgi-header',sha256_hex(b'0-before')[:32].encode()))
    kw.update(scopes=prepared['cohort_selection_scopes'],fingerprint=lambda d,b:fingerprint(key,d,b))
    observer=SglangReuseABufferObserver(old.sites,**kw)
    assets,receipt=prepare_buffer_session(prepared,sites=observer.sites,source_receipt_sha256='a'*64)
    root=tmp_path/'source';directory=root/'data'/receipt['session'];directory.mkdir(parents=True,mode=0o700)
    for name,raw in assets.items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    base=types.ModuleType('_owned_buffer_correspondence_base');base.__file__=immutable.__file__
    exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
    original_open=base._open_directory;base._open_directory=lambda path:original_open(str(directory))
    sink=SglangReuseABufferSession(base,receipt=receipt,scopes=prepared['cohort_selection_scopes']);observer.emit=sink.emit
    invoke=lambda:asyncio.run(observer.wrap(parent,native_original=native,site=site)(owner,dict(type='http.response.body')))
    if before:assert invoke() is None
    memberdir=tmp_path/'member'/sid;memberdir.mkdir(parents=True,mode=0o700)
    member=SglangReuseANativeMembership(memberdir,prepared['cohort_selection_scopes']['0-before']);member.bind(sid,key,key_sha)
    ctx=immutable._context();assert member.publish('OWN-CPU-native',ctx,active)
    wire=canonical_json(dict(schema='guard-sglang-input-native-membership-reader/1',reader_context=ctx,
        capture=member.capture(ctx),producer_authenticated=False))
    if not before:assert invoke() is None
    sink.close();contract=buffer_capture_contract(receipt,prepared,reader_template=template())
    reader=contract['reader_source'].replace("ROOT = Path('/guard-lifecycle')",'ROOT = Path('+repr(str(root))+')')
    packet=json.loads(subprocess.run([sys.executable,'-I','-c',reader],capture_output=True,check=True).stdout)
    expected=expected_for(plan);gateway={'0-before':original(plan,'normal-before',expected,target)}
    return packet,dict(receipt=receipt,prepared=prepared,membership_originals={'0-before':wire},plan=plan,
        gateway_originals=gateway,gateway_context=expected,private_session_original=rawkey),p[0],p[1]


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('before',[False,True])
def test_same_request_source_member_gateway_originals_keep_pre_assignment_send_distinct_from_worker_consumption(tmp_path,version,before):
    packet,kw,_,_=originals(tmp_path,version,before=before);review=review_buffer_request_correspondence(packet,**kw);row=review['cases'][0]
    assert row['source_member_correspondence_verified'] and row['gateway_source_case_consistent']
    assert len(row['source_references'])==2
    assert row['samples_before_membership_publication']==(2 if before else 0)
    assert row['samples_at_or_after_membership_publication']==(0 if before else 2)
    assert not review['all_selected_source_member_correspondences_verified']  # Other4 are not observed.
    for key in ('observed_membership_is_complete_connection_inventory','connection_is_request_exclusive',
        'source_return_is_buffer_release','actual_buffer_cost_inventory_or_release_verified',
        'actual_client_close_or_recipient_verified','independent_client_clock_verified','downstream_nonarrival_verified',
        'actual_worker_or_device_consumption_verified','source_target_actor_qualified','whole_scope_complete'):
        assert review[key] is False
    assert kw['private_session_original'] not in canonical_json(review) and b'OWN-CPU-native' not in canonical_json(review)


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['missing','malformed','header','invocation','native','digest','clock','source-process','foreign-case','private-key'])
def test_missing_foreign_or_inconsistent_source_member_original_never_confirms_connection_return_or_nonarrival(tmp_path,version,damage):
    packet,kw,_,_=originals(tmp_path,version)
    if damage=='missing':kw['membership_originals']={}
    elif damage=='malformed':kw['membership_originals']['0-before']=b'{}'
    elif damage=='source-process':packet['files'][0]['context_before']=None
    elif damage=='foreign-case':kw['membership_originals']['foreign']=kw['membership_originals']['0-before']
    elif damage=='private-key':kw['private_session_original']=b'{}'
    else:
        data=json.loads(kw['membership_originals']['0-before']);value=data['capture']['value']
        if damage=='header':value['asgi_request_hmac_sha256']='0'*64
        elif damage=='invocation':value['asgi_invocation_hmac_sha256']='0'*64
        elif damage=='native':value['native_request_hmac_sha256']='0'*64
        elif damage=='digest':data['capture']['record_sha256']='0'*64
        else:
            data['reader_context']['time_namespace']+=1;value['clock_context']['time_namespace']+=1
        kw['membership_originals']['0-before']=canonical_json(data)
    if damage in {'foreign-case','private-key'}:
        with pytest.raises(ValueError):review_buffer_request_correspondence(packet,**kw)
    else:
        review=review_buffer_request_correspondence(packet,**kw);row=review['cases'][0]
        assert not row['source_member_correspondence_verified'] and not row['gateway_source_case_consistent'] and row['gaps']
        assert row['source_references']==[] and not review['source_return_is_buffer_release'] and not review['downstream_nonarrival_verified']


@pytest.mark.parametrize('version',VERSIONS)
def test_existing_control_collector_binds_once_and_retains_only_valid_closed_membership_original_artifact(tmp_path,version):
    packet,kw,check,policy=originals(tmp_path,version);plan=kw['plan'];calls=[]
    def send(controls):return {c.request.case_id:original(plan,c.role,kw['gateway_context'],dict(example='OWN-TARGET')) for c in controls}
    c=SglangReuseABufferTrialCollector(plan,kw['receipt'],send_group=send,capture_source=lambda *a:canonical_json(packet))
    c.bind_gateway_context(kw['gateway_context'])
    def capture(prepared):assert prepared==kw['prepared'];calls.append(True);return kw['membership_originals']
    c.bind_request_membership(capture,private_session_original=kw['private_session_original'])
    c(c.selected());snap=c.snapshot()
    assert calls==[True] and snap['membership_original_review']['cases'][0]['gateway_source_case_consistent']
    assert set(c.membership_originals)=={'0-before'} and not snap['membership_original_review']['whole_scope_complete']
    with pytest.raises(ValueError,match='BIND_INVALID'):c.bind_request_membership(capture)
    assert kw['private_session_original'] not in canonical_json(snap)


@pytest.mark.parametrize('version',VERSIONS)
def test_Gateway_context_requires_actual_current_private_key_before_membership_binding(tmp_path,version):
    packet,kw,_,_=originals(tmp_path,version)
    c=SglangReuseABufferTrialCollector(kw['plan'],kw['receipt'],send_group=lambda a:{},capture_source=lambda *a:canonical_json(packet))
    c.bind_gateway_context(kw['gateway_context'])
    with pytest.raises(ValueError,match='PRIVATE_SESSION_REQUIRED'):c.bind_request_membership(lambda a:{})
    with pytest.raises(ValueError):c.bind_request_membership(lambda a:{},private_session_original=b'{}')
    assert not c.attempted and c.membership_capture is None


@pytest.mark.parametrize('version',VERSIONS)
def test_valid_closed_member_original_reaches_guard_artifact_EVD_RES_RPT_without_actual_cost_release_or_receiver_pass(tmp_path,version):
    p,_=args(version);check,policy=p[:2]
    pack=Pack(manifest=dict(pack_id='PACK-OWN-BUFFER-MEMBER',revision=1,engines=['sglang'],checks=['LIF-04'],
        files_sha256=[],review={'status':'DRAFT'}),checks={'LIF-04':check})
    env=Environment(id='ENV-OWN-BUFFER-MEMBER',data_origin='EXAMPLE',engine=dict(name='sglang',version=version)).seal()
    pol=Policy(id='POL-OWN-BUFFER-MEMBER',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'LIF-04':policy}).seal()
    plan=Plan(id='PLAN-OWN-BUFFER-MEMBER',data_origin='EXAMPLE',mode='audit',inputs=dict(pack=pack.ref(),policy=pol.ref(),environments=[env.ref()]),
        inventory_complete={'LIF':False},items=[dict(check_id='LIF-04',check_revision=check.revision,applicability='UNDETERMINED',
            reason='OWN correspondence only',selected=True,priority='HIGH')]).seal()
    packet,kw,_,_=originals(tmp_path,version,references=dict(environment_ref=env.ref().model_dump(mode='json'),
        policy_ref=pol.ref().model_dump(mode='json'),plan_ref=plan.ref().model_dump(mode='json')))
    inputs=kw['plan']
    def send(controls):return {c.request.case_id:original(inputs,c.role,kw['gateway_context'],dict(example='OWN-TARGET')) for c in controls}
    c=SglangReuseABufferTrialCollector(inputs,kw['receipt'],send_group=send,capture_source=lambda *a:canonical_json(packet))
    c.bind_gateway_context(kw['gateway_context']);c.bind_request_membership(lambda a:kw['membership_originals'],
        private_session_original=kw['private_session_original'])
    ex=SglangReuseABufferRecordingExecutor(scope=inputs.scope,policy_values_sha256=inputs.policy_sha,receipt=kw['receipt'],
        prepared=kw['prepared'],collector=c,local_example=True)
    draft=ex.run(check,env,policy,None,tmp_path/'draft')
    item=next(a for a in draft.artifacts if a.name=='buffer-membership-0-before.json')
    assert item.path.read_bytes()==kw['membership_originals']['0-before'] and item.path.stat().st_mode&0o777==0o600
    assert all(kw['private_session_original'] not in a.path.read_bytes() and b'OWN-ACTOR' not in a.path.read_bytes() for a in draft.artifacts)
    assert not draft.observations['activation_scope_complete'].value and draft.status=='ABORTED'
    store=Store(tmp_path/'store')
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        a=store.put_artifact(item.path.read_bytes());artifacts.append(Artifact(name=item.name,path=a.path,sha256=a.sha256,
            bytes=a.bytes,collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-OWN-BUFFER-MEMBER',data_origin=draft.data_origin,plan=plan.ref(),check_id='LIF-04',side='single',
        environment=env.ref(),execution=dict(status=draft.status,attempt_id='OWN-buffer-member',
            executor=dict(name=ex.name,version=ex.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);res=judge_evidence(check,evd,pol,utcnow(),plan=plan);store.put(res)
    rpt=build_report(store,pack,plan,as_of=res.as_of,attempt_id='OWN-buffer-member',evidence=[evd],judged=[res]);store.put(rpt)
    assert res.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in res.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in res.security_failure_tags
    assert evd.ref() in rpt.inputs_manifest and res.ref() in rpt.inputs_manifest and store.verify()==[]
