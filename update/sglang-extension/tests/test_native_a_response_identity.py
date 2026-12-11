"""Installed Relay/helper contracts and EXAMPLE Guard path; no HTTP/engine."""
import json,os,sys,subprocess,shutil
from dataclasses import replace
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import _context
from guard_sglang.native_a.sglang_reuse_a_response_ids import install_response_ids
from guard_sglang.native_a.sglang_reuse_a_response_identity import bind_engine_response_identity,SglangReuseAResponseIdentityCapture
from guard_sglang.native_a.sglang_reuse_a_response_bundle import response_identity_source_bundle
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding,signed_gateway_case_header,_CaseIO
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE,gateway_image_source_bundle
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
from test_native_a_gateway_case_binding import IO
from test_native_a_reused_identity import specimen
from test_native_a_reused_collection import setup,original_objects,assert_original_evd_res_report
from test_native_a_field_inputs import check,values


def observer(prepared,key):
    from serving_runtime.gateway.backend import BackendConfig
    from serving_runtime.gateway.relay import Relay
    backend=replace(BackendConfig.mock(('127.0.0.1',1)),kind='sglang');relay=Relay(backend,5,5,5)
    binding=SglangOwnedGatewayCaseBinding(prepared['cohort_selection_scopes'],key=key,gateway_image=IMAGE_REFERENCE,version=prepared['version'])
    obs=install_response_ids(relay,binding=binding,key=key,version=prepared['version'],gateway_image=IMAGE_REFERENCE,
        context_provider=_context,source_receipt_sha256='e'*64,emit=lambda event:None)
    return relay,binding,obs


def note(relay,binding,request,scope,journal,engine_id):
    rid=json.loads(journal.splitlines()[0])['request_id'];body=canonical_json(request.body)
    header=signed_gateway_case_header(request,encoded_body=body,scope=scope,key=binding.key)
    state=binding._begin(header,request.path,rid);assert state is not None
    token=binding.current.set(state)
    try:
        assert _CaseIO(IO(body,header),state).read_request_body(len(body))==body
        assert binding.claim(json.loads(journal.splitlines()[0])) is not None
        assert relay._response_ids.note(rid,engine_id) is None
    finally:binding.current.reset(token)
    # Keep the original actual classifier, including its mismatch.
    assert relay.response_id_receipt(rid)=='engine_response_id_mismatch'


def qualifier(prepared,field_caps):
    def verify(**kw):
        return SglangReuseAResponseIdentityCapture(prepared['version'],field_caps[kw['case_id']].case_binding_sha256,
            kw['scope_sha256'],kw['original_sha256'],kw['event_sha256'],kw['context_sha256'],'e'*64,'f'*64)
    return verify


def insufficient_report(draft,ex,pack,env,pol,plan,tmp_path):
    from guard.models import Evidence,utcnow,DataOrigin
    from guard.models.objects import Artifact
    from guard.core.judge import judge_evidence
    from guard.core.report import build_report
    from guard.store import Store
    store=Store(tmp_path/'store')
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes())
        artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,bytes=saved.bytes,
            collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-RESPONSE-ID-EXAMPLE',data_origin=draft.data_origin,plan=plan.ref(),check_id='REQ-08',
        side='single',environment=env.ref(),execution=dict(status=draft.status,attempt_id='EXAMPLE-reused-collection',
            executor=dict(name=ex.name,version=ex.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result=judge_evidence(check('REQ-08'),evd,pol,utcnow(),plan=plan);store.put(result)
    report=build_report(store,pack,plan,as_of=result.as_of,attempt_id='EXAMPLE-reused-collection',evidence=[evd],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert result.verification_level==DataOrigin.EXAMPLE and evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest
    assert store.verify()==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['same','other','missing','unqualified'])
def test_engine_note_and_native_RID_use_exact_input_domain_and_missing_originals_never_qualify(version,mode,tmp_path):
    args=specimen(tmp_path,version);plan,prepared,name,journal,cap,member,private,expected=args
    _,key,_=decode_key(private);relay,binding,obs=observer(prepared,key)
    body=plan.build_body(name)
    request=SglangReuseAPrivateFieldRequest(name,cap.case_binding_sha256,'POST',plan.scope['path'],sha256_hex(canonical_json(body)),body)
    engine_id='OTHER-native' if mode=='other' else 'PRIVATE-NATIVE-ID-DO-NOT-EXPORT'
    if mode!='missing':note(relay,binding,request,prepared['cohort_selection_scopes'][name],journal,engine_id)
    raw=canonical_json(obs.snapshot())
    result=bind_engine_response_identity(plan,prepared,name,journal,cap,member,private,raw,expected=expected,
        verify_capture=None if mode=='unqualified' else qualifier(prepared,{name:cap}))
    assert result['response_identity_consistent'] is (mode in {'same','unqualified'})
    assert result['response_identity_qualified'] is (mode=='same')
    assert not result['Runtime_response_classification_changed'] and not result['device_execution_verified']
    assert not result['whole_scope_complete']
    assert engine_id.encode() not in raw and key.hex().encode() not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['same','mismatch','missing'])
def test_selected_collection_flows_to_original_Guard_with_response_originals_not_status_only(version,mode,tmp_path,monkeypatch):
    pack,env,pol,guard_plan=original_objects(version)
    updates=dict(plan_ref=guard_plan.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),
        environment_ref=env.ref().model_dump(mode='json'),attempt_id='EXAMPLE-reused-collection')
    plan,col,ex,_,events=setup(tmp_path,monkeypatch,version,scope_updates=updates)
    _,key,_=decode_key(col.private_session_original);relay,binding,obs=observer(col.prepared,key);old_send=col.send_case
    def send(request):
        original=old_send(request)
        if not request.case_id.endswith('challenge') and mode!='missing':
            native='own-native-'+request.case_id if mode=='same' else 'wrong-native'
            note(relay,binding,request,col.prepared['cohort_selection_scopes'][request.case_id],original.journal,native)
        return original
    col.send_case=send
    col.bind_response_identity(lambda *a:canonical_json(obs.snapshot()),qualifier(col.prepared,col.captures))
    draft=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    assert draft.observations['reused_matrix_complete'].value is (mode=='same')
    assert draft.normal_control.succeeded is (True if mode=='same' else None)
    assert events.count('seal-once')==1
    assert col.snapshot()['engine_response_identity_required'] is True
    assert col.snapshot()['engine_response_identity_original_sha256']==sha256_hex(col.response_identity_original)
    if mode=='same':assert_original_evd_res_report(draft,ex,pack,env,pol,guard_plan,tmp_path)
    else:
        assert not draft.observations['reused_matrix_complete'].value
        assert 'response_identity_readback_unavailable' not in str(col.snapshot())  # Readback exists; identity does not.
        insufficient_report(draft,ex,pack,env,pol,guard_plan,tmp_path)
    assert b'own-native-' not in col.response_identity_original


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['image','context','source','already-used'])
def test_install_is_selected_source_checked_and_never_replaces_used_or_other_engine_state(version,damage,tmp_path,monkeypatch):
    import guard_sglang.native_a.sglang_reuse_a_response_ids as module
    from serving_runtime.gateway.backend import BackendConfig
    from serving_runtime.gateway.relay import Relay
    args=specimen(tmp_path,version);prepared=args[1];_,key,_=decode_key(args[6])
    relay=Relay(replace(BackendConfig.mock(('127.0.0.1',1)),kind='sglang'),5,5,5)
    binding=SglangOwnedGatewayCaseBinding(prepared['cohort_selection_scopes'],key=key)
    original=relay._response_ids
    kw=dict(binding=binding,key=key,version=version,gateway_image=IMAGE_REFERENCE,context_provider=_context,
        source_receipt_sha256='e'*64,emit=lambda event:None)
    if damage=='image':kw['gateway_image']='other-image'
    elif damage=='context':kw['context_provider']=lambda:None
    elif damage=='source':monkeypatch.setattr(module,'RELAY_CANDIDATE_SHA256','0'*64)
    else:original.note('OWN-existing','OWN-native')
    with pytest.raises(ValueError):install_response_ids(relay,**kw)
    assert relay._response_ids is original


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_target_bundle_cold_install_imports_without_Guard_or_engine_and_opens_no_network(version,tmp_path):
    import serving_runtime
    from test_native_a_gateway_flow_image import target_assets
    from test_native_a_exact_asgi import fixture
    target_assets(tmp_path)
    for bundle in (gateway_image_source_bundle(),response_identity_source_bundle()):
        for name,raw in bundle['assets'].items():
            path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    shutil.copytree(Path(serving_runtime.__file__).parent,tmp_path/'serving_runtime',ignore=shutil.ignore_patterns('__pycache__'))
    (tmp_path/'scope.json').write_bytes(canonical_json(fixture(version)[0].scope))
    code='''import sys,json,dataclasses
from pathlib import Path
root=Path(sys.argv[1]);sys.path.insert(0,str(root));version=sys.argv[2]
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.relay import Relay
from owned_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
from owned_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from owned_a.sglang_reuse_a_response_ids import install_response_ids,response_gateway_app_class
from owned_a.sglang_reuse_a_gateway_permits import make_gateway_app_class,SglangOwnedPermitRecords
from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.policy.policy import load_policy
base={};exec(compile((root/'guard_lifecycle_base.py').read_bytes(),str(root/'guard_lifecycle_base.py'),'exec',dont_inherit=True,optimize=0),base)
binding=SglangOwnedGatewayCaseBinding({'0-before':json.loads((root/'scope.json').read_bytes())},key=b'x'*32,gateway_image=IMAGE_REFERENCE,version=version)
relay=Relay(dataclasses.replace(BackendConfig.mock(('127.0.0.1',1)),kind='sglang'),5,5,5)
def audit(event,args):
 if event in {'socket.bind','socket.connect','subprocess.Popen'}:raise AssertionError('network/process operation attempted')
sys.addaudithook(audit)
obs=install_response_ids(relay,binding=binding,key=b'x'*32,version=version,gateway_image=IMAGE_REFERENCE,
 context_provider=base['_context'],source_receipt_sha256='e'*64,emit=lambda event:None)
assert not obs.snapshot()['events'] and not obs.snapshot()['installed_source_qualified']
def wrap_records(original):
 return SglangOwnedPermitRecords(original,scopes=binding.scopes,key=b'x'*32,expected=dict(environment='OWN',run_id='OWN',
 observation_session_id=original._observation_session_id,target_id='OWN',target_sha256='a'*64,
 runtime_policy_sha256='b'*64,principal_sha256='c'*64,model_alias='OWN'),publish=lambda *a:None,
 source_receipt_sha256='e'*64,case_binding=binding)
parent=make_gateway_app_class(GatewayApp,wrap_records=wrap_records,expected_source_sha256='25e50727da6a96c062bce5c4ddc3a8eedb6e7bb4515acc23468c917d2a161700',
 case_binding=binding,gateway_image=IMAGE_REFERENCE,version=version)
installed=[]
selected=response_gateway_app_class(parent,on_installed=installed.append,binding=binding,key=b'x'*32,version=version,gateway_image=IMAGE_REFERENCE,
 context_provider=base['_context'],source_receipt_sha256='e'*64,emit=lambda event:None)
config=MVPConfig(backend='sglang',backend_config_path=str(root/'not-used'),data_dir=str(root/'data'),gateway_port=8765,
 environment='OWN',run_id='OWN')
app=selected(config,load_policy(root/'missing-policy'),backend_config=dataclasses.replace(BackendConfig.mock(('127.0.0.1',1)),kind='sglang'))
assert app._relay._response_ids is app._owned_response_ids and app._server is None and app._thread is None
assert installed==[app._owned_response_ids]
assert not any(n in sys.modules for n in ('guard','guard_sglang','sglang','torch','vllm'))
'''
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(tmp_path),version],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
