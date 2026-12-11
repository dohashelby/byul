"""Real local Runtime START -> permit -> ASGI/assignment; no engine/HTTP."""
import asyncio,json,sys,time,types,subprocess
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a import sglang_reuse_a_identity_sensor as sensor
from guard_sglang.native_a.sglang_reuse_a_identity_attempts import identity_cohort_attempt_markers
from guard_sglang.native_a.sglang_reuse_a_gateway_permits import SglangOwnedPermitRecords
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding,signed_gateway_case_header,_CaseFlow
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from guard_sglang.native_a.sglang_reuse_a_case_cohort import CaseInvocationRegistry,publish_case_permit
from guard_sglang.native_a.sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
from guard_sglang.native_a.sglang_reuse_a_identity_preparation import source_profile,bind_exact_selection
from guard_sglang.native_a.sglang_reuse_a_identity_cohort import bind_identity_cohort
from guard_sglang.native_a.sglang_reuse_a_identity_recording import parse_recording
from guard_sglang.native_a.sglang_reuse_a_request_lifetime import _trial_invocations
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from test_native_a_identity_cohort import world,wire
from test_native_a_exact_asgi import context
from test_native_a_gateway_case_binding import setup,IO


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['lif12','req12'])
@pytest.mark.parametrize('selected',[False,True])
def test_explicit_markers_join_persisted_START_commit_and_same_actual_ASGI_assignment(version,slot,selected,tmp_path,monkeypatch):
    _,private,_,prepared=world(version,slot);scopes=prepared['cohort_selection_scopes']
    private_key=private[sensor.session_paths(slot)[1]];_,key,_=sensor.decode_key(private_key)
    markers=evidence_contract('sglang_owned_identity_cohort_attempt_markers',prepared,private_key)
    plan,_,_,_,old,flow,_,_,order,_,_=setup(tmp_path,version)
    binding=SglangOwnedGatewayCaseBinding(scopes,key=key,gateway_image=IMAGE_REFERENCE,version=version)
    directory=tmp_path/'actual-permits';directory.mkdir(mode=0o700);published=[]
    def publish(name,raw):
        original_rows,corrupt=old.original.store.read_all();assert not corrupt
        assert original_rows[-1]['phase']=='started' and not original_rows[-1]['delivery']['attempted']
        published.append((name,json.loads(raw)));order.append(('commit',name))
        return publish_case_permit(directory,name,raw)
    proxy=SglangOwnedPermitRecords(old.original,scopes=scopes,key=key,expected=old.expected,publish=publish,
        source_receipt_sha256='a'*64,case_binding=binding,attempt_markers=markers if selected else None)
    flow._records=proxy;gateway=_CaseFlow(flow,binding)
    registry=CaseInvocationRegistry(scopes,key=key,directory=directory,
        fingerprint=lambda d,b:sensor.fingerprint(key,d,b),context_provider=context)
    base=types.ModuleType('_OWN_attempt_base');base.__file__=immutable.__file__
    exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
    sensor.configure(base,source_profile(version),private_key,slot=slot,request_context=registry.request_context)
    observer=base.Observer({'session':prepared['session']},'a'*64);events=[]
    observer.emit=lambda e,p:events.append(dict(event=e,payload=deepcopy(p)))
    io=types.ModuleType(sensor.IO_MODULE);io.GenerateReqInput=type('GenerateReqInput',(),{})
    monkeypatch.setitem(sys.modules,sensor.IO_MODULE,io)
    observer.modules[sensor.SOURCE_MODULE]={};observer.modules[sensor.IO_MODULE]={}
    class TokenizerManager:
        def __init__(self):self.rid_to_state={}
        def _init_req_state(self,obj,request=None):self.rid_to_state[obj.rid]=object();return obj
    TokenizerManager._init_req_state=observer.wrap(sensor.SOURCE_MODULE,sensor.POINT,TokenizerManager._init_req_state)
    manager=TokenizerManager()
    async def app(actual,receive,send):
        obj=io.GenerateReqInput();obj.rid='OWN-native-value-not-exported-'+str(len(manager.rid_to_state))
        assert manager._init_req_state(obj,types.SimpleNamespace(scope=actual)) is obj
        return 'OWN-return'
    async def receive():return dict(type='http.request',body=b'')
    async def send(message):return None
    wrapped=OwnedInvocationMiddleware(app,registry=registry,emit=observer.emit);trials=[]
    for i,(name,scope) in enumerate(scopes.items(),1):
        body=plan.build_body('0-before');raw=canonical_json(body)
        request=SglangReuseAPrivateFieldRequest(name,sha256_hex(name.encode()),'POST',scope['path'],sha256_hex(raw),body)
        header=signed_gateway_case_header(request,encoded_body=raw,scope=scope,key=key);rid=f'{i:032x}'
        assert gateway.chat(IO(raw,header),rid) is raw
        assert order[-2:]==[('commit',name),('original-relay',rid)]
        permit=published[-1][1]['value'];assert permit['attempt_hmac_sha256']==(markers[name] if selected else None)
        actual=dict(type='http',method='POST',path=scope['path'],headers=[(b'x-request-id',rid.encode())])
        assert asyncio.run(wrapped(actual,receive,send))=='OWN-return'
        trials.append(dict(case_id=name,attempted=True,external_request_hmac_sha256=sensor.fingerprint(key,'asgi-header',rid.encode()),
            expected_attempt_hmac_sha256=markers[name]))
    release=source_profile(version)
    rows=[dict(event='START',payload=dict(schema=sensor.SCHEMA,profile=prepared['profile'],commit=release['source_commit'],
        session=prepared['session'],settings_sha256=prepared['assets'][f'request-identity-{slot}-settings.json']['sha256'],
        sensor_sha256=prepared['assets']['owned_a/sglang_reuse_a_identity_sensor.py']['sha256'],
        request_key_sha256=sha256_hex(private_key),context=context(),producer_authenticated=False))]
    for module in (sensor.SOURCE_MODULE,sensor.IO_MODULE):
        rows.append(dict(event='MODULE',payload=dict(module=module,verified=True,
            source_sha256=release['sources'][module.replace('.','/')+'.py']['sha256'],code_sha256='b'*64)))
    rows+=events;rows.append(dict(event='END',payload=dict(reason='SEALED')))
    raw=wire(rows);_,summary=parse_recording(raw,prepared)
    summary['physical_process_binding_verified']=True  # Declared fixture only, no target capability.
    joined=_trial_invocations([dict(summary=summary)],trials)
    assert set(joined)==(set(scopes) if selected else set())
    assert summary['observed_assignment_count']==2 and not summary['runtime_qualified']
    snap=proxy.registration_snapshot();assert len(snap['events'])==2
    assert all(e['target_commit_ack_matched'] for e in snap['events'])
    assert all(('attempt_hmac_sha256' in e) is selected for e in snap['events'])
    assert not snap['producer_authenticated'] and not snap['whole_scope_complete']
    assert b'OWN-native-value-not-exported' not in raw and key.hex().encode() not in canonical_json(snap)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing','unknown','duplicate','unsigned'])
def test_marker_selection_is_closed_and_never_uses_sequential_fallback(version,damage,tmp_path):
    _,private,_,p=world(version);scopes=p['cohort_selection_scopes'];_,key,_=sensor.decode_key(private[sensor.session_paths('lif12')[1]])
    markers=identity_cohort_attempt_markers(p,private[sensor.session_paths('lif12')[1]])
    binding=SglangOwnedGatewayCaseBinding(scopes,key=key)
    _,_,_,_,old,*_=setup(tmp_path,version)
    if damage=='missing':markers.pop(next(iter(markers)))
    elif damage=='unknown':markers['7-after']='c'*64
    elif damage=='duplicate':markers={name:'c'*64 for name in markers}
    else:binding=None
    with pytest.raises(ValueError,match='ATTEMPT_MARKERS_INVALID'):
        SglangOwnedPermitRecords(old.original,scopes=scopes,key=key,expected=old.expected,publish=lambda *a:None,
            source_receipt_sha256='a'*64,case_binding=binding,attempt_markers=markers)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_marker_preparer_preserves_real_helper_domain_and_rejects_wrong_session_or_reused_attempt(version):
    _,private,parent,p=world(version);raw=private[sensor.session_paths('lif12')[1]];_,key,_=sensor.decode_key(raw)
    markers=identity_cohort_attempt_markers(p,raw)
    assert markers=={n:sensor.fingerprint(key,'asgi-attempt',s['attempt_id'].encode()) for n,s in p['cohort_selection_scopes'].items()}
    with pytest.raises(ValueError):identity_cohort_attempt_markers(parent,raw)
    changed=json.loads(raw);changed['key_hex']='00'*32
    with pytest.raises(ValueError):identity_cohort_attempt_markers(p,canonical_json(changed))
    scopes=deepcopy(p['cohort_selection_scopes']);scopes['1-before']['attempt_id']=scopes['0-before']['attempt_id']
    scopes['1-before']['window_ns']['end_ns']-=1
    parent=bind_exact_selection(parent,scopes['0-before']);ambiguous=bind_identity_cohort(parent,scopes)
    with pytest.raises(ValueError,match='SCOPE_AMBIGUOUS'):identity_cohort_attempt_markers(ambiguous,raw)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_marker_Gateway_constructor_stays_guard_free_and_copies_finite_metadata(version,tmp_path):
    from test_native_a_gateway_flow_image import target_assets
    from test_native_a_exact_asgi import fixture
    target_assets(tmp_path);(tmp_path/'scope.json').write_bytes(canonical_json(fixture(version)[0].scope))
    code='''import sys,json,types
from pathlib import Path
root=Path(sys.argv[1]);sys.path.insert(0,str(root))
from owned_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
from owned_a.sglang_reuse_a_gateway_permits import SglangOwnedPermitRecords
scopes={'0-before':json.loads((root/'scope.json').read_bytes())};key=b'x'*32
binder=SglangOwnedGatewayCaseBinding(scopes,key=key)
markers={'0-before':'d'*64}
obj=SglangOwnedPermitRecords(types.SimpleNamespace(append=lambda record:True),scopes=scopes,key=key,
 expected=dict(environment='OWN',run_id='OWN',observation_session_id='OWN',target_id='OWN',
 target_sha256='a'*64,runtime_policy_sha256='b'*64,principal_sha256='c'*64,model_alias='OWN'),
 publish=lambda *a:None,source_receipt_sha256='e'*64,case_binding=binder,attempt_markers=markers)
markers['0-before']='0'*64
assert obj.attempt_markers['0-before']=='d'*64
assert not obj.registration_snapshot()['producer_authenticated']
assert not any(name in sys.modules for name in ('guard','guard_sglang','sglang','torch','vllm'))
'''
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(tmp_path)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
