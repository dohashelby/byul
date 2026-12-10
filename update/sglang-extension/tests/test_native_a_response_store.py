"""Actual protected metadata files and EXAMPLE Guard path, not field evidence."""
import json,os,stat,subprocess,sys,types
from pathlib import Path
from copy import deepcopy
import pytest
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_response_store import ResponseIdentitySnapshotSink,read_response_snapshot,NAME
from guard_sglang.native_a.sglang_reuse_a_response_store_bundle import response_store_source_bundle
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key
from test_native_a_response_identity import observer,note,qualifier,insufficient_report
from test_native_a_reused_identity import specimen
from test_native_a_reused_collection import setup,original_objects,assert_original_evd_res_report
from test_native_a_field_inputs import check,values


def args(prepared,private,tmp_path):
    session,_,digest=decode_key(private);directory=tmp_path/session;directory.mkdir(mode=0o700)
    kw=dict(session=session,version=prepared['version'],identity_session_sha256=digest,
        scopes=prepared['cohort_selection_scopes'],source_receipt_sha256='e'*64,base=immutable)
    return str(directory),kw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['same','missing'])
def test_producer_files_readback_member_binding_and_original_Guard_path(version,mode,tmp_path,monkeypatch):
    pack,env,pol,guard_plan=original_objects(version)
    updates=dict(plan_ref=guard_plan.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),
        environment_ref=env.ref().model_dump(mode='json'),attempt_id='EXAMPLE-reused-collection')
    plan,col,ex,_,events=setup(tmp_path,monkeypatch,version,scope_updates=updates)
    directory,kw=args(col.prepared,col.private_session_original,tmp_path);sink=ResponseIdentitySnapshotSink(directory,**kw)
    _,key,_=decode_key(col.private_session_original);relay,binding,obs=observer(col.prepared,key)
    obs.emit=sink.write_event;sink.bind(obs);old_send=col.send_case;receipts=[]
    def send(request):
        original=old_send(request)
        if mode=='same' and not request.case_id.endswith('challenge'):
            note(relay,binding,request,col.prepared['cohort_selection_scopes'][request.case_id],original.journal,'own-native-'+request.case_id)
        return original
    def capture(*_):
        raw,receipt=read_response_snapshot(directory,**kw,gateway_context=immutable._context());receipts.append(receipt)
        return raw
    col.send_case=send;col.bind_response_identity(capture,qualifier(col.prepared,col.captures))
    try:
        draft=ex.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
        assert len(receipts)==1 and events.count('seal-once')==1
        assert receipts[0]['snapshot_sha256']==sha256_hex(col.response_identity_original)
        assert not receipts[0]['current_target_source_qualified']
        assert draft.normal_control.succeeded is (True if mode=='same' else None)
        assert receipts[0]['generation']==(1+len(col.prepared['cohort_selection_scopes']) if mode=='same' else 1)
        if mode=='same':assert_original_evd_res_report(draft,ex,pack,env,pol,guard_plan,tmp_path)
        else:insufficient_report(draft,ex,pack,env,pol,guard_plan,tmp_path)
        assert b'own-native-' not in (Path(directory)/NAME).read_bytes()
        assert stat.S_IMODE((Path(directory)/NAME).stat().st_mode)==0o600
    finally:sink.close()
    assert (Path(directory)/NAME).is_file() and (Path(directory)/'ACTIVE').is_file()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['used-directory','file-mode','wrong-context','wrong-attempt','unknown-field'])
def test_reused_or_mixed_metadata_never_becomes_a_same_execution_readback(version,damage,tmp_path):
    a=specimen(tmp_path,version);directory,kw=args(a[1],a[6],tmp_path)
    sink=ResponseIdentitySnapshotSink(directory,**kw);relay,binding,obs=observer(a[1],decode_key(a[6])[1]);sink.bind(obs)
    before=(Path(directory)/NAME).read_bytes()
    try:
        if damage=='used-directory':
            with pytest.raises(ValueError,match='FRESH_DIRECTORY_REQUIRED'):ResponseIdentitySnapshotSink(directory,**kw)
            assert (Path(directory)/NAME).read_bytes()==before
        elif damage=='unknown-field':
            obs.events.append({'body':'OWN-FORBIDDEN-RAW'})
            with pytest.raises(ValueError,match='METADATA_INVALID'):sink.write_event(None)
            assert (Path(directory)/NAME).read_bytes()==before and b'OWN-FORBIDDEN-RAW' not in before
        else:
            selected=dict(kw);ctx=immutable._context()
            if damage=='file-mode':(Path(directory)/NAME).chmod(0o644)  # Own test file only.
            elif damage=='wrong-context':ctx['start_ticks']+=1
            else:
                selected['scopes']=deepcopy(kw['scopes'])
                for scope in selected['scopes'].values():scope['attempt_id']+='-other'
            with pytest.raises((ValueError,OSError)):read_response_snapshot(directory,**selected,gateway_context=ctx)
    finally:sink.close()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_preserve_callback_receives_exact_checked_file_bytes_and_cannot_modify_returned_receipt(version,tmp_path):
    a=specimen(tmp_path,version);directory,kw=args(a[1],a[6],tmp_path)
    sink=ResponseIdentitySnapshotSink(directory,**kw);_,_,obs=observer(a[1],decode_key(a[6])[1]);sink.bind(obs)
    captured=[]
    def preserve(raw,receipt):
        captured.append((raw,receipt['file_sha256']));receipt.clear()
    try:
        snapshot,receipt=read_response_snapshot(directory,**kw,gateway_context=immutable._context(),preserve_original=preserve)
        assert captured==[((Path(directory)/NAME).read_bytes(),receipt['file_sha256'])]
        assert sha256_hex(captured[0][0])==receipt['file_sha256']
        assert sha256_hex(snapshot)==receipt['snapshot_sha256'] and receipt['version']==version
        assert receipt['session']==kw['session'] and not receipt['current_target_source_qualified']
    finally:sink.close()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_store_asset_closure_and_real_empty_readback_without_Guard_or_engine(version,tmp_path):
    from test_native_a_gateway_flow_image import target_assets
    from guard_sglang.native_a.sglang_reuse_a_response_bundle import response_identity_source_bundle
    from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import gateway_image_source_bundle
    from test_native_a_exact_asgi import fixture
    import serving_runtime,shutil
    target_assets(tmp_path)
    for bundle in (response_identity_source_bundle(),gateway_image_source_bundle(),response_store_source_bundle()):
        for name,raw in bundle['assets'].items():
            p=tmp_path/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    shutil.copytree(Path(serving_runtime.__file__).parent,tmp_path/'serving_runtime',ignore=shutil.ignore_patterns('__pycache__'))
    (tmp_path/'scope.json').write_bytes(canonical_json(fixture(version)[0].scope))
    code='''import sys,json,types,dataclasses
from pathlib import Path
root=Path(sys.argv[1]);version=sys.argv[2];sys.path.insert(0,str(root))
from owned_a.sglang_reuse_a_response_store import ResponseIdentitySnapshotSink,read_response_snapshot
from owned_a.sglang_reuse_a_response_ids import install_response_ids
from owned_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
from owned_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.relay import Relay
base=types.ModuleType('_OWN_immutable');base.__file__=str(root/'guard_lifecycle_base.py')
exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
scope=json.loads((root/'scope.json').read_bytes());scopes={'0-before':scope};session='a'*32
directory=root/session;directory.mkdir(mode=0o700)
kw=dict(session=session,version=version,identity_session_sha256=scope['identity_session_sha256'],scopes=scopes,source_receipt_sha256='e'*64,base=base)
sink=ResponseIdentitySnapshotSink(str(directory),**kw)
binding=SglangOwnedGatewayCaseBinding(scopes,key=b'x'*32,gateway_image=IMAGE_REFERENCE,version=version)
relay=Relay(dataclasses.replace(BackendConfig.mock(('127.0.0.1',1)),kind='sglang'),5,5,5)
obs=install_response_ids(relay,binding=binding,key=b'x'*32,version=version,gateway_image=IMAGE_REFERENCE,
 context_provider=base._context,source_receipt_sha256='e'*64,emit=sink.write_event)
sink.bind(obs)
raw,receipt=read_response_snapshot(str(directory),**kw,gateway_context=base._context())
assert not json.loads(raw)['events'] and receipt['generation']==1 and not receipt['current_target_source_qualified']
sink.close()
assert not any(n in sys.modules for n in ('guard','guard_sglang','sglang','torch','vllm'))
'''
    done=subprocess.run([sys.executable,'-I','-S','-c',code,str(tmp_path),version],capture_output=True,text=True)
    assert done.returncode==0,done.stderr
