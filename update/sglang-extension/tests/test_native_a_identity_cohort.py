"""Finite basic lifetime scope fixtures; no engine/retry/receiver effects."""
import asyncio,json,os,sys,time,types,subprocess
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a import sglang_reuse_a_identity_sensor as sensor
from guard_sglang.native_a.sglang_reuse_a_identity_preparation import candidate_session,bind_exact_selection,validate_session,source_profile
from guard_sglang.native_a.sglang_reuse_a_identity_cohort import bind_identity_cohort,identity_cohort_bootstrap
from guard_sglang.native_a.sglang_reuse_a_identity_cohort_target import IdentityCohortBootstrap,IDENTITY_HELPER_SHA256
from guard_sglang.native_a.sglang_reuse_a_identity_recording import parse_recording
from guard_sglang.native_a.sglang_reuse_a_case_cohort import CaseInvocationRegistry,signed_case_permit,publish_case_permit
from guard_sglang.native_a.sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware
from test_native_a_exact_asgi import fixture,context


def world(version,slot='lif12'):
    assets,private,parent=candidate_session(version,slot=slot,include_flow=False,include_scheduler=False)
    keyfile=sensor.session_paths(slot)[1];base=deepcopy(fixture(version)[0].scope)
    base['identity_session_sha256']=parent['private_files'][keyfile]['sha256']
    scopes={str(i)+'-before':{**deepcopy(base),'attempt_id':base['attempt_id']+'/'+str(i)} for i in range(2)}
    parent=bind_exact_selection(parent,scopes['0-before']);p=bind_identity_cohort(parent,scopes)
    return assets,private,parent,p


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['lif12','req12'])
def test_basic_receipt_retains_exact_parent_and_one_key_while_advanced_modes_stay_outside(version,slot):
    old,private,parent,p=world(version,slot)
    assets=validate_session(p);assert p['schema'].endswith('/2') and parent['schema'].endswith('/1')
    assert p['parent_prepared_sha256']==sha256_hex(canonical_json(parent))
    assert p['session']==parent['session'] and p['private_files']==parent['private_files']
    assert p['exact_selection_scope'] is None and all(assets[n]==raw for n,raw in old.items())
    assert not p['native_producer_registered'] and not p['whole_check_complete']
    with pytest.raises(ValueError,match='MODE_REQUIRED'):bind_exact_selection(p,parent['exact_selection_scope'])
    changed=deepcopy(p);changed['request_options_enabled']=True
    with pytest.raises(ValueError):validate_session(changed)
    assert b'key_hex' not in canonical_json(p)


def observed(version,tmp_path,monkeypatch):
    assets,private,parent,p=world(version)
    _,key,_=sensor.decode_key(private[sensor.session_paths('lif12')[1]])
    directory=tmp_path/'permits';directory.mkdir(mode=0o700)
    registry=CaseInvocationRegistry(p['cohort_selection_scopes'],key=key,directory=directory,
        fingerprint=lambda d,b:sensor.fingerprint(key,d,b),context_provider=context)
    path=Path(immutable.__file__);base=types.ModuleType('_OWN_IDENTITY_COHORT_BASE');base.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=0),vars(base))
    sensor.configure(base,source_profile(version),private[sensor.session_paths('lif12')[1]],
        slot='lif12',request_context=registry.request_context)
    observer=base.Observer({'session':p['session']},'a'*64);events=[]
    observer.emit=lambda e,v:events.append((e,deepcopy(v)))
    io=types.ModuleType(sensor.IO_MODULE);io.GenerateReqInput=type('GenerateReqInput',(),{})
    monkeypatch.setitem(sys.modules,sensor.IO_MODULE,io)
    observer.modules[sensor.SOURCE_MODULE]={};observer.modules[sensor.IO_MODULE]={}
    class TokenizerManager:
        def __init__(self):self.rid_to_state={}
        def _init_req_state(self,obj,request=None):self.rid_to_state[obj.rid]=object();return obj
    TokenizerManager._init_req_state=observer.wrap(sensor.SOURCE_MODULE,sensor.POINT,TokenizerManager._init_req_state)
    manager=TokenizerManager();seen=[]
    async def app(actual,receive,send):
        c=registry.request_context.get();seen.append(None if c is None else c['case_id'])
        obj=io.GenerateReqInput();obj.rid='OWN-private-native-'+str(len(seen))
        assert manager._init_req_state(obj,types.SimpleNamespace(scope=actual)) is obj
        await send(dict(type='http.response.start',status=200,headers=[]))
        await send(dict(type='http.response.body',body=b'OWN-opaque',more_body=False))
        return obj
    async def receive():return dict(type='http.request',body=b'OWN-opaque')
    async def send(message):return message
    wrapped=OwnedInvocationMiddleware(app,registry=registry,emit=observer.emit)
    for i,(name,selected) in enumerate(p['cohort_selection_scopes'].items(),1):
        header=(str(i)*32).encode();raw=signed_case_permit(case_id=name,scope=selected,
            header_sha256=sha256_hex(header),registration_sha256='d'*64,verification_receipt_sha256='e'*64,
            key=key,attempt_hmac_sha256=sensor.fingerprint(key,'asgi-attempt',name.encode()))
        publish_case_permit(directory,name,raw)
        actual=dict(type='http',method='POST',path=selected['path'],headers=[(b'x-request-id',header)])
        asyncio.run(wrapped(actual,receive,send));asyncio.run(wrapped(actual,receive,send))
    start=dict(schema=sensor.SCHEMA,profile=p['profile'],commit=p['source_commit_claim'],session=p['session'],
        settings_sha256=p['assets']['request-identity-lif12-settings.json']['sha256'],
        sensor_sha256=p['assets']['owned_a/sglang_reuse_a_identity_sensor.py']['sha256'],
        request_key_sha256=p['private_files'][sensor.session_paths('lif12')[1]]['sha256'],
        context=context(),producer_authenticated=False)
    rows=[dict(event='START',payload=start)]
    release=source_profile(version)
    for name in (sensor.SOURCE_MODULE,sensor.IO_MODULE):
        rows.append(dict(event='MODULE',payload=dict(module=name,verified=True,
            source_sha256=release['sources'][name.replace('.','/')+'.py']['sha256'],code_sha256='a'*64)))
    rows.extend(dict(event=e,payload=v) for e,v in events);rows.append(dict(event='END',payload={'reason':'SEALED'}))
    return rows,p,parent,seen


def wire(rows):
    raw=[];previous='0'*64;now=time.monotonic_ns()
    for seq,entry in enumerate(rows):
        row=dict(seq=seq,monotonic_ns=now+seq,previous_sha256=previous,**entry)
        line=canonical_json(row)+b'\n';previous=sha256_hex(line);raw.append(line)
    return b''.join(raw)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_two_exact_invocations_reach_existing_assignment_with_distinct_attempts_not_automatic_retry(version,tmp_path,monkeypatch):
    rows,p,parent,seen=observed(version,tmp_path,monkeypatch)
    raw=wire(rows);_,summary=parse_recording(raw,p)
    assert seen==['0-before',None,'1-before',None]
    assert summary['observed_assignment_count']==2 and len(summary['cohort_observed_scope_sha256'])==2
    entries=[r for r in summary['asgi'] if r['phase']=='APP_ENTER']
    assert len(entries)==2 and len({r['asgi_attempt_hmac_sha256'] for r in entries})==2
    assert not summary['producer_authenticated'] and not summary['runtime_qualified']
    assert b'OWN-private-native' not in raw and 'selected_identity_cohort_asgi_unobserved' not in summary['gaps']
    with pytest.raises(ValueError,match='ASGI_INVALID'):parse_recording(raw,parent)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing','unknown','reused','context'])
def test_missing_or_mixed_scope_never_becomes_a_lifetime_binding(version,damage,tmp_path,monkeypatch):
    rows,p,_,_=observed(version,tmp_path,monkeypatch)
    entries=[r['payload'] for r in rows if r['event']=='SG_IDENTITY_ASGI' and r['payload']['phase']=='APP_ENTER']
    if damage=='missing':entries[0].pop('selection_scope_sha256')
    elif damage=='unknown':entries[0]['selection_scope_sha256']='0'*64
    elif damage=='reused':entries[1]['selection_scope_sha256']=entries[0]['selection_scope_sha256']
    else:rows[0]['payload']['context']['start_ticks']+=1
    with pytest.raises(ValueError):parse_recording(wire(rows),p)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_private_helper_instances_keep_fixed_bytes_and_never_replace_public_helper_or_sys_modules(version,tmp_path,monkeypatch):
    _,private,_,p=world(version);bundle=identity_cohort_bootstrap(p)
    for name,raw in bundle['assets'].items():
        path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    monkeypatch.setattr(sensor,'ROOT',tmp_path)
    bootstrap=IdentityCohortBootstrap(bundle['recipe'],private_key=private[sensor.session_paths('lif12')[1]],context_provider=context)
    prior= sensor._BASE;modules=dict(sys.modules)
    a=bootstrap._module('sglang_reuse_a_identity_sensor.py',IDENTITY_HELPER_SHA256,'identity')
    b=bootstrap._module('sglang_reuse_a_identity_sensor.py',IDENTITY_HELPER_SHA256,'identity')
    flow=bootstrap._module('sglang_reuse_a_request_flow_sensor.py',sensor.FLOW_HELPER_SHA256,'flow')
    scheduler=bootstrap._module('sglang_reuse_a_scheduler_sensor.py',sensor.SCHEDULER_HELPER_SHA256,'scheduler')
    assert flow.PROFILE==sensor.FLOW_PROFILE and scheduler.PROFILE==sensor.SCHEDULER_PROFILE
    assert a is not b and a is not sensor and a._REQUEST is not b._REQUEST
    assert a._BASE is b._BASE is None and sensor._BASE is prior
    assert dict(sys.modules)==modules
    assert bootstrap.snapshot()['registry']['cases']=={'0-before':None,'1-before':None}
    assert not bootstrap.snapshot()['automatic_retry_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_finite_identity_target_source_closure_imports_without_guard_or_engine(version,tmp_path):
    _,private,_,p=world(version);bundle=identity_cohort_bootstrap(p)
    for name,raw in bundle['assets'].items():
        path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    (tmp_path/'recipe.json').write_bytes(canonical_json(bundle['recipe']))
    (tmp_path/'private.json').write_bytes(private[sensor.session_paths('lif12')[1]])
    code='''import sys,json,os
from pathlib import Path
root=Path(sys.argv[1]);sys.path.insert(0,str(root))
from owned_a.sglang_reuse_a_identity_cohort_target import IdentityCohortBootstrap,source
from owned_a.sglang_reuse_a_send_wait import canonical_json,sha256_hex
source.ROOT=root;recipe=json.loads((root/'recipe.json').read_bytes());ctx=json.loads(sys.argv[2]);ctx['pid']=os.getpid()
for scope in recipe['scopes'].values():scope['context_sha256']=sha256_hex(canonical_json(ctx))
obj=IdentityCohortBootstrap(recipe,private_key=(root/'private.json').read_bytes(),context_provider=lambda:ctx)
assert not obj.snapshot()['installed'] and not obj.snapshot()['automatic_retry_verified']
assert not any(n in sys.modules for n in ('guard','guard_sglang','sglang','torch','vllm'))
'''
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(tmp_path),json.dumps(context())],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
