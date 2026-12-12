"""Installed EXAMPLE finite model cohort; no real engine, auth or GPU proof."""
import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_model_preparation import validate_session,bind_exact_selection
from guard_sglang.native_a.sglang_reuse_a_model_cohort import prepare_model_input_cohort,model_cohort_bootstrap
from guard_sglang.native_a.sglang_reuse_a_model_inputs import SglangReuseAModelInputPlan
from guard_sglang.native_a.sglang_reuse_a_model_cohort_target import ModelCohortBootstrap
from guard_sglang.native_a.sglang_reuse_a_case_cohort import CaseInvocationRegistry,signed_case_permit,publish_case_permit
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from guard_sglang.native_a.sglang_reuse_a_exact_asgi import OwnedInvocationMiddleware
from test_native_a_model_inputs import args
from test_native_a_model_selection import fixture,recording,sensor


def bundle(version):
    p,k=args(version)
    context=dict(pid=os.getpid(),start_ticks=3,uid=1000,boot_sha256='e'*64,
        pid_namespace=4,time_namespace=5,time_offsets_sha256='f'*64)
    p[2]['context_sha256']=sha256_hex(canonical_json(context))
    plan=SglangReuseAModelInputPlan(*p,**k)
    return plan,context,prepare_model_input_cohort(plan)


def wire(rows):
    previous='0'*64;raw=[];now=time.monotonic_ns()
    for seq,row in enumerate(deepcopy(rows)):
        row.update(seq=seq,monotonic_ns=now+seq,previous_sha256=previous)
        line=canonical_json(row)+b'\n';previous=sha256_hex(line);raw.append(line)
    return b''.join(raw)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_two_normals_keep_parent_request_bindings_one_session_and_key_without_rearming(version):
    plan,context,(assets,private,prepared)=bundle(version)
    parent=plan.bootstrap('allowed-before')[2];before=canonical_json(plan.manifest())
    assert validate_session(prepared)==assets
    assert prepared['session']==parent['session'] and private==plan.bootstrap('allowed-before')[1]
    assert prepared['parent_prepared_sha256']==sha256_hex(canonical_json(parent))
    assert prepared['exact_selection_scope'] is None
    assert len(prepared['cohort_selection_scopes'])==2
    assert canonical_json(plan.manifest())==before
    assert 'denied' not in prepared['cohort_selection_scopes']
    assert prepared['schema'].endswith('/2') and parent['schema'].endswith('/1')
    with pytest.raises(ValueError,match='EXACT_SELECTION_MODE_REQUIRED'):
        bind_exact_selection(prepared,plan.case_scope('allowed-before'))
    assert not prepared['bootstrap_integrated'] and not prepared['runtime_qualified'] and not prepared['whole_check_complete']
    assert b'key_hex' not in canonical_json(prepared)
    assert evidence_contract('sglang_owned_model_input_cohort',plan)==(assets,private,prepared)
    assert evidence_contract('sglang_owned_model_cohort_bootstrap',prepared)==model_cohort_bootstrap(prepared)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['parent','key','scope','extra','target-asset','mixed-version'])
def test_untrusted_or_mixed_receipt_is_not_a_cohort(version,damage):
    _,_,(_,_,p)=bundle(version)
    if damage=='parent':p['parent_prepared_sha256']='0'*64
    elif damage=='key':p['private_files'][sensor.KEY_FILE]['sha256']='0'*64
    elif damage=='scope':p['cohort_selection_scopes']['0-after']['target_sha256']='0'*64
    elif damage=='extra':p['actual_auth_verified']=True
    elif damage=='target-asset':p['assets']['owned_a/sglang_reuse_a_model_cohort_target.py']['sha256']='0'*64
    else:p['cohort_selection_scopes']['0-after']['version']='0.5.23' if version=='0.5.22' else '0.5.22'
    with pytest.raises(ValueError,match='COHORT_SESSION_UNVERIFIED'):validate_session(p)


def observed(version,tmp_path,monkeypatch):
    plan,context,b= bundle(version);assets,private,prepared=b
    _,key,_=decode_key(private[sensor.KEY_FILE]);permits=tmp_path/'permits';permits.mkdir(mode=0o700)
    registry=CaseInvocationRegistry(prepared['cohort_selection_scopes'],key=key,directory=permits,
        fingerprint=lambda domain,raw:fingerprint(key,domain,raw),context_provider=lambda:context)
    holder={}
    def middleware(app):
        return OwnedInvocationMiddleware(app,registry=registry,emit=lambda e,p:holder['writer'].write(e,p))
    _,_,_,base,helper,observer,writer,modules=fixture(tmp_path,monkeypatch,version,bundle=b,
        configure_kwargs=dict(request_context=registry.request_context,asgi_middleware=middleware))
    holder['writer']=writer;seen=[]
    async def app(scope,receive,send):
        selected=registry.request_context.get()
        seen.append(None if selected is None else selected['case_id'])
        obj=modules[sensor.IO].GenerateReqInput();obj.rid='EXAMPLE-native-only-'+str(len(seen));obj.is_single=True
        assert modules[sensor.TOKENIZER].TokenizerManager()._init_req_state(obj,types.SimpleNamespace(scope=scope)) is obj
        await send({'type':'http.response.start','status':200,'headers':[]})
        await send({'type':'http.response.body','body':b'EXAMPLE-opaque','more_body':False})
        return obj
    async def receive():return {'type':'http.request','body':b'EXAMPLE-opaque'}
    async def send(message):return None
    wrapped=helper.Middleware(app)
    for i,(name,scope) in enumerate(prepared['cohort_selection_scopes'].items(),1):
        header=(str(i)*32).encode()
        raw=signed_case_permit(case_id=name,scope=scope,header_sha256=sha256_hex(header),
            registration_sha256=sha256_hex(('EXAMPLE-start-'+name).encode()),
            verification_receipt_sha256='a'*64,key=key,
            attempt_hmac_sha256=fingerprint(key,'asgi-attempt',name.encode()))
        publish_case_permit(permits,name,raw)
        request=dict(type='http',method='POST',path=scope['path'],headers=[(b'x-request-id',header)])
        assert asyncio.run(wrapped(request,receive,send)).rid.startswith('EXAMPLE-native-only-')
        # Same ID remains a working ordinary request, never a second selection.
        asyncio.run(wrapped(request,receive,send))
    rows=[json.loads(line) for line in recording(prepared,writer.events,writer.context).splitlines()]
    return prepared,rows,seen,registry


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_key_context_and_existing_assignment_hooks_keep_two_case_memberships(version,tmp_path,monkeypatch):
    prepared,rows,seen,registry=observed(version,tmp_path,monkeypatch)
    _,summary=evidence_contract('sglang_owned_model_parse',wire(rows),prepared)
    entries=[r for r in summary['asgi'] if r['phase']=='APP_ENTER']
    assert seen==['0-before',None,'0-after',None] and len(entries)==2
    assert len({r['selection_scope_sha256'] for r in entries})==2
    assignments=[r for r in summary['calls'] if r['source_module']==sensor.TOKENIZER and r['assignment_scope_matched']]
    assert len(assignments)==2
    assert {r['asgi_request_hmac_sha256'] for r in assignments}=={r['asgi_request_hmac_sha256'] for r in entries}
    assert len(summary['cohort_observed_scope_sha256'])==2 and 'model_cohort_selected_asgi_unobserved' not in summary['gaps']
    assert registry.request_context.get() is None and all(c.consumed for c in registry.children.values())
    assert summary['principal_identity_verified'] is summary['final_model_identity_verified'] is summary['whole_check_complete'] is False
    assert b'EXAMPLE-native-only-' not in wire(rows)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing','unknown','reused','context','window'])
def test_recorded_cohort_does_not_accept_absent_or_wrong_scope_or_process_window(version,damage,tmp_path,monkeypatch):
    prepared,rows,_,_=observed(version,tmp_path,monkeypatch)
    entries=[r for r in rows if r['event']=='SG_IDENTITY_ASGI' and r['payload']['phase']=='APP_ENTER']
    if damage=='missing':entries[0]['payload'].pop('selection_scope_sha256')
    elif damage=='unknown':entries[0]['payload']['selection_scope_sha256']='0'*64
    elif damage=='reused':entries[1]['payload']['selection_scope_sha256']=entries[0]['payload']['selection_scope_sha256']
    elif damage=='context':rows[0]['payload']['context']['start_ticks']+=1
    else:
        for row in rows:row['monotonic_ns']=prepared['cohort_selection_scopes']['0-before']['window_ns']['end_ns']+row['seq']+1
        previous='0'*64;raw=[]
        for row in rows:
            row['previous_sha256']=previous;line=canonical_json(row)+b'\n';previous=sha256_hex(line);raw.append(line)
    with pytest.raises(ValueError):
        evidence_contract('sglang_owned_model_parse',b''.join(raw) if damage=='window' else wire(rows),prepared)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_legacy_exact_wire_does_not_silently_accept_cohort_scope_key(version,tmp_path,monkeypatch):
    prepared,rows,_,_=observed(version,tmp_path,monkeypatch)
    legacy=deepcopy(prepared);legacy.pop('cohort_selection_scopes');legacy.pop('parent_prepared_sha256')
    legacy['assets'].pop('owned_a/sglang_reuse_a_model_cohort_target.py')
    legacy['schema']='guard-sglang-owned-a-model-session/1'
    legacy['exact_selection_scope']=prepared['cohort_selection_scopes']['0-before']
    validate_session(legacy)
    with pytest.raises(ValueError,match='ASGI_INVALID'):
        evidence_contract('sglang_owned_model_parse',wire(rows),legacy)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_target_source_closure_imports_without_guard_and_checks_actual_asset_bytes(version,tmp_path):
    _,_,(assets,private,prepared)=bundle(version)
    root=tmp_path/'assets';root.mkdir()
    for name,raw in assets.items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    recipe=model_cohort_bootstrap(prepared);(root/'recipe.json').write_bytes(canonical_json(recipe))
    (root/'private.json').write_bytes(private[sensor.KEY_FILE])
    code='''import sys,json,os
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from owned_a.sglang_reuse_a_model_cohort_target import ModelCohortBootstrap,sensor
root=Path(sys.argv[1]);sensor.ROOT=root
recipe=json.loads((root/'recipe.json').read_bytes());context=json.loads(sys.argv[2]);context['pid']=os.getpid()
from owned_a.sglang_reuse_a_send_wait import canonical_json,sha256_hex
for scope in recipe['scopes'].values():scope['context_sha256']=sha256_hex(canonical_json(context))
obj=ModelCohortBootstrap(recipe,private_key=(root/'private.json').read_bytes(),context_provider=lambda:context)
assert all(value is None for value in obj.snapshot()['cases'].values())
assert not obj.snapshot()['whole_scope_complete']
assert not any(n in sys.modules for n in ('guard','guard_sglang','sglang','torch','vllm'))
(root/'owned_a/sglang_reuse_a_exact_asgi.py').write_bytes(b'changed-source')
try:ModelCohortBootstrap(recipe,private_key=(root/'private.json').read_bytes(),context_provider=lambda:context)
except ValueError:pass
else:raise AssertionError('changed source accepted')
'''
    context=dict(pid=os.getpid(),start_ticks=3,uid=1000,boot_sha256='e'*64,
        pid_namespace=4,time_namespace=5,time_offsets_sha256='f'*64)
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(root),json.dumps(context)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('installed',[True,False])
def test_target_bootstrap_invokes_existing_singleton_once_with_exact_context_not_legacy_prefix(version,installed,tmp_path,monkeypatch):
    _,context,(assets,private,prepared)=bundle(version)
    for name,raw in assets.items():
        path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    monkeypatch.setattr(sensor,'ROOT',tmp_path)
    obj=ModelCohortBootstrap(model_cohort_bootstrap(prepared),private_key=private[sensor.KEY_FILE],context_provider=lambda:context)
    calls=[]
    def inert_install(**kwargs):calls.append(kwargs);return installed
    monkeypatch.setattr(sensor,'install',inert_install)
    assert obj.install(helper_source=assets['owned_a/sglang_reuse_a_identity_sensor.py']) is installed
    assert obj.install(helper_source=b'not-a-retry') is False and len(calls)==1
    assert calls[0]['request_context'] is obj.registry.request_context
    assert calls[0]['asgi_middleware'].__self__ is obj
    assert calls[0]['expected_key_sha256']==prepared['private_files'][sensor.KEY_FILE]['sha256']
    assert obj.snapshot()['installed'] is installed and not obj.snapshot()['actual_principal_verified']
