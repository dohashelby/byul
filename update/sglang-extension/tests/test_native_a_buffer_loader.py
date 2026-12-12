"""Isolated private loader, real protected Writer, inert disconnected source.

No module-level Uvicorn execution, server, network, engine or actual reader.
"""
import asyncio,contextvars,json,os,subprocess,sys,types
from copy import deepcopy
from pathlib import Path
from asyncio.selector_events import _SelectorSocketTransport
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan
from guard_sglang.native_a.sglang_reuse_a_buffer_sources import compile_buffer_sites
from guard_sglang.native_a.sglang_reuse_a_buffer_capture import prepare_buffer_session,buffer_capture_contract,buffer_loader_bootstrap
from guard_sglang.native_a.sglang_reuse_a_buffer_loader import configure_buffer_loader
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from test_native_a_buffer_sensor import source
from test_native_a_buffer_preparation import args
from test_native_a_identity_collection import template


def setup(tmp_path,version):
    p,k=args(version);assets,keys,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    context=immutable._context();scope=deepcopy(p[2]);raw_key=keys['input-path-req08-key.json']
    scope.update(context_sha256=sha256_hex(canonical_json(context)),identity_session_sha256=sha256_hex(raw_key))
    plan=SglangReuseABufferInputPlan(p[0],p[1],scope,prepared,**k)
    originals,_,catalog,_=source(version,'054');filenames={}
    for name,raw in originals.items():
        path=tmp_path/'installed-protocol'/(name.rsplit('.',1)[-1]+'.py');path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(raw);filenames[name]=str(path)
    sites=compile_buffer_sites(version,originals,filenames,catalog_original=catalog,code_digest=immutable.code_digest)
    assets,receipt=prepare_buffer_session(plan.prepared,sites=sites,source_receipt_sha256='a'*64)
    root=tmp_path/'root';directory=root/'data'/receipt['session'];directory.mkdir(mode=0o700,parents=True)
    for name,raw in assets.items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    metrics_path=root/'owned_a/guard_immutable_stream_metrics.py';metrics=types.ModuleType('_OWN_PRIVATE_metrics')
    metrics.__file__=str(metrics_path);exec(compile(metrics_path.read_bytes(),str(metrics_path),'exec',dont_inherit=True,optimize=0),vars(metrics))
    base=types.ModuleType('_OWN_PRIVATE_buffer_loader_base');base.__file__=immutable.__file__
    exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
    # This private fixture stands at the selected input configure boundary.
    # It is not an actual installed SGLang input observer or process proof.
    base.PROFILE='sglang-native-input-path-candidate/1';base.COMMIT=receipt['source_commit']
    original_open=base._open_directory;base._open_directory=lambda path:original_open(str(directory))
    request_context=contextvars.ContextVar('OWN_loader_request',default=None)
    return base,dict(receipt=receipt,scopes=plan.prepared['cohort_selection_scopes'],private_key=raw_key,
        source_originals=originals,source_filenames=filenames,catalog_original=catalog,
        metrics_module=metrics,request_context=request_context,fields=vars),plan,root,directory,sites


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_private_loader_reaches_original_protocol_and_separate_sealed_reader_without_widening_input_wire(version,tmp_path,monkeypatch):
    base,kw,plan,root,directory,sites=setup(tmp_path,version)
    original_core=(immutable.Observer,immutable.Writer,immutable.SOURCE_SHA,immutable.POINTS)
    original_finders=list(sys.meta_path)
    configure_buffer_loader(base,**kw)
    assert (immutable.Observer,immutable.Writer,immutable.SOURCE_SHA,immutable.POINTS)==original_core
    assert sys.meta_path==original_finders
    observer=base.Observer({'session':plan.prepared['session']},'a'*64)
    name='uvicorn.protocols.http.h11_impl';module=types.ModuleType(name);module.__file__=kw['source_filenames'][name]
    classes={}
    for site in sites:
        if site.module!=name:continue
        cls,method=site.point.split('.')
        fn=types.FunctionType(site.code,{'__name__':name})
        classes.setdefault(cls,{})[method]=fn
    for cls,methods in classes.items():setattr(module,cls,type(cls,(),{'__module__':name,**methods}))
    monkeypatch.setitem(sys.modules,name,module)
    native=module.RequestResponseCycle.send
    observer.instrument(module)
    assert module.RequestResponseCycle.send is not native
    observer.emit('MODULE',dict(module=name,verified=True,source_sha256=sites[0].source_sha256,code_sha256='a'*64))
    scope=plan.prepared['cohort_selection_scopes']['0-before'];_,key,_=decode_key(kw['private_key'])
    active=dict(pid=os.getpid(),closed=False,case_id='0-before',selection_scope_sha256=sha256_hex(canonical_json(scope)),
        request=fingerprint(key,'asgi-header',b'1'*32),invocation=fingerprint(key,'asgi-invocation',b'OWN-invocation'),
        attempt=fingerprint(key,'asgi-attempt',b'OWN-attempt'))
    token=kw['request_context'].set(active)
    transport=object.__new__(_SelectorSocketTransport);transport._buffer=bytearray(3);transport._sock=None;transport._closing=False
    owner=module.RequestResponseCycle();owner.transport=transport;owner.disconnected=True;owner.flow=types.SimpleNamespace(write_paused=False)
    try:assert asyncio.run(owner.send(dict(type='http.response.body'))) is None
    finally:kw['request_context'].reset(token)
    assert observer.buffer_session is not None and not observer.buffer_failed
    assert [e for e,p in observer.buffer_session.events]==['SG_BUFFER_SAMPLE','SG_BUFFER_SAMPLE']
    assert observer.writer is None  # No protocol MODULE in original input journal.
    status=observer.buffer_loader_status();assert status['source_modules'][name]['verified']
    assert not status['resource_return_verified'] and not status['inner_native_entry_verified']
    observer.buffer_session.close('SEALED')
    contract=buffer_capture_contract(kw['receipt'],plan.prepared,reader_template=template())
    reader=contract['reader_source'].replace("ROOT = Path('/guard-lifecycle')",'ROOT = Path('+repr(str(root))+')')
    raw=subprocess.run([sys.executable,'-I','-c',reader],capture_output=True,check=True).stdout
    projection=contract['project'](json.loads(raw));summary=projection['recordings'][0]['summary']
    assert summary['sample_count']==2 and summary['sampled_maximum_write_buffer_bytes']==3
    assert not projection['resource_return_verified'] and not projection['actual_client_recipient_verified']
    assert b'OWN-invocation' not in raw and b'key_hex' not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['foreign-base','key','changed-source','changed-path','catalog','source-conflict','already-imported'])
def test_mismatch_fails_before_modifying_even_the_private_base(version,damage,tmp_path,monkeypatch):
    base,kw,_,_,_,_=setup(tmp_path,version)
    if damage=='foreign-base':base.PROFILE='vllm-native-lifecycle-metadata/8'
    elif damage=='key':kw['private_key']=kw['private_key'].replace(b'key_hex',b'not_key')
    elif damage=='changed-source':kw['source_originals'][next(iter(kw['source_originals']))]+=b'\n'
    elif damage=='changed-path':kw['source_filenames'][next(iter(kw['source_filenames']))]+='-other'
    elif damage=='catalog':kw['catalog_original']+=b'\n'
    elif damage=='source-conflict':base.SOURCE_SHA['uvicorn.protocols.http.h11_impl']='0'*64
    else:monkeypatch.setitem(sys.modules,'uvicorn.protocols.http.h11_impl',types.ModuleType('uvicorn.protocols.http.h11_impl'))
    before=(base.SOURCE_SHA,deepcopy(base.SOURCE_SHA),base.POINTS,deepcopy(base.POINTS),base.Observer,base.Writer)
    with pytest.raises(ValueError):configure_buffer_loader(base,**kw)
    assert base.SOURCE_SHA is before[0] and base.SOURCE_SHA==before[1]
    assert base.POINTS is before[2] and base.POINTS==before[3] and base.Observer is before[4] and base.Writer is before[5]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_bootstrap_adds_only_explicit_loader_asset_and_target_import_is_Guard_free(version,tmp_path):
    _,kw,plan,root,_,_=setup(tmp_path,version)
    before=canonical_json(kw['receipt']);recipe=buffer_loader_bootstrap(kw['receipt'],plan.prepared)
    assert canonical_json(kw['receipt'])==before
    assert recipe['parent_receipt_sha256']==sha256_hex(before)
    assert recipe['installed'] is recipe['whole_scope_complete'] is False
    assert set(recipe['required_assets'])==set(kw['receipt']['assets'])|{'owned_a/sglang_reuse_a_buffer_loader.py'}
    for name,raw in recipe['assets'].items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        assert recipe['required_assets'][name]['sha256']==sha256_hex(raw)
    assert evidence_contract('sglang_owned_buffer_loader_bootstrap',kw['receipt'],plan.prepared)==recipe
    code="import sys;sys.path.insert(0,sys.argv[1]);import owned_a.sglang_reuse_a_buffer_loader;assert not any(n in sys.modules for n in ('guard','guard_sglang','sglang','torch','vllm','uvicorn'))"
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(root)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
