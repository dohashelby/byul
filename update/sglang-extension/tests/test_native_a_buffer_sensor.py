"""Fixed HTTP source compilation and bounded own disconnected callbacks only.

No Uvicorn/engine is imported or started, no socket opened, no client request
made. Real protocol code runs only its disconnected-return path. Inert exact
stdlib transport metadata is a CPU specimen, never an actual connection.
"""
import asyncio,functools,hashlib,os,subprocess,sys,types
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as immutable,vllm_stream_buffer_sensor as metrics_source
from guard_sglang.native_a.sglang_reuse_a_buffer_sources import compile_buffer_sites,buffer_source_bundle,CATALOG_SHA256
from guard_sglang.native_a.sglang_reuse_a_buffer_sensor import SglangReuseABufferObserver
from guard_sglang.native_a.sglang_reuse_a_input_preparation import bind_cohort_selection
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import decode_key,fingerprint
from test_native_a_exact_asgi import fixture
from asyncio.selector_events import _SelectorSocketTransport

VERSIONS=['0.5.22','0.5.23']

def source(version,profile):
    root=Path(__file__).resolve().parents[2];folder=root/('tests/fixtures/uvicorn-'+profile)
    raw={'uvicorn.protocols.http.'+name:(folder/(name+'.py')).read_bytes() for name in ('h11_impl','httptools_impl','flow_control')}
    filenames={m:'/OWN-fixed/'+profile+'/'+m.replace('.','/')+'.py' for m in raw}
    catalog=Path(__import__('guard_sglang.native_a.sglang_reuse_a_buffer_sources',fromlist=['x']).__file__).parent/'assets/sglang_reuse_a_buffer_uvicorn_sources.json'
    data=catalog.read_bytes();assert sha256_hex(data)==CATALOG_SHA256
    sites=compile_buffer_sites(version,raw,filenames,catalog_original=data,code_digest=immutable.code_digest)
    return raw,filenames,data,sites

def specimen(tmp_path,version,profile,*,references=None):
    raw,filenames,catalog,sites=source(version,profile);_,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    ctx=immutable._context();scope=deepcopy(fixture(version)[0].scope)
    if references is not None:scope.update(references)
    scope.update(context_sha256=sha256_hex(canonical_json(ctx)),identity_session_sha256=prepared['private_files']['input-path-req08-key.json']['sha256'])
    scopes={'0-before':scope};prepared=bind_cohort_selection(prepared,scopes)
    _,key,_=decode_key(private['input-path-req08-key.json'])
    active=dict(pid=os.getpid(),closed=False,case_id='0-before',selection_scope_sha256=sha256_hex(canonical_json(scope)),
        request='d'*64,invocation='e'*64,attempt='f'*64)
    site=next(s for s in sites if s.module.endswith('h11_impl') and s.point.endswith('.send'))
    native=types.FunctionType(site.code,{'__name__':site.module});cls=type('RequestResponseCycle',(),{'__module__':site.module,'send':native})
    helper=types.ModuleType('_owned_immutable_metrics');helper.__file__=metrics_source.__file__
    helper_raw=Path(helper.__file__).read_bytes();exec(compile(helper_raw,helper.__file__,'exec',dont_inherit=True,optimize=0),vars(helper))
    originals={filenames[m]:b for m,b in raw.items()};originals[helper.__file__]=helper_raw;events=[]
    kw=dict(catalog_original=catalog,scopes=scopes,source_receipt_sha256='a'*64,metrics_module=helper,
        read_source=lambda path:originals[path],code_digest=immutable.code_digest,fields=vars,
        fingerprint=lambda d,b:fingerprint(key,d,b),current_asgi=lambda:active,context_provider=lambda:ctx,
        emit=lambda *row:events.append(row),owner_class=lambda m,n:cls if m==site.module and n=='RequestResponseCycle' else None)
    observer=SglangReuseABufferObserver(sites,**kw)
    # An inert stdlib instance supplies length-only private metadata. No loop,
    # socket, connection or transport behavior is constructed/executed.
    transport=object.__new__(_SelectorSocketTransport);transport._buffer=bytearray(5);transport._sock=None;transport._closing=False
    owner=cls();owner.transport=transport;owner.flow=SimpleNamespace(write_paused=False);owner.disconnected=True;owner.parents=0
    @functools.wraps(native)
    async def parent(self,message):self.parents+=1;return await native(self,message)
    return observer,site,native,parent,owner,events,active,originals,kw,prepared

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('profile',['034','054'])
def test_public_source_profile_is_independent_of_engine_version_and_parent_return_keeps_sample_meaning(tmp_path,version,profile):
    observer,site,native,parent,owner,events,_,_,_,_=specimen(tmp_path,version,profile)
    wrapped=observer.wrap(parent,native_original=native,site=site)
    assert asyncio.run(wrapped(owner,dict(type='http.response.body')) ) is None and owner.parents==1
    rows=[v for e,v in events if e=='SG_BUFFER_SAMPLE'];assert [v['phase'] for v in rows]==['ENTER','RETURN']
    assert rows[-1]['metrics']['write_buffer_bytes']==5 and rows[-1]['metrics']['socket_identity_stable'] is False
    assert rows[-1]['observed_boundary']=='selected_current_parent_call'
    assert not rows[-1]['inner_native_function_entry_verified'] and not rows[-1]['resource_return_verified']
    assert not rows[-1]['independent_client_close_verified'] and not rows[-1]['whole_scope_complete']

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['changed','mixed','missing','relative','unsupported-engine'])
def test_changed_partial_or_foreign_source_never_adopts_vllm_profile_or_another_protocol(version,damage):
    raw,filenames,catalog,_=source(version,'034')
    name='uvicorn.protocols.http.h11_impl'
    if damage=='changed':raw[name]+=b'\n'
    elif damage=='mixed':raw[name]=source(version,'054')[0][name]
    elif damage=='missing':raw.pop(name)
    elif damage=='relative':filenames[name]='relative.py'
    else:version='0.5.24'
    with pytest.raises(ValueError):compile_buffer_sites(version,raw,filenames,catalog_original=catalog,code_digest=immutable.code_digest)

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('mode',['unselected','unsupported-transport','original-raise','sink-raise','sync-return','sync-raise'])
def test_gap_or_callback_exception_keeps_original_behavior_and_no_body_access(tmp_path,version,mode):
    observer,site,native,parent,owner,events,active,_,_,_=specimen(tmp_path,version,'054')
    marker=RuntimeError('OWN-PRIVATE-ERROR')
    if mode.startswith('sync-'):
        site=next(s for s in observer.sites if s.module.endswith('h11_impl') and s.point.endswith('.connection_lost'))
        native=types.FunctionType(site.code,{'__name__':site.module})
        @functools.wraps(native)
        def parent(self,message):
            self.parents+=1
            if mode=='sync-raise':raise marker
            return 29
    elif mode=='unselected':active['closed']=True
    elif mode=='unsupported-transport':
        class Private:
            def __hash__(self):pytest.fail('unknown transport hashed')
        owner.transport=Private()
    elif mode=='original-raise':
        @functools.wraps(native)
        async def parent(self,message):self.parents+=1;raise marker
    else:observer.emit=lambda *a:(_ for _ in ()).throw(marker)
    wrapped=observer.wrap(parent,native_original=native,site=site)
    def call():return wrapped(owner,None) if mode.startswith('sync-') else asyncio.run(wrapped(owner,dict(type='http.response.body')))
    if mode in {'original-raise','sync-raise'}:
        with pytest.raises(RuntimeError) as caught:call()
        assert caught.value is marker
    elif mode=='sync-return':assert call()==29
    else:assert call() is None
    assert owner.parents==1
    if mode=='unselected':assert events==[]
    assert b'OWN-PRIVATE-ERROR' not in canonical_json(events)

@pytest.mark.parametrize('version',VERSIONS)
def test_target_asset_import_does_not_install_vllm_observer_Guard_engine_or_new_monitoring(tmp_path,version):
    *_,prepared=specimen(tmp_path,version,'034');bundle=buffer_source_bundle(prepared)
    assert not bundle['vllm_observer_configured'] and not bundle['source_selector_replaced']
    root=tmp_path/'target'
    for name,raw in bundle['assets'].items():
        path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    script="import sys,importlib.util;sys.path.insert(0,sys.argv[1]);assert importlib.util.find_spec('guard') is None;prior=[sys.monitoring.get_tool(n) for n in range(6)];import owned_a.sglang_reuse_a_buffer_sensor;import owned_a.guard_immutable_stream_metrics as m;assert m._BASE is None;assert prior==[sys.monitoring.get_tool(n) for n in range(6)];assert not any(n in sys.modules for n in ('guard','guard_sglang','sglang','torch','vllm','uvicorn'))"
    result=subprocess.run([sys.executable,'-I','-S','-c',script,str(root)],capture_output=True)
    assert result.returncode==0,result.stderr.decode(errors='replace')

@pytest.mark.parametrize('version',VERSIONS)
def test_source_observation_bound_stops_metric_reads_but_never_suppresses_original_send(tmp_path,version):
    observer,site,native,parent,owner,events,*_=specimen(tmp_path,version,'054')
    observer.sequence=1024
    def forbidden(*args):pytest.fail('metric read after observation bound')
    observer.metrics=forbidden
    wrapped=observer.wrap(parent,native_original=native,site=site)
    assert asyncio.run(wrapped(owner,dict(type='http.response.body'))) is None
    assert owner.parents==1 and [e for e,_ in events]==['SG_BUFFER_GAP']
    assert events[0][1]['code']=='observation_bound'


@pytest.mark.parametrize('version',VERSIONS)
def test_connection_membership_bound_is_checked_before_retaining_another_request(tmp_path,version):
    observer,site,native,parent,owner,events,active,*_=specimen(tmp_path,version,'054')
    wrapped=observer.wrap(parent,native_original=native,site=site)
    async def run():
        for i in range(20):
            active['request']=f'{i:064x}'
            assert await wrapped(owner,dict(type='http.response.body')) is None
    asyncio.run(run())
    entry=observer.connections[owner.transport]
    assert owner.parents==20 and len(entry['requests'])==16 and len(entry['scopes'])==1
    assert len([e for e,_ in events if e=='SG_BUFFER_SAMPLE'])==32
    assert [v['code'] for e,v in events if e=='SG_BUFFER_GAP']==['observation_bound']
