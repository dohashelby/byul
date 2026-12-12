"""Real FastAPI route binding with fixed function-code projections only.

No full SGLang server/module is imported. Fixture globals are deliberately
NOT a verified engine module: every produced source_verified flag stays false.
This validates observer mechanics, return/exception/privacy and strict raw IO,
not a live metadata handler, issuer, device or producer qualification.
"""
from pathlib import Path
from copy import deepcopy
import ast,asyncio,json,os,time,types,uuid
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.native_auth import prepare_native_auth
from guard_sglang.native_c.auth_http import prepare_auth_http,AuthHTTPWitness,SelectedAuthHTTPMiddleware
from guard_sglang.native_c.metadata_handler import prepare_metadata_handler,parse_metadata_handler,probe_metadata_handler_source
from guard_sglang.native_c import metadata_handler_sensor as sensor

SECRET='EXAMPLE-PRIVATE-RETURNED-METADATA-4881'


def fixture(tmp_path,version,*,kind='model'):
    from fastapi import FastAPI
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-03':{'general_allowed_kinds':['inference']}})
    _,native=prepare_native_auth(version,uuid.uuid4().hex)
    # Exact unchanged neutral helper, kept in a private unregistered module.
    from guard_sglang.native_c.asset_sources import asset_bytes
    base_raw=asset_bytes('vllm_lifecycle_sensor.py');bp=tmp_path/'base.py';bp.write_bytes(base_raw)
    base=types.ModuleType('_owned_metadata_base');base.__file__=str(bp)
    exec(compile(base_raw,str(bp),'exec',dont_inherit=True,optimize=0),vars(base))
    context=base._context();stamp=time.monotonic_ns()
    http=prepare_auth_http(env=env,policy=pol,native_prepared=native,plan_sha256='a'*64,target_sha256='b'*64,
        attempt_sha256='c'*64,context=context,request_header_sha256=sha256_hex(b'EXAMPLE-owned-metadata'),method='GET',path=sensor.SELECTIONS[kind]['path'],
        window_ns={'start_ns':stamp,'end_ns':stamp+10**10})
    witness=AuthHTTPWitness(http,context_provider=base._context)
    assets,prepared=prepare_metadata_handler(version,uuid.uuid4().hex,http,kind=kind)
    directory=Path(prepared['data_directory']);directory.mkdir(parents=True,mode=0o700)
    sensor.configure(base,version,prepared['assets']['metadata-handler-settings.json']['sha256'],witness,http['scope_sha256'],kind=kind)
    config=json.loads(assets['metadata-handler-settings.json']);observer=base.Observer(config,prepared['assets']['metadata-handler-settings.json']['sha256'])
    app=FastAPI()
    # Filenames are fixed and explicit (0522/0523), not source retargeting.
    source=Path(__file__).with_name({'0.5.22':'test_native_c_http_server_0522.py.txt','0.5.23':'test_native_c_http_server_0523.py.txt'}[version])
    raw=source.read_bytes();assert sha256_hex(raw)==sensor.PINS[version]['sha256']
    tree=ast.parse(raw);nodes=[n for n in tree.body if isinstance(n,ast.ImportFrom) and n.module=='__future__'
        or isinstance(n,ast.AsyncFunctionDef) and n.name in (sensor.SELECTIONS[kind]['alias'],sensor.SELECTIONS[kind]['delegate'])]
    ns=types.SimpleNamespace
    manager=ns(model_config=ns(is_image_understandable_model=False,is_audio_understandable_model=False,
        hf_config=ns(model_type='EXAMPLE',architectures=[])),model_path=SECRET,served_model_name=SECRET,is_generation=True,
        config_value=lambda key:SECRET)
    module=types.ModuleType(sensor.MODULE);module.__file__=str(source)
    vars(module).update(app=app,logger=ns(warning=lambda *a,**k:None),_global_state=ns(tokenizer_manager=manager),
        get_serving=lambda:ns(tokenizer_path=SECRET,preferred_sampling_params=None),msgspec_to_builtins=lambda v:v)
    if kind=='server':
        async def internal_state():return [{'EXAMPLE':SECRET}]
        manager.get_internal_state=internal_state;manager.server_args=ns();manager.startup_time=SECRET
        module._global_state.scheduler_info=ns()
        vars(module).update(build_server_info=lambda *a:{'EXAMPLE':SECRET},redact_watermark_secrets=lambda v:v,__version__=version)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source),'exec',dont_inherit=True,optimize=0),vars(module))
    return env,pol,base,observer,witness,http,prepared,module,source


def invoke(module,witness,*,path='/get_model_info'):
    # This is the test app, NOT an installed SGLang engine app.
    module.app.add_middleware(SelectedAuthHTTPMiddleware,witness=witness);witness.attachment_count+=1
    sent=[]
    async def run():
        async def receive():return {'type':'http.request','body':b'','more_body':False}
        async def send(message):sent.append(message)
        return await module.app({'type':'http','http_version':'1.1','method':'GET','scheme':'http','path':path,
            'raw_path':path.encode(),'query_string':b'','root_path':'','headers':[(b'x-request-id',b'EXAMPLE-owned-metadata')],
            'server':('EXAMPLE.invalid',80),'client':('127.0.0.1',1)},receive,send)
    return run,sent


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_registered_endpoint_and_dependant_use_wrapper_without_qualifying_projected_SDK_globals(version,tmp_path):
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,version)
    original=module.get_model_info;route=next(r for r in module.app.routes if r.endpoint is original)
    observer._writer();observer.emit('MODULE',{'module':sensor.MODULE,'verified':False})
    observer.instrument(module)
    assert route.endpoint is module.get_model_info and route.dependant.call is module.get_model_info
    assert module.get_model_info.__wrapped__ is original
    run,sent=invoke(module,witness);asyncio.run(run())
    assert sent[0]['status']==200 and SECRET.encode() in sent[-1]['body']
    observer._writer().close('SEALED');raw=next(Path(prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()
    assert SECRET.encode() not in raw and b'EXAMPLE-owned-metadata' not in raw
    result=parse_metadata_handler(raw,prepared,http)
    assert result['recording_closed'] and result['bounded_accounting_consistent'] and result['handler_call_observed']
    assert len(result['pairs'])==1 and result['pairs'][0]['phase']=='RETURN'
    assert not result['source_module_verified'] and not result['pairs'][0]['source_pair_verified']
    assert not result['producer_authenticated'] and not result['worker_effect_verified']
    assert not result['whole_check_verified']


def test_changed_delegate_or_ambiguous_registration_keeps_original_endpoint_untouched(tmp_path):
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,'0.5.23')
    original=module.get_model_info;route=next(r for r in module.app.routes if r.endpoint is original)
    async def changed():return None
    module.model_info=changed
    with pytest.raises(ValueError,match='FUNCTION_UNAVAILABLE|CODE_CHANGED'):observer.instrument(module)
    assert module.get_model_info is original and route.endpoint is original and route.dependant.call is original
    assert not observer.modules


def test_exact_original_exception_is_preserved_without_exception_text_or_values(tmp_path):
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,'0.5.23')
    observer._writer();observer.emit('MODULE',{'module':sensor.MODULE,'verified':False});observer.instrument(module)
    class Expected(Exception):pass
    failure=Expected(SECRET)
    def bad(*a,**k):raise failure
    module.logger.warning=bad
    run,sent=invoke(module,witness)
    with pytest.raises(Expected) as caught:asyncio.run(run())
    assert caught.value is failure
    observer._writer().close('SEALED');raw=next(Path(prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()
    result=parse_metadata_handler(raw,prepared,http)
    assert result['pairs'][0]['phase']=='RAISE' and result['bounded_accounting_consistent']
    assert SECRET.encode() not in raw


def test_installed_source_probe_and_other_selection_do_not_import_an_engine(tmp_path):
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,'0.5.23')
    root=tmp_path/'installed';p=root/'sglang/srt/entrypoints/http_server.py';p.parent.mkdir(parents=True);p.write_bytes(source.read_bytes())
    assert probe_metadata_handler_source('0.5.23',root)['source_bytes_verified']
    p.write_bytes(p.read_bytes()+b'\n# EXAMPLE changed source\n')
    assert not probe_metadata_handler_source('0.5.23',root)['source_bytes_verified']
    bad=deepcopy(http);bad['scope']['path_sha256']=sha256_hex(b'/get_server_info');bad['scope_sha256']=sha256_hex(canonical_json(bad['scope']))
    with pytest.raises(ValueError,match='SELECTED_SCOPE_REQUIRED'):prepare_metadata_handler('0.5.23',uuid.uuid4().hex,bad)
    import sys
    assert not any(n=='torch' or n.startswith('torch.') or n=='sglang' or n.startswith('sglang.') for n in sys.modules)


def test_generated_pre_engine_bootstrap_does_not_import_or_qualify_missing_SDK_module(tmp_path):
    import runpy
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,'0.5.23')
    assets,prepared=prepare_metadata_handler('0.5.23',uuid.uuid4().hex,http)
    directory=Path(prepared['data_directory']);directory.mkdir(parents=True,mode=0o700)
    for name,raw in assets.items():(Path('/guard-lifecycle')/name).write_bytes(raw)
    namespace=runpy.run_path('/guard-lifecycle/metadata-handler-bootstrap.py')
    installed=namespace['install'](witness)
    installed.seal('/guard-lifecycle/metadata-handler-settings.json');deadline=time.monotonic()+2
    while not installed._OBSERVER.writer.closed and time.monotonic()<deadline:time.sleep(.01)
    assert installed._OBSERVER.writer.closed
    raw=next(directory.glob('pid-*.jsonl')).read_bytes();result=parse_metadata_handler(raw,prepared,http)
    assert result['recording_closed'] and result['bounded_accounting_consistent']
    assert not result['source_module_verified'] and not result['handler_call_observed']
    # Remove only this test-created private observer's finder. No SDK modules
    # were imported, aliased, replaced or deleted.
    import sys
    sys.meta_path[:]=[finder for finder in sys.meta_path if not (type(finder) is installed.Finder and finder.observer is installed._OBSERVER)]
    assert sensor.MODULE not in sys.modules


def test_arbitrary_dependant_property_is_not_executed_or_used_as_a_mutation_target(tmp_path):
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,'0.5.23')
    original=module.get_model_info;route=next(r for r in module.app.routes if r.endpoint is original)
    seen=[]
    class UnsafeLayout:
        @property
        def call(self):seen.append(True);raise AssertionError('property executed')
    route.dependant=UnsafeLayout()
    with pytest.raises(ValueError,match='ROUTE_BINDING_UNAVAILABLE'):observer.instrument(module)
    assert not seen and route.endpoint is original and module.get_model_info is original


def test_recomputed_chain_cannot_introduce_returned_metadata_fields(tmp_path):
    from guard_sglang.native_c.sglang_response_recording import canonical
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,'0.5.23')
    observer._writer();observer.emit('MODULE',{'module':sensor.MODULE,'verified':False});observer.instrument(module)
    run,sent=invoke(module,witness);asyncio.run(run());observer._writer().close('SEALED')
    raw=next(Path(prepared['data_directory']).glob('pid-*.jsonl')).read_bytes();rows=[json.loads(line) for line in raw.splitlines()]
    next(r for r in rows if r['event']=='SG_METADATA_HANDLER')['payload']['returned_metadata']=SECRET
    previous='0'*64;changed=[]
    for row in rows:
        row['previous_sha256']=previous;wire=canonical(row);changed.append(wire);previous=sha256_hex(wire)
    with pytest.raises(ValueError,match='EVENT_INVALID'):parse_metadata_handler(b''.join(changed),prepared,http)
