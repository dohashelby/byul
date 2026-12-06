"""Standalone native response bootstrap through the existing C private loader.

Called in the already selected engine process, before first ASGI serve. Does
not import/start an engine or dispatch any request. No sys.modules replacement.
The owning bootstrap must call session.close() after the existing case batch.
"""
import hashlib,json,re,sys,time,types
from pathlib import Path

NAMES={'base':'response-native-base.py','bounded':'response-native-bounded.py','provenance':'response-native-provenance.py',
    'renderer':'response-native-reader.py','field_helper':'response-native-fields.py','sensor':'response-native-sensor.py'}
CATALOGS=('response-native-http-sources.json','response-native-input-sources.json')
LOADER_SHA256='e42941aa102acb08c9d9cf1cff16f94927b4652324830e925b473029b4a91a71'


def canonical(value):return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def sha(value):return hashlib.sha256(value).hexdigest()


def install(app,request,*,request_sha256,load_asset):
    fields={'schema','case_preparation','case_preparation_sha256','window_seconds','max_requests','output_directory','assets',
        'issues_credentials','dispatch_performed','producer_authenticated'}
    if (type(request) is not dict or set(request)!=fields or request.get('schema')!='guard-sglang-response-native-launch/1'
            or sha(canonical(request))!=request_sha256 or type(request.get('case_preparation')) is not dict
            or sha(canonical(request['case_preparation']))!=request['case_preparation_sha256']
            or type(request.get('window_seconds')) is not int or not 1<=request['window_seconds']<=300
            or type(request.get('max_requests')) is not int or not 1<=request['max_requests']<=64
            or type(request.get('output_directory')) is not str or type(request.get('assets')) is not dict
            or re.fullmatch('/guard-lifecycle/data/[0-9a-f]{32}',request['output_directory']) is None
            or set(request['assets'])!=set(NAMES.values())|set(CATALOGS)|{'response-native-agent.py','response-native-loader.py'}
            or any(request.get(k) is not False for k in ('issues_credentials','dispatch_performed','producer_authenticated'))
            or type(load_asset) is not types.FunctionType or load_asset.__name__!='load'
            or sha(Path(load_asset.__globals__.get('__file__','')).read_bytes())!=LOADER_SHA256
            or request['assets']['response-native-loader.py']['sha256']!=LOADER_SHA256
            or request['assets']['response-native-agent.py']['sha256']!=sha(Path(__file__).read_bytes())):
        raise ValueError('C_RESPONSE_NATIVE_LAUNCH_OR_LOADER_CHANGED')
    for metadata in request['assets'].values():
        if (type(metadata) is not dict or set(metadata)!={'sha256','bytes'} or type(metadata['sha256']) is not str
                or len(metadata['sha256'])!=64 or type(metadata['bytes']) is not int or not 0<metadata['bytes']<=1048576):
            raise ValueError('C_RESPONSE_NATIVE_ASSET_CONTRACT_INVALID')
    module=sys.modules.get('sglang.srt.entrypoints.http_server')
    if type(module) is not types.ModuleType or vars(module).get('app') is not app:
        raise ValueError('C_RESPONSE_NATIVE_ALREADY_LOADED_ACTUAL_APP_REQUIRED')
    loaded={key:load_asset(name,request) for key,name in NAMES.items()}
    base=loaded['base'];sensor=loaded.pop('sensor');helper=loaded['field_helper']
    application=helper.fields(app)
    if application.get('middleware_stack') is not None or type(application.get('user_middleware')) is not list:
        raise ValueError('C_RESPONSE_NATIVE_FRESH_ACTUAL_APPLICATION_REQUIRED')
    # Reuse the existing loader's protected raw asset reader for JSON catalogs.
    read=load_asset.__globals__.get('read_asset')
    if type(read) is not types.FunctionType or read.__globals__ is not load_asset.__globals__:
        raise ValueError('C_RESPONSE_NATIVE_CATALOG_READER_UNVERIFIED')
    api=sensor.build(**loaded,http_catalog_raw=read(CATALOGS[0],request),input_catalog_raw=read(CATALOGS[1],request))
    context=base._context();start=time.monotonic_ns()
    prepared=api['preparation'](request['case_preparation'],context=context,start_ns=start,
        end_ns=start+request['window_seconds']*10**9,max_requests=request['max_requests'])
    monitor=api['Monitor'](prepared);before=application['user_middleware'][:]
    try:
        monitor.start();app.add_middleware(api['Middleware'],monitor=monitor)
        after=helper.fields(app)['user_middleware']
        if len(after)!=len(before)+1 or any(a is not b for a,b in zip(after[1:],before,strict=True)):
            raise ValueError('C_RESPONSE_NATIVE_APP_ATTACHMENT_CHANGED')
    except BaseException:monitor.abort();raise
    class Session:
        def preparation_receipt(self):
            return {'schema':'guard-sglang-response-native-live-preparation/1','request_sha256':request_sha256,
                'scope_sha256':monitor.scope_sha256,'preparation':prepared,'producer_authenticated':False,'dispatch_performed':False}
        def close(self):return api['publish'](monitor,request['output_directory'])
        def abort(self):monitor.abort()
    return Session()


def _validate_deferred_request(request,request_sha256,load_asset):
    """Attach inert observer early; actual owner arms once before its batch."""
    keys={'schema','version','environment_ref','endpoint','output_directory','window_seconds','bootstrap_wait_seconds',
        'max_requests','input_kind','assets','issues_credentials','dispatch_performed','producer_authenticated'}
    if (type(request) is not dict or set(request)!=keys or request.get('schema')!='guard-sglang-response-native-bootstrap/1'
            or sha(canonical(request))!=request_sha256 or request.get('version') not in {'0.5.22','0.5.23'}
            or request.get('endpoint') not in {'/v1/completions','/v1/chat/completions'}
            or request.get('input_kind')!='FIELD_CANDIDATE' or type(request.get('output_directory')) is not str
            or re.fullmatch('/guard-lifecycle/data/[0-9a-f]{32}',request['output_directory']) is None
            or type(request.get('window_seconds')) is not int or not 1<=request['window_seconds']<=300
            or type(request.get('bootstrap_wait_seconds')) is not int or not 1<=request['bootstrap_wait_seconds']<=600
            or type(request.get('max_requests')) is not int or not 1<=request['max_requests']<=64
            or type(request.get('assets')) is not dict
            or set(request['assets'])!=set(NAMES.values())|set(CATALOGS)|{'response-native-agent.py','response-native-loader.py','response-native-mailbox.py','response-native-hook.py'}
            or any(request.get(k) is not False for k in ('issues_credentials','dispatch_performed','producer_authenticated'))
            or type(load_asset) is not types.FunctionType or load_asset.__name__!='load'
            or sha(Path(load_asset.__globals__.get('__file__','')).read_bytes())!=LOADER_SHA256
            or request['assets']['response-native-loader.py']['sha256']!=LOADER_SHA256
            or request['assets']['response-native-agent.py']['sha256']!=sha(Path(__file__).read_bytes())):
        raise ValueError('C_RESPONSE_NATIVE_DEFERRED_BOOTSTRAP_UNVERIFIED')


def install_deferred(app,request,*,request_sha256,load_asset):
    _validate_deferred_request(request,request_sha256,load_asset)
    module=sys.modules.get('sglang.srt.entrypoints.http_server')
    if type(module) is not types.ModuleType or vars(module).get('app') is not app:
        raise ValueError('C_RESPONSE_NATIVE_ALREADY_LOADED_ACTUAL_APP_REQUIRED')
    loaded={key:load_asset(name,request) for key,name in NAMES.items()}
    base=loaded['base'];sensor=loaded.pop('sensor');helper=loaded['field_helper']
    read=load_asset.__globals__.get('read_asset')
    if type(read) is not types.FunctionType or read.__globals__ is not load_asset.__globals__:
        raise ValueError('C_RESPONSE_NATIVE_CATALOG_READER_UNVERIFIED')
    api=sensor.build(**loaded,http_catalog_raw=read(CATALOGS[0],request),input_catalog_raw=read(CATALOGS[1],request))
    application=helper.fields(app)
    if application.get('middleware_stack') is not None or type(application.get('user_middleware')) is not list:
        raise ValueError('C_RESPONSE_NATIVE_FRESH_ACTUAL_APPLICATION_REQUIRED')
    mailbox=load_asset('response-native-mailbox.py',request)
    controller=mailbox.DeferredController(request,api=api,base=base,bounded=loaded['bounded'])
    before=application['user_middleware'][:]
    try:
        app.add_middleware(mailbox.DeferredMiddleware,controller=controller)
        after=helper.fields(app)['user_middleware']
        if len(after)!=len(before)+1 or any(a is not b for a,b in zip(after[1:],before,strict=True)):
            raise ValueError('C_RESPONSE_NATIVE_APP_ATTACHMENT_CHANGED')
    except BaseException:
        controller.state='FAILED'
        controller.write(mailbox.ERROR,canonical({**controller._meta('guard-sglang-response-native-error/1'),
            'code':'SOURCE_APP_ATTACHMENT_UNVERIFIED','native_original_confirmed':False}))
        raise
    return controller.start()


def register_setup_hook(request,*,request_sha256,load_asset):
    """Use an existing module-loaded callback; never import/launch SGLang."""
    _validate_deferred_request(request,request_sha256,load_asset)
    loaded={key:load_asset(name,request) for key,name in NAMES.items()};base=loaded['base'];sensor=loaded.pop('sensor')
    read=load_asset.__globals__.get('read_asset')
    if type(read) is not types.FunctionType or read.__globals__ is not load_asset.__globals__:
        raise ValueError('C_RESPONSE_NATIVE_CATALOG_READER_UNVERIFIED')
    api=sensor.build(**loaded,http_catalog_raw=read(CATALOGS[0],request),input_catalog_raw=read(CATALOGS[1],request))
    mailbox=load_asset('response-native-mailbox.py',request);hook=load_asset('response-native-hook.py',request)
    def on_error():
        mailbox.write_metadata(base,request['output_directory'],mailbox.ERROR,canonical({
            'schema':'guard-sglang-response-native-error/1','bootstrap_sha256':request_sha256,'context':base._context(),
            'input_kind':'FIELD_CANDIDATE','code':'SOURCE_SETUP_HOOK_UNVERIFIED','native_original_confirmed':False,
            'producer_authenticated':False,'independent_clock_verified':False,'whole_check_verified':False}))
    return hook.SetupHook(request,api=api,base=base,provenance=loaded['provenance'],renderer=loaded['renderer'],
        field_helper=loaded['field_helper'],on_ready=lambda app:install_deferred(app,request,request_sha256=request_sha256,load_asset=load_asset),
        on_error=on_error).start()
