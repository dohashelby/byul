"""Opt-in stdlib startup trace, composed with unchanged native observer assets.

Called by an existing module-loaded launch hook; never imports/starts SGLang.
The startup original uses a separate approved private directory and does not
claim actor authentication, server readiness or independent clock authority.
"""
import hashlib,json,re,time,types
from pathlib import Path

NAME='response-startup-agent.py'
SCHEMA='guard-sglang-response-startup-launch/1'
ARTIFACT='sglang-response-native-startup.json'
SETUP_LINES={'0.5.22':2700,'0.5.23':2914}
LOADER_SHA256='e42941aa102acb08c9d9cf1cff16f94927b4652324830e925b473029b4a91a71'
NATIVE_KEYS={'schema','version','environment_ref','endpoint','output_directory','window_seconds','bootstrap_wait_seconds',
    'max_requests','input_kind','assets','issues_credentials','dispatch_performed','producer_authenticated'}
NATIVE_ASSETS={'response-native-base.py','response-native-bounded.py','response-native-provenance.py',
    'response-native-reader.py','response-native-fields.py','response-native-sensor.py','response-native-agent.py',
    'response-native-loader.py','response-native-http-sources.json','response-native-input-sources.json',
    'response-native-mailbox.py','response-native-hook.py'}


def canonical(v):return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def validate_request(request):
    keys={'schema','native_bootstrap','native_bootstrap_sha256','startup_output_directory','assets',
        'issues_credentials','dispatch_performed','producer_authenticated'}
    if (type(request) is not dict or set(request)!=keys or request.get('schema')!=SCHEMA
            or type(request.get('native_bootstrap')) is not dict or type(request.get('assets')) is not dict
            or type(request.get('startup_output_directory')) is not str
            or re.fullmatch('/guard-lifecycle/data/[0-9a-f]{32}',request['startup_output_directory']) is None
            or any(request[k] is not False for k in ('issues_credentials','dispatch_performed','producer_authenticated'))):
        raise ValueError('C_RESPONSE_STARTUP_SCOPE_REQUIRED')
    inner=request['native_bootstrap']
    if (set(inner)!=NATIVE_KEYS or inner.get('schema')!='guard-sglang-response-native-bootstrap/1'
            or type(inner.get('version')) is not str or inner['version'] not in SETUP_LINES
            or type(inner.get('input_kind')) is not str or inner['input_kind'] not in {'FIELD_CANDIDATE','EXAMPLE'}
            or type(inner.get('endpoint')) is not str or inner['endpoint'] not in {'/v1/completions','/v1/chat/completions'}
            or type(inner.get('output_directory')) is not str
            or re.fullmatch('/guard-lifecycle/data/[0-9a-f]{32}',inner['output_directory']) is None
            or type(inner.get('window_seconds')) is not int or not 1<=inner['window_seconds']<=300
            or type(inner.get('bootstrap_wait_seconds')) is not int or not 1<=inner['bootstrap_wait_seconds']<=600
            or type(inner.get('max_requests')) is not int or not 1<=inner['max_requests']<=64
            or any(inner.get(k) is not False for k in ('issues_credentials','dispatch_performed','producer_authenticated'))
            or request['startup_output_directory']==inner.get('output_directory')
            or request['native_bootstrap_sha256']!=sha(canonical(inner)) or type(inner.get('assets')) is not dict
            or set(inner['assets'])!=NATIVE_ASSETS
            or set(request['assets'])!=set(inner['assets'])|{NAME}
            or any(request['assets'][name]!=value for name,value in inner['assets'].items())):
        raise ValueError('C_RESPONSE_STARTUP_SCOPE_REQUIRED')
    env=inner['environment_ref']
    if (type(env) is not dict or set(env)!={'kind','id','revision','sha256'} or env['kind']!='ENV'
            or type(env['id']) is not str
            or type(env['revision']) is not int or env['revision']<1
            or type(env['sha256']) is not str or re.fullmatch('[0-9a-f]{64}',env['sha256']) is None):
        raise ValueError('C_RESPONSE_STARTUP_SCOPE_REQUIRED')
    for value in request['assets'].values():
        if (type(value) is not dict or set(value)!={'sha256','bytes'} or type(value['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}',value['sha256']) is None
                or type(value['bytes']) is not int or not 0<value['bytes']<=1048576):
            raise ValueError('C_RESPONSE_STARTUP_ASSET_REQUIRED')
    return inner


def recording(request,hook,controller,*,observed_ns,attached_ns):
    """Metadata from the actual admitted hook callback, not a settings receipt."""
    inner=validate_request(request)
    if (hook.seen!=1 or not hook.closed or controller.context!=hook.context or controller.state!='WAITING'
            or controller.boot_sha!=request['native_bootstrap_sha256']
            or controller.monitor is not None or hook.line!=SETUP_LINES[inner['version']]
            or not hook.source['selected_current_body_file_correspondence']
            or not hook.source['finished_ns']<=observed_ns<=attached_ns):
        raise ValueError('C_RESPONSE_STARTUP_EVENT_UNVERIFIED')
    return {'schema':'guard-sglang-response-startup-recording/1','startup_request_sha256':sha(canonical(request)),
        'native_bootstrap_sha256':request['native_bootstrap_sha256'],'version':inner['version'],
        'environment_ref':inner['environment_ref'],'context':dict(controller.context),'input_kind':inner['input_kind'],
        'setup_line':hook.line,'setup_source':hook.source,'setup_callback_ns':observed_ns,'attachment_return_ns':attached_ns,
        'setup_callback_seen':1,'observer_attachment_returned':True,
        'producer_authenticated':False,'actual_actor_authority_verified':False,'independent_clock_verified':False,
        'server_ready_verified':False,'whole_check_verified':False}


def register(request,*,request_sha256,load_asset):
    inner=validate_request(request)
    if (request_sha256!=sha(canonical(request)) or inner['input_kind']!='FIELD_CANDIDATE'
            or type(load_asset) is not types.FunctionType or load_asset.__name__!='load'
            or sha(Path(load_asset.__globals__.get('__file__','')).read_bytes())!=LOADER_SHA256
            or inner['assets'].get('response-native-loader.py',{}).get('sha256')!=LOADER_SHA256
            or sha(Path(__file__).read_bytes())!=request['assets'][NAME]['sha256']):
        raise ValueError('C_RESPONSE_STARTUP_LAUNCH_UNVERIFIED')
    agent=load_asset('response-native-agent.py',inner)
    agent._validate_deferred_request(inner,request['native_bootstrap_sha256'],load_asset)
    loaded={key:load_asset(name,inner) for key,name in agent.NAMES.items()};sensor=loaded.pop('sensor')
    read=load_asset.__globals__.get('read_asset')
    if type(read) is not types.FunctionType or read.__globals__ is not load_asset.__globals__:
        raise ValueError('C_RESPONSE_STARTUP_READER_UNVERIFIED')
    api=sensor.build(**loaded,http_catalog_raw=read(agent.CATALOGS[0],inner),input_catalog_raw=read(agent.CATALOGS[1],inner))
    mailbox=load_asset('response-native-mailbox.py',inner);hook_module=load_asset('response-native-hook.py',inner);holder={}
    def attach(app):
        observed=time.monotonic_ns()
        controller=agent.install_deferred(app,inner,request_sha256=request['native_bootstrap_sha256'],load_asset=load_asset)
        try:
            packet=recording(request,holder['hook'],controller,observed_ns=observed,attached_ns=time.monotonic_ns())
            mailbox.write_metadata(loaded['base'],request['startup_output_directory'],mailbox.READY,canonical(packet))
        except BaseException:
            controller.state='FAILED'
            if controller.monitor:controller.monitor.abort()
            raise
        return controller
    def failed():
        mailbox.write_metadata(loaded['base'],inner['output_directory'],mailbox.ERROR,canonical({
            'schema':'guard-sglang-response-native-error/1','bootstrap_sha256':request['native_bootstrap_sha256'],
            'context':loaded['base']._context(),'input_kind':'FIELD_CANDIDATE','code':'SOURCE_STARTUP_TRACE_UNVERIFIED',
            'native_original_confirmed':False,'producer_authenticated':False,'independent_clock_verified':False,'whole_check_verified':False}))
    hook=hook_module.SetupHook(inner,api=api,base=loaded['base'],provenance=loaded['provenance'],renderer=loaded['renderer'],
        field_helper=loaded['field_helper'],on_ready=attach,on_error=failed)
    holder['hook']=hook
    return hook.start()
