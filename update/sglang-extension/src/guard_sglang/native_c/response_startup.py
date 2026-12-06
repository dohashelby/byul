"""Explicit startup trace -> same-process native original correlation."""
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
import time
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from ..native_b import source_provenance
from . import response_startup_agent as agent,response_native as native
from .candidate_recording_files import _context

ARTIFACT=agent.ARTIFACT
ARMED_ARTIFACT='sglang-response-native-startup-armed.json'


def prepare_native_response_startup(env,*,startup_output_directory,**native_settings):
    assets,inner=native.prepare_native_response_bootstrap(env,**native_settings)
    raw=Path(agent.__file__).read_bytes();assets={**assets,agent.NAME:raw}
    request={'schema':agent.SCHEMA,'native_bootstrap':inner,'native_bootstrap_sha256':sha256_hex(canonical_json(inner)),
        'startup_output_directory':startup_output_directory,'assets':{name:{'sha256':sha256_hex(b),'bytes':len(b)} for name,b in assets.items()},
        'issues_credentials':False,'dispatch_performed':False,'producer_authenticated':False}
    agent.validate_request(request)
    return assets,request


def review_startup_original(raw,*,request):
    inner=agent.validate_request(request);value=strict_json(raw,limit=128*1024)
    fields={'schema','startup_request_sha256','native_bootstrap_sha256','version','environment_ref','context','input_kind',
        'setup_line','setup_source','setup_callback_ns','attachment_return_ns','setup_callback_seen','observer_attachment_returned',
        'producer_authenticated','actual_actor_authority_verified','independent_clock_verified','server_ready_verified','whole_check_verified'}
    if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-sglang-response-startup-recording/1'
            or value['startup_request_sha256']!=sha256_hex(canonical_json(request))
            or value['native_bootstrap_sha256']!=request['native_bootstrap_sha256'] or value['version']!=inner['version']
            or value['environment_ref']!=inner['environment_ref'] or value['input_kind']!=inner['input_kind']
            or not _context(value['context']) or type(value['setup_line']) is not int
            or value['setup_line']!=agent.SETUP_LINES[inner['version']]
            or type(value['setup_callback_seen']) is not int or value['setup_callback_seen']!=1
            or value['observer_attachment_returned'] is not True
            or any(value[k] is not False for k in ('producer_authenticated','actual_actor_authority_verified',
                'independent_clock_verified','server_ready_verified','whole_check_verified'))
            or any(type(value[k]) is not int for k in ('setup_callback_ns','attachment_return_ns'))
            or not 0<=value['setup_callback_ns']<=value['attachment_return_ns']):
        raise ValueError('C_RESPONSE_STARTUP_ORIGINAL_UNVERIFIED')
    source=value['setup_source'];pin=native._points(inner['version'],inner['endpoint'])['http'][2]
    if (type(source) is not dict or not source_provenance.valid_snapshot(source,module_name='sglang.srt.entrypoints.http_server',
            qualname='_setup_and_run_http_server',source_sha256=pin['sha256'],body_code_sha256=source.get('body_code_sha256'),
            context=value['context'],latest_ns=value['setup_callback_ns']) or not source['selected_current_body_file_correspondence']
            or source['source_file_identity'][5]!=pin['size'] or source['module_table_scope']!=
                ('EXAMPLE_explicit_module_table' if inner['input_kind']=='EXAMPLE' else 'current_worker_sys_modules')):
        raise ValueError('C_RESPONSE_STARTUP_SOURCE_UNVERIFIED')
    return value


def correlate_startup_native(startup_raw,native_raw,*,request,armed_raw,prepared):
    """Join originals; handler/wire validity is checked by the native reader.

    This source/control chronology supplement never grants producer authority.
    """
    startup=review_startup_original(startup_raw,request=request);packet=strict_json(native_raw,limit=512*1024)
    if (type(packet) is not dict or packet.get('schema')!='guard-sglang-response-native-recording/1'
            or packet.get('context')!=startup['context'] or packet.get('input_kind')!=startup['input_kind']
            or type(packet.get('preparation')) is not dict or packet['preparation'].get('context')!=startup['context']
            or packet['preparation'].get('environment_ref')!=startup['environment_ref']
            or packet['preparation'].get('version')!=startup['version']
            or packet['preparation'].get('endpoint')!=request['native_bootstrap']['endpoint']
            or type(packet.get('started_ns')) is not int or packet['started_ns']<startup['attachment_return_ns']):
        raise ValueError('C_RESPONSE_STARTUP_NATIVE_PROCESS_OR_ORDER_CHANGED')
    inner=request['native_bootstrap'];p=packet['preparation'];armed=strict_json(armed_raw,limit=128*1024)
    expected_arm={'schema':'guard-sglang-response-native-control/1','bootstrap_sha256':request['native_bootstrap_sha256'],
        'context':startup['context'],'action':'arm','case_preparation':prepared}
    keys={'schema','bootstrap_sha256','context','input_kind','producer_authenticated','independent_clock_verified',
        'whole_check_verified','arm_sha256','scope_sha256','preparation'}
    if (type(armed) is not dict or set(armed)!=keys or armed['schema']!='guard-sglang-response-native-armed/1'
            or armed['bootstrap_sha256']!=request['native_bootstrap_sha256'] or armed['context']!=startup['context']
            or armed['input_kind']!=startup['input_kind'] or armed['preparation']!=p
            or armed['scope_sha256']!=packet.get('scope_sha256') or armed['scope_sha256']!=sha256_hex(canonical_json(p))
            or armed['arm_sha256']!=sha256_hex(canonical_json(expected_arm))
            or p.get('case_preparation_sha256')!=sha256_hex(canonical_json(prepared))
            or any(armed[k] is not False for k in ('producer_authenticated','independent_clock_verified','whole_check_verified'))
            or any(type(p.get(k)) is not int for k in ('start_ns','end_ns','max_requests'))
            or not startup['attachment_return_ns']<=p['start_ns']<=packet['started_ns']
            or p['end_ns']-p['start_ns']!=inner['window_seconds']*10**9 or p['max_requests']!=inner['max_requests']
            or p.get('producer_source_sha256')!=inner['assets']['response-native-sensor.py']['sha256']):
        raise ValueError('C_RESPONSE_STARTUP_ARMED_OR_CASE_CHANGED')
    if p!=native.response_native_preparation(prepared,context=startup['context'],start_ns=p['start_ns'],end_ns=p['end_ns'],max_requests=p['max_requests']):
        raise ValueError('C_RESPONSE_STARTUP_ARMED_OR_CASE_CHANGED')
    http=packet.get('sources_before',{}).get('http') if type(packet.get('sources_before')) is dict else None
    if (type(http) is not dict or any(http.get(k)!=startup['setup_source'][k]
            for k in ('selected_path_sha256','source_file_identity'))):
        raise ValueError('C_RESPONSE_STARTUP_NATIVE_SOURCE_INSTANCE_CHANGED')
    return {'schema':'guard-sglang-response-startup-native-correlation/1','startup_original_sha256':sha256_hex(startup_raw),
        'native_original_sha256':sha256_hex(native_raw),'version':startup['version'],
        'armed_original_sha256':sha256_hex(armed_raw),'same_case_arm_and_bootstrap_verified':True,
        'same_process_startup_before_native_observation':True,'actual_actor_authority_verified':False,
        'independent_clock_verified':False,'server_ready_verified':False,'whole_check_verified':False}


class StartupCollector:
    def __init__(self,prepared,request,startup_raw,armed_raw,collect):
        if not callable(collect):raise ValueError('C_RESPONSE_STARTUP_LIVE_COLLECTOR_REQUIRED')
        native._API['validate_case'](prepared);review_startup_original(startup_raw,request=request)
        self.prepared,self.request,self.startup_original,self.collect=deepcopy(prepared),deepcopy(request),startup_raw,collect
        self.armed_original=armed_raw;self.native_original=None
    def __call__(self,prepared):
        if prepared!=self.prepared or self.native_original is not None:raise ValueError('C_RESPONSE_STARTUP_CASE_OR_REPLAY_CHANGED')
        raw=self.collect(prepared);correlate_startup_native(self.startup_original,raw,request=self.request,
            armed_raw=self.armed_original,prepared=self.prepared)
        self.native_original=raw
        return raw


@contextmanager
def open_native_startup_session(prepared,*,request,read_startup,read,write,timeout=30):
    inner=agent.validate_request(request);native._API['validate_case'](prepared)
    if (type(timeout) not in (int,float) or not 0<timeout<=300 or not callable(read_startup)
            or any(prepared[k]!=inner[k] for k in ('version','endpoint','environment_ref'))):
        raise ValueError('C_RESPONSE_STARTUP_SELECTED_CASE_REQUIRED')
    deadline=time.monotonic()+timeout
    while True:
        remaining=deadline-time.monotonic()
        if remaining<=0:raise ValueError('C_RESPONSE_STARTUP_NOT_PUBLISHED')
        if read(native.response_native_mailbox.ERROR,128*1024,timeout=remaining) is not None:
            raise ValueError('C_RESPONSE_STARTUP_WORKER_SETUP_FAILED')
        raw=read_startup(native.response_native_mailbox.READY,128*1024,timeout=remaining)
        if raw is None:time.sleep(.02);continue
        if type(raw) is not bytes:raise ValueError('C_RESPONSE_STARTUP_ORIGINAL_UNVERIFIED')
        startup=review_startup_original(raw,request=request);break
    arm_original=[]
    def same_context_read(name,limit,*,timeout):
        body=read(name,limit,timeout=timeout)
        if name==native.response_native_mailbox.ARMED and body is not None:arm_original[:]=[body]
        if name==native.response_native_mailbox.READY and body is not None:
            ready=strict_json(body,limit=128*1024)
            if type(ready) is not dict or ready.get('context')!=startup['context']:
                raise ValueError('C_RESPONSE_STARTUP_NATIVE_PROCESS_OR_ORDER_CHANGED')
        return body
    remaining=deadline-time.monotonic()
    if remaining<=0:raise ValueError('C_RESPONSE_STARTUP_NOT_PUBLISHED')
    # Startup publication is a separate pre-arm phase. Keep the existing
    # native handshake/close budgets, rather than silently shortening close
    # time by however long startup publication took.
    with native.open_native_session(prepared,bootstrap=inner,read=same_context_read,write=write,timeout=timeout) as collect:
        if len(arm_original)!=1:raise ValueError('C_RESPONSE_STARTUP_ARMED_ORIGINAL_REQUIRED')
        yield StartupCollector(prepared,request,raw,arm_original[0],collect)


def recipe_files():
    return native.recipe_files()|{Path(__file__),Path(agent.__file__)}
