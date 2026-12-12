"""Existing normal SGLang profiler controls and exact private preflight.

Prepares inputs only. Main owns the approved route/subject and execution.
HTTP success never proves a backend stop, trace close or GPU resource return.
"""
from importlib.resources import files
import stat
from guard.models import sha256_hex
from .profiler import validate_profiler_receipt

PREFLIGHT_SHA256='9dcf16f58c15f5e04e9293c5e00be95f9b0ef827861bb4b9b4eca928d89a35e1'
SLOTS=('start','stop','next-start','next-stop')


def normal_profiler_control_contract(receipt):
    validate_profiler_receipt(receipt);session=receipt['session']
    raw=files(__package__).joinpath('assets','sglang_profiler_control_preflight_v1.py.txt').read_bytes()
    if sha256_hex(raw)!=PREFLIGHT_SHA256:raise ValueError('SGLANG_PROFILER_PREFLIGHT_SOURCE_CHANGED')
    source=raw.decode()
    for token,value in {'__GUARD_SESSION__':session,'__GUARD_SETTINGS_SHA256__':receipt['assets']['profiler-settings.json']['sha256']}.items():
        if source.count(token)!=1:raise ValueError('SGLANG_PROFILER_PREFLIGHT_TEMPLATE_INVALID')
        source=source.replace(token,repr(value))
    def request(slot):
        if type(slot) is not str or slot not in SLOTS:raise ValueError('SGLANG_PROFILER_CONTROL_SLOT_INVALID')
        starting=slot in ('start','next-start')
        body={'output_dir':'/guard-profiler-traces/'+session,
            'profile_id':'guard-'+session+('-first' if slot=='start' else '-next'),'activities':['GPU'],
            'with_stack':False,'record_shapes':False,'merge_profiles':False} if starting else None
        return {'method':'POST','path':'/start_profile' if starting else '/stop_profile','body':body,
            'requires_approved_subject_and_route':True,'engine_or_GPU_executed':False}
    def response(slot,status,body):
        if type(slot) is not str or slot not in SLOTS:raise ValueError('SGLANG_PROFILER_CONTROL_SLOT_INVALID')
        wanted=b'Start profiling.\n' if slot in ('start','next-start') else b'Stop profiling. This will take some time.\n'
        complete=type(body) is bytes and len(body)<=4096
        return {'slot':slot,'http_status':status if type(status) is int and 100<=status<=599 else None,
            'response_bytes_complete':complete,'response_sha256':sha256_hex(body) if complete else None,
            'normal_control_response_observed':bool(type(status) is int and status==200 and complete and body==wanted),
            'api_to_worker_causality_verified':False,'backend_collection_ended_verified':False,
            'trace_finalization_verified':False,'gpu_resource_release_verified':False}
    def preflight(packet):
        keys={'schema','session','settings_sha256','uid','trace_root_identity','trace_session_absent','observer_session_unsealed','private_directories_verified'}
        if (type(packet) is not dict or set(packet)!=keys or packet['schema']!='guard-sglang-profiler-control-preflight/1'
                or packet['session']!=session or packet['settings_sha256']!=receipt['assets']['profiler-settings.json']['sha256']
                or type(packet['uid']) is not int or packet['uid']<0 or type(packet['trace_root_identity']) is not list
                or len(packet['trace_root_identity'])!=4 or any(type(v) is not int or not 0<=v<2**64 for v in packet['trace_root_identity'])
                or packet['trace_root_identity'][2]!=packet['uid'] or not stat.S_ISDIR(packet['trace_root_identity'][3])
                or stat.S_IMODE(packet['trace_root_identity'][3])!=0o700
                or any(packet[k] is not True for k in ('trace_session_absent','observer_session_unsealed','private_directories_verified'))):
            raise ValueError('SGLANG_PROFILER_PRIVATE_PREFLIGHT_UNVERIFIED')
        return {'private_directories_verified':True,'trace_root_identity':list(packet['trace_root_identity']),
            'trace_session_absent':True,'observer_session_unsealed':True,'actual_backend_mode_verified':False}
    return {'schema':'guard-sglang-normal-profiler-control-recipe/1','session':session,
        'preflight_source':source,'preflight_source_sha256':sha256_hex(source.encode()),'validate_preflight':preflight,
        'request':request,'response':response,'normal_order':['start','normal_workload','stop','trace_metadata','next-start','normal_workload','next-stop'],
        'qualification':'Approved existing normal API only. No fault/permission changes, route/auth bypass, control execution, engine import or new GPU calls.',
        'backend_mode_probe_required':'Actual selected legacy torch vs delegated manager must come from source-bound worker observations, not API200 or a path declaration.'}
