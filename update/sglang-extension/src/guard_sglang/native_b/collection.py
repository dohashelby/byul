"""SGLang session capture contracts over the unchanged owned reader ABI.

This validates sealed file framing and reader-observed process identity. The
SGLang live transport must separately bind target/source/assets before and
after collection. Neither metadata packet nor hash chain authenticates itself.
"""
import base64
from copy import deepcopy
from functools import partial
import re
import stat

from guard.models import canonical_json, sha256_hex

from . import initialization, supply
from . import initialization_recording, recording, sensor

READER_TEMPLATE_SHA256='497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11'
CONTEXT_FIELDS={'pid','start_ticks','uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'}


def _integer(value,minimum=0):return type(value) is int and minimum<=value<2**63


def _context(value):
    return (type(value) is dict and set(value)==CONTEXT_FIELDS
        and all(_integer(value[k],0 if k=='uid' else 1) for k in ('pid','start_ticks','uid','pid_namespace','time_namespace'))
        and all(type(value[k]) is str and re.fullmatch('[0-9a-f]{64}',value[k]) is not None
            for k in ('boot_sha256','time_offsets_sha256')))


def _identity(value,mode,regular):
    return (type(value) is list and len(value)==7 and all(_integer(v) for v in value)
        and stat.S_IMODE(value[3])==mode and (stat.S_ISREG(value[3]) if regular else stat.S_ISDIR(value[3])))


def _selection(receipt):
    if type(receipt) is not dict:raise ValueError('SGLANG_NATIVE_CAPTURE_RECEIPT_INVALID')
    if receipt.get('schema')=='guard-sglang-passive-termination-session/1':
        from .termination import validate_termination_receipt,release as termination_release
        from .termination_recording import parse_recording as parse_termination
        validate_termination_receipt(receipt)
        return 'termination','termination-settings.json','guard-sglang-termination-recording-capture/1',parse_termination,termination_release(receipt['version'])['sources']
    if receipt.get('schema') in ('guard-sglang-passive-profiler-session/1','guard-sglang-passive-profiler-session/2'):
        from .profiler import validate_profiler_receipt
        from .profiler_recording import parse_recording as parse_profiler
        validate_profiler_receipt(receipt)
        profile=initialization.source_profile(receipt['version'])
        expected={p:profile['sources'][p] for p in profile['groups']['profiler_control']}
        return 'profiler','profiler-settings.json','guard-sglang-profiler-recording-capture/1',parse_profiler,expected
    if receipt.get('schema')=='guard-sglang-passive-graph-session/1':
        from .graph import release,validate_graph_receipt
        from .graph_recording import parse_recording as parse_graph
        validate_graph_receipt(receipt)
        return 'graph','graph-settings.json','guard-sglang-cuda-graph-recording-capture/1',parse_graph,release(receipt['version'])['sources']
    if receipt.get('schema') in ('guard-sglang-passive-startup-session/1',initialization.CAUSE_SCHEMA):
        initialization.validate_initialization_receipt(receipt)
        profile=(initialization.cause_source_profile(receipt['version']) if receipt['schema']==initialization.CAUSE_SCHEMA
            else initialization.source_profile(receipt['version']))
        expected={p:profile['sources'][p] for p in profile['groups']['initialization']}
        return 'stages','initialization-settings.json','guard-sglang-initialization-recording-capture/1',initialization_recording.parse_recording,expected
    supply.validate_supply_receipt(receipt)
    profile=supply.release(receipt['version'])
    expected={name.replace('.','/')+'.py':profile['sources'][name.replace('.','/')+'.py'] for name in sensor.modules(receipt['slot'])}
    return receipt['slot'],receipt['slot']+'-supply-settings.json','guard-sglang-supply-recording-capture/1',recording.parse_recording,expected


def recording_capture_contract(receipt,*,reader_template,action='read'):
    component,settings,schema,_,expected=_selection(receipt)
    if type(action) is not str or action not in ('read','seal'):
        raise ValueError('SGLANG_NATIVE_CAPTURE_ACTION_INVALID')
    if type(reader_template) is not bytes or sha256_hex(reader_template)!=READER_TEMPLATE_SHA256:
        raise ValueError('SGLANG_NATIVE_CAPTURE_READER_SOURCE_UNVERIFIED')
    text=reader_template.decode('utf-8')
    substitutions={'__GUARD_SESSION__':receipt['session'],'__GUARD_SETTINGS_SHA256__':receipt['assets'][settings]['sha256'],
        '__GUARD_ACTION__':action,'__GUARD_SETTINGS_NAME__':settings,'__GUARD_CAPTURE_SCHEMA__':schema}
    for token,value in substitutions.items():
        if text.count(token)!=1:raise ValueError('SGLANG_NATIVE_CAPTURE_READER_TEMPLATE_INVALID')
        text=text.replace(token,repr(value))
    return {'component':component,'session':receipt['session'],'action':action,'reader_source':text,
        'reader_source_sha256':sha256_hex(text.encode()),'template_sha256':READER_TEMPLATE_SHA256,
        'receipt_sha256':sha256_hex(canonical_json(receipt)),'required_installed_sources':expected,
        'required_assets':deepcopy(receipt['assets']),'required_private_files':deepcopy(receipt['private_files']),
        'project':partial(project_recording_capture,receipt=deepcopy(receipt),action=action),
        'current_target_and_assets_verified':False,'producer_authenticated':False}


def project_recording_capture(packet,*,receipt,action='read'):
    component,settings,schema,parse,_=_selection(receipt)
    fields={'schema','session','settings_sha256','action','sealed_marker_verified','directory_identity',
        'reader_context','started_ns','finished_ns','files','producer_authenticated'}
    if (type(packet) is not dict or set(packet)!=fields or packet['schema']!=schema
            or type(action) is not str or action not in ('read','seal') or packet['action']!=action
            or packet['session']!=receipt['session'] or packet['settings_sha256']!=receipt['assets'][settings]['sha256']
            or packet['sealed_marker_verified'] is not True or packet['producer_authenticated'] is not False
            or not _identity(packet['directory_identity'],0o700,False) or not _context(packet['reader_context'])
            or not _integer(packet['started_ns']) or not _integer(packet['finished_ns'])
            or packet['started_ns']>packet['finished_ns'] or type(packet['files']) is not list
            or not 1<=len(packet['files'])<=16):raise ValueError('SGLANG_NATIVE_CAPTURE_PACKET_INVALID')
    clock=packet['reader_context'];owner=packet['directory_identity'][2]
    if owner!=clock['uid']:raise ValueError('SGLANG_NATIVE_CAPTURE_OWNER_INVALID')
    records=[];seen=set();total=0
    for row in packet['files']:
        if (type(row) is not dict or set(row)!={'name','sha256','bytes','identity','wire_b64','context_before',
                'context_after','same_executable_before','same_executable_after'}
                or type(row['name']) is not str or re.fullmatch(r'pid-[1-9][0-9]{0,9}-[1-9][0-9]{0,19}\.jsonl',row['name']) is None
                or row['name'] in seen or not _integer(row['bytes'],1) or row['bytes']>2*1024**2
                or not _identity(row['identity'],0o600,True) or row['identity'][2]!=owner or row['identity'][4]!=row['bytes']
                or type(row['wire_b64']) is not str or not 0<len(row['wire_b64'])<=2796204
                or any(type(row[k]) is not bool for k in ('same_executable_before','same_executable_after'))
                or any(row[k] is not None and not _context(row[k]) for k in ('context_before','context_after'))):
            raise ValueError('SGLANG_NATIVE_CAPTURE_FILE_INVALID')
        seen.add(row['name'])
        try:raw=base64.b64decode(row['wire_b64'],validate=True)
        except (ValueError,TypeError):raise ValueError('SGLANG_NATIVE_CAPTURE_WIRE_INVALID') from None
        if len(raw)!=row['bytes'] or sha256_hex(raw)!=row['sha256']:
            raise ValueError('SGLANG_NATIVE_CAPTURE_WIRE_INVALID')
        total+=len(raw)
        if total>8*1024**2:raise ValueError('SGLANG_NATIVE_CAPTURE_TOTAL_BOUND')
        rows,summary=parse(raw,receipt);actor=summary['context']
        if (row['name']!=f"pid-{actor['pid']}-{actor['start_ticks']}.jsonl" or actor['uid']!=owner
                or summary['recording_closed'] is not True or rows[-1]['monotonic_ns']>packet['finished_ns']):
            raise ValueError('SGLANG_NATIVE_CAPTURE_RECORD_BINDING_INVALID')
        current=(row['context_before']==actor==row['context_after']
            and row['same_executable_before'] and row['same_executable_after']
            and (actor['pid'],actor['start_ticks'])!=(clock['pid'],clock['start_ticks'])
            and all(actor[k]==clock[k] for k in ('boot_sha256','pid_namespace','time_namespace','time_offsets_sha256')))
        summary['physical_process_binding_verified']=bool(current)
        if not current:summary['gaps']=sorted(set(summary['gaps'])|{'current_process_context_unverified'})
        records.append({'name':row['name'],'sha256':row['sha256'],'bytes':row['bytes'],'identity':row['identity'],'summary':summary})
    return {'schema':'guard-sglang-native-recording-capture-projection/1','component':component,
        'session':receipt['session'],'action':action,'recordings':records,
        'sealed_observer_files_collected':True,'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'gaps':sorted({g for r in records for g in r['summary']['gaps']}),
        'current_target_and_assets_verified':False,'producer_authenticated':False,
        'runtime_qualified':False,'whole_scope_complete':False}
