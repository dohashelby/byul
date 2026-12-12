"""Prepare/strictly read a separate fixed-source usage-settings observer."""
import json
from pathlib import Path
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context
from . import usage_settings_sensor as sensor
from .asset_sources import asset_bytes
from .sglang_response_recording import canonical


def prepare_usage_settings(version,session):
    if version not in sensor.PINS or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:
        raise ValueError('SGLANG_USAGE_SETTINGS_SESSION_INVALID')
    base=asset_bytes('vllm_lifecycle_sensor.py');source=Path(sensor.__file__).read_bytes()
    if sha256_hex(base)!=sensor.BASE_SHA256:raise ValueError('SGLANG_USAGE_SETTINGS_BASE_CHANGED')
    directory='/guard-lifecycle/data/'+session
    settings=canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
        'output_dir':directory,'control_path':directory+'/SEALED'})
    assets={'guard_usage_settings_base.py':base,'guard_usage_settings_sensor.py':source,'usage-settings-settings.json':settings}
    hashes={k:sha256_hex(v) for k,v in assets.items()}
    bootstrap=("""# Explicit SGLang settings observer only; execute before engine import.
import hashlib,types
from pathlib import Path
ROOT=Path('/guard-lifecycle')
EXPECTED=__EXPECTED__
VERSION=__VERSION__
def load(name):
    path=ROOT/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise RuntimeError('SGLANG_USAGE_SETTINGS_ASSET_PATH')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=EXPECTED[name]:raise RuntimeError('SGLANG_USAGE_SETTINGS_ASSET_CHANGED')
    module=types.ModuleType('_guard_sglang_usage_settings_'+name.replace('.','_'));module.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module));return module
base=load('guard_usage_settings_base.py')
sensor=load('guard_usage_settings_sensor.py')
sensor.configure(base,VERSION,EXPECTED['usage-settings-settings.json'])
if not base.install('/guard-lifecycle/usage-settings-settings.json',open_sink=True):
    raise RuntimeError('SGLANG_USAGE_SETTINGS_PREFLIGHT_FAILED')
""").replace('__EXPECTED__',repr(hashes)).replace('__VERSION__',repr(version)).encode()
    assets['usage-settings-bootstrap.py']=bootstrap
    receipt={'schema':'guard-sglang-usage-settings-session/1','version':version,'session':session,
        'source_commit':sensor.PINS[version]['commit'],'assets':{k:{'sha256':sha256_hex(v),'bytes':len(v)} for k,v in assets.items()},
        'settings_path':'/guard-lifecycle/usage-settings-settings.json','data_directory':directory,
        'data_directory_mode':'0700','record_file_mode':'0600','source_scope':[sensor.MODULE],
        'requires_pre_engine_install':True,'process_launch_performed':False,'runtime_qualified':False}
    return assets,receipt


def parse_settings_recording(raw,prepared):
    _,expected=prepare_usage_settings(prepared.get('version'),prepared.get('session'))
    return _parse_settings_recording(raw,prepared,expected=expected,profile=sensor.PROFILE,schema=sensor.SCHEMA,
        allow_manager_selection=False)


def _parse_settings_recording(raw,prepared,*,expected,profile,schema,allow_manager_selection):
    if prepared!=expected:raise ValueError('SGLANG_USAGE_SETTINGS_PREPARATION_CHANGED')
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_USAGE_SETTINGS_RECORDING_INVALID')
    lines=raw.splitlines(keepends=True)
    if not 3<=len(lines)<=2048:raise ValueError('SGLANG_USAGE_SETTINGS_RECORDING_BOUND')
    previous='0'*64;last=-1;calls={};pairs=[];source_ok=False;accounting=None;context=None;ended=None
    phases={'CALL':0,'RETURN':0,'RAISE':0}
    for seq,line in enumerate(lines):
        row=strict_json(line,limit=32768)
        if (type(row) is not dict or set(row)!={'seq','event','payload','monotonic_ns','previous_sha256'}
                or row['seq']!=seq or type(row['seq']) is not int or type(row['monotonic_ns']) is not int
                or not 0<=row['monotonic_ns']<2**63 or row['monotonic_ns']<last
                or row['previous_sha256']!=previous or canonical(row)!=line or type(row['payload']) is not dict
                or ended is not None):raise ValueError('SGLANG_USAGE_SETTINGS_CHAIN_INVALID')
        last=row['monotonic_ns'];previous=sha256_hex(line);event=row['event'];v=row['payload']
        if seq==0:
            if (event!='START' or set(v)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context','producer_authenticated'}
                    or v['schema']!=schema or v['profile']!=profile or v['commit']!=prepared['source_commit']
                    or v['session']!=prepared['session'] or v['settings_sha256']!=prepared['assets']['usage-settings-settings.json']['sha256']
                    or v['sensor_sha256']!=prepared['assets']['guard_usage_settings_sensor.py']['sha256']
                    or v['producer_authenticated'] is not False or not _context(v['context'])):
                raise ValueError('SGLANG_USAGE_SETTINGS_HEADER_INVALID')
            context=v['context']
        elif event=='MODULE':
            if (v.get('module')!=sensor.MODULE or type(v.get('verified')) is not bool
                    or v['verified'] and (set(v)!={'module','verified','source_sha256','code_sha256'}
                        or v['source_sha256']!=sensor.PINS[prepared['version']]['sha256']
                        or type(v['code_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',v['code_sha256']) is None)
                    or not v['verified'] and set(v)!={'module','verified'}):
                raise ValueError('SGLANG_USAGE_SETTINGS_SOURCE_INVALID')
            source_ok=v['verified']
        elif event=='SG_USAGE_SETTINGS':
            fields={'point','operation','phase','source_verified','settings','selection','actual_report_creation_verified',
                'actual_send_verified','independent_receipt_verified','producer_authenticated'}
            allowed={'request_metrics_exporter.create_request_metrics_exporters','RequestMetricsExporterManager.__init__',
                'RequestMetricsExporterManager.write_record','FileRequestMetricsExporter.write_record'}
            if (set(v)!=fields or v['point'] not in allowed or type(v['operation']) is not int or not 0<v['operation']<2**63
                    or v['phase'] not in phases or type(v['source_verified']) is not bool
                    or any(v[k] is not False for k in ('actual_report_creation_verified','actual_send_verified',
                        'independent_receipt_verified','producer_authenticated'))):raise ValueError('SGLANG_USAGE_SETTINGS_EVENT_INVALID')
            state=v['settings'];selected=v['selection']
            if (type(state) is not dict or set(state)!={'export_metrics_to_file','directory_configured','snapshot_complete'}
                    or any(state[k] is not None and type(state[k]) is not bool for k in ('export_metrics_to_file','directory_configured'))
                    or type(state['snapshot_complete']) is not bool
                    or state['snapshot_complete'] and any(state[k] is None for k in ('export_metrics_to_file','directory_configured'))):
                raise ValueError('SGLANG_USAGE_SETTINGS_SNAPSHOT_INVALID')
            if selected is not None and (v['phase']!='RETURN' or not (v['point'].startswith('request_metrics_exporter.') or allow_manager_selection and v['point']=='RequestMetricsExporterManager.__init__')
                    or type(selected) is not dict or set(selected)!={'count','file_exporters','other_exporters'}
                    or any(type(x) is not int or not 0<=x<=128 for x in selected.values())
                    or selected['count']!=selected['file_exporters']+selected['other_exporters']):
                raise ValueError('SGLANG_USAGE_SETTINGS_SELECTION_INVALID')
            phases[v['phase']]+=1
            if v['phase']=='CALL':
                if v['operation'] in calls:raise ValueError('SGLANG_USAGE_SETTINGS_CALL_REUSED')
                calls[v['operation']]={'point':v['point'],'started_ns':last,'source_verified':source_ok and v['source_verified'],
                    'state':state,'closed':False}
            else:
                call=calls.get(v['operation'])
                if call is None or call['closed'] or call['point']!=v['point']:raise ValueError('SGLANG_USAGE_SETTINGS_UNPAIRED')
                call['closed']=True;pairs.append({**v,'started_ns':call['started_ns'],'finished_ns':last,
                    'settings_before':call['state'],'source_pair_verified':call['source_verified'] and source_ok and v['source_verified']})
        elif event=='SG_USAGE_SETTINGS_ACCOUNTING':
            if (accounting is not None or seq!=len(lines)-2 or set(v)!={'calls','returns','raises','metadata_failures'}
                    or any(type(x) is not int or not 0<=x<2**63 for x in v.values())):
                raise ValueError('SGLANG_USAGE_SETTINGS_ACCOUNTING_INVALID')
            accounting=v
        elif event=='END':
            if set(v)!={'reason'} or v['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'} or seq!=len(lines)-1:
                raise ValueError('SGLANG_USAGE_SETTINGS_END_INVALID')
            ended=v['reason']
        else:raise ValueError('SGLANG_USAGE_SETTINGS_UNKNOWN_EVENT')
    complete=bool(source_ok and ended=='SEALED' and accounting and accounting['metadata_failures']==0
        and all(accounting[k]==phases[p] for k,p in (('calls','CALL'),('returns','RETURN'),('raises','RAISE')))
        and all(c['closed'] for c in calls.values()))
    return {'schema':'guard-sglang-usage-settings-review/1','session':prepared['session'],'version':prepared['version'],
        'context':context,'recording_sha256':sha256_hex(raw),'recording_end':ended,'source_module_verified':source_ok,
        'calls':pairs,'accounting':accounting,'bounded_hook_events_complete':complete,
        'window_start_monotonic_ns':strict_json(lines[0],limit=32768)['monotonic_ns'],'window_end_monotonic_ns':last,
        'effective_usage_policy_verified':False,'fresh_process_verified':False,'initial_or_periodic_JSON_report_verified':False,
        'actual_report_creation_verified':False,'actual_send_verified':False,'independent_receipt_verified':False,
        'all_reporting_paths_observed':False,'producer_authenticated':False,'whole_check_verified':False}
