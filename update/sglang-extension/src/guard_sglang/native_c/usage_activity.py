"""OBS04 file-exporter consumption/activity candidate, not global absence.

Reuses byte-identical v2 selection assets. Combined pre-engine installation has
one SDK loader and a separate private activity stream; the v1/v2 protocol and
reporting behavior are unchanged. No JSON sender is manufactured.
"""
from pathlib import Path
from guard.models import canonical_json,sha256_hex,DataOrigin
from guard.runtime.bounded import strict_json
from .trial_scope import _scope
from .candidate_recording_files import _context
from .sglang_response_recording import canonical
from .usage_selection import prepare_exporter_selection
from . import usage_activity_sensor as sensor
import re

def _hash(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
def _int(v):return type(v) is int and 0<=v<2**63


def prepare_usage_activity(*,env,policy,selection_prepared,activity_session,plan_sha256,target_sha256,attempt_sha256):
    _scope(env)
    if (not policy.hash_ok()
            or policy.values.get('OBS-04',{}).get('usage_allowed') is not False
            or type(activity_session) is not str or re.fullmatch('[0-9a-f]{32}',activity_session) is None
            or type(selection_prepared) is not dict or any(not _hash(v) for v in (plan_sha256,target_sha256,attempt_sha256))):
        raise ValueError('C_USAGE_ACTIVITY_FORBIDDEN_FILE_SCOPE_REQUIRED')
    assets,selected=prepare_exporter_selection(selection_prepared.get('version'),selection_prepared.get('session'))
    if selected!=selection_prepared or selected['version']!=env.engine.version or selected['session']==activity_session:
        raise ValueError('C_USAGE_ACTIVITY_SELECTION_PREPARATION_CHANGED')
    scope={'schema':'guard-sglang-usage-activity-scope/1','version':env.engine.version,'check_id':'OBS-04',
        'environment_sha256':env.content_sha256,'policy_sha256':policy.content_sha256,'plan_sha256':plan_sha256,
        'target_sha256':target_sha256,'attempt_sha256':attempt_sha256,'activity_session':activity_session,
        'selection_preparation_sha256':sha256_hex(canonical_json(selected)),'usage_allowed':False,
        'report_scope':'FILE_REQUEST_COMPLETION_EXPORTER_ONLY'}
    directory='/guard-lifecycle/data/'+activity_session
    assets={**assets,'usage-activity-base.py':assets['guard_usage_settings_base.py'],
        'usage-activity-sensor.py':Path(sensor.__file__).read_bytes(),'usage-activity-scope.json':canonical_json(scope),
        'usage-activity-settings.json':canonical_json({'schema':'guard-native-lifecycle-settings/1','session':activity_session,
            'output_dir':directory,'control_path':directory+'/SEALED'})}
    expected={k:sha256_hex(v) for k,v in assets.items()}
    bootstrap='''# Explicit combined selection/activity install; do NOT run parent bootstrap too.
import hashlib,json,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__EXPECTED__;VERSION=__VERSION__
def raw(name):
    p=ROOT/name
    if any(x.is_symlink() for x in (p,*p.parents)):raise RuntimeError('C_USAGE_ACTIVITY_ASSET_PATH')
    b=p.read_bytes()
    if hashlib.sha256(b).hexdigest()!=EXPECTED[name]:raise RuntimeError('C_USAGE_ACTIVITY_ASSET_CHANGED')
    return b
def load(name):
    m=types.ModuleType('_sglang_owned_'+name.replace('.','_'));m.__file__=str(ROOT/name)
    exec(compile(raw(name),m.__file__,'exec',dont_inherit=True,optimize=0),vars(m));return m
base=load('guard_usage_settings_base.py');selection=load('guard_usage_settings_sensor.py')
selection.configure(base,VERSION,EXPECTED['usage-settings-settings.json'])
activity_base=load('usage-activity-base.py');activity_sensor=load('usage-activity-sensor.py')
raw('usage-activity-settings.json');scope=json.loads(raw('usage-activity-scope.json'))
activity=activity_sensor.ActivityRecorder(activity_base,selection,scope,str(ROOT/'usage-activity-settings.json'))
parent=base.Observer
class Observer(parent):
    def instrument(self,module):
        result=super().instrument(module)
        try:activity.attach(module)
        except Exception:activity.unavailable()
        return result
    def emit(self,event,payload):
        result=super().emit(event,payload)
        if event=='MODULE' and payload.get('module')==activity_sensor.MODULE and payload.get('verified') is True:
            try:activity.mark_verified({k:payload[k] for k in ('source_sha256','code_sha256')})
            except Exception:activity.unavailable()
        return result
base.Observer=Observer
if not base.install('/guard-lifecycle/usage-settings-settings.json',open_sink=True):raise RuntimeError('C_USAGE_ACTIVITY_PRE_ENGINE_REQUIRED')
'''.replace('__EXPECTED__',repr(expected)).replace('__VERSION__',repr(env.engine.version)).encode()
    assets['usage-activity-bootstrap.py']=bootstrap
    prepared={'schema':'guard-sglang-usage-activity-preparation/1','scope':scope,'scope_sha256':sha256_hex(canonical_json(scope)),
        'assets':{n:{'sha256':sha256_hex(v),'bytes':len(v)} for n,v in assets.items()},'data_directory':directory,
        'selection_preparation':selected,'producer_authenticated':False,'actual_sender_verified':False,'whole_check_verified':False}
    return assets,prepared


def parse_usage_activity(raw,prepared,*,env,policy):
    s=prepared['scope'];_,expected=prepare_usage_activity(env=env,policy=policy,selection_prepared=prepared['selection_preparation'],
        activity_session=s['activity_session'],plan_sha256=s['plan_sha256'],target_sha256=s['target_sha256'],attempt_sha256=s['attempt_sha256'])
    if prepared!=expected:raise ValueError('C_USAGE_ACTIVITY_PREPARATION_CHANGED')
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or not raw.endswith(b'\n'):raise ValueError('C_USAGE_ACTIVITY_ORIGINAL_REQUIRED')
    lines=raw.splitlines(keepends=True)
    if not 2<=len(lines)<=1032:raise ValueError('C_USAGE_ACTIVITY_RECORD_BOUND')
    previous='0'*64;last=-1;context=None;source=False;verified=False;source_code=None;calls={};pairs=[];accounting=None;end=None;unavailable=False
    for seq,line in enumerate(lines):
        row=strict_json(line,limit=16384)
        if (type(row) is not dict or set(row)!={'seq','event','payload','monotonic_ns','previous_sha256'} or row['seq']!=seq
                or type(row['seq']) is not int or not _int(row['monotonic_ns']) or row['monotonic_ns']<last
                or row['previous_sha256']!=previous or canonical(row)!=line or type(row['payload']) is not dict or end is not None):
            raise ValueError('C_USAGE_ACTIVITY_CHAIN_INVALID')
        previous=sha256_hex(line);last=row['monotonic_ns'];v=row['payload'];event=row['event']
        if seq==0:
            if (event!='START' or set(v)!={'schema','scope_sha256','session','settings_sha256','sensor_sha256','context','producer_authenticated','report_scope'}
                    or v['schema']!='guard-sglang-usage-activity/1' or v['scope_sha256']!=prepared['scope_sha256']
                    or v['session']!=s['activity_session'] or v['settings_sha256']!=prepared['assets']['usage-activity-settings.json']['sha256']
                    or v['sensor_sha256']!=prepared['assets']['usage-activity-sensor.py']['sha256'] or not _context(v['context'])
                    or v['producer_authenticated'] is not False or v['report_scope']!=s['report_scope']):raise ValueError('C_USAGE_ACTIVITY_HEADER_INVALID')
            context=v['context']
        elif event=='USAGE_ACTIVITY_SOURCE':
            if (source or seq!=1 or set(v)!={'module','source_sha256','code_sha256','module_code_sha256','whole_module_code_verified','producer_authenticated'}
                    or v['module']!=sensor.MODULE or v['source_sha256']!=sensor.SOURCE_SHA256 or not _hash(v['module_code_sha256'])
                    or type(v['code_sha256']) is not dict or set(v['code_sha256'])!=set(sensor.POINTS) or any(not _hash(x) for x in v['code_sha256'].values())
                    or v['whole_module_code_verified'] is not False or v['producer_authenticated'] is not False):raise ValueError('C_USAGE_ACTIVITY_SOURCE_INVALID')
            source=True;source_code=v['module_code_sha256']
        elif event=='USAGE_ACTIVITY_MODULE_VERIFIED':
            if (not source or verified or set(v)!={'module','source_sha256','code_sha256','producer_authenticated'} or v['module']!=sensor.MODULE
                    or v['source_sha256']!=sensor.SOURCE_SHA256 or v['code_sha256']!=source_code or v['producer_authenticated'] is not False):raise ValueError('C_USAGE_ACTIVITY_MODULE_INVALID')
            verified=True
        elif event=='USAGE_ACTIVITY':
            if not source or accounting is not None:raise ValueError('C_USAGE_ACTIVITY_EVENT_ORDER_INVALID')
            _validate_event(v,verified);op=v['operation']
            if v['phase']=='CALL':
                if op in calls:raise ValueError('C_USAGE_ACTIVITY_OPERATION_REUSED')
                calls[op]={'row':v,'started_ns':last}
            else:
                first=calls.get(op)
                if first is None or any(p['operation']==op for p in pairs) or any(v[k]!=first['row'][k] for k in ('point','manager_hmac_sha256')):raise ValueError('C_USAGE_ACTIVITY_PAIR_INVALID')
                pairs.append({**v,'started_ns':first['started_ns'],'finished_ns':last,'before':first['row']})
        elif event=='USAGE_ACTIVITY_ACCOUNTING':
            if (accounting is not None or seq!=len(lines)-2 or set(v)!={'calls','returns','metadata_failures','unbound_calls','bound_reached','open_calls','source_code_unchanged','tool_still_owned','producer_authenticated'}
                    or any(not _int(v[k]) for k in ('calls','returns','metadata_failures','unbound_calls','open_calls'))
                    or any(type(v[k]) is not bool for k in ('bound_reached','source_code_unchanged','tool_still_owned')) or v['producer_authenticated'] is not False):raise ValueError('C_USAGE_ACTIVITY_ACCOUNTING_INVALID')
            accounting=v
        elif event=='USAGE_ACTIVITY_UNAVAILABLE':
            if set(v)!={'reason','producer_authenticated'} or v['reason'] not in {'LOCAL_MONITORING_UNAVAILABLE','ACTUAL_SOURCE_ATTACHMENT_UNAVAILABLE'} or v['producer_authenticated'] is not False:raise ValueError('C_USAGE_ACTIVITY_UNAVAILABLE_INVALID')
            unavailable=True
        elif event=='END':
            if seq!=len(lines)-1 or set(v)!={'reason'} or v['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'}:raise ValueError('C_USAGE_ACTIVITY_END_INVALID')
            end=v['reason']
        else:raise ValueError('C_USAGE_ACTIVITY_EVENT_UNKNOWN')
    consistent=bool(source and verified and not unavailable and end=='SEALED' and accounting and accounting['calls']==len(calls)
        and accounting['returns']==len(pairs) and len(calls)==len(pairs) and accounting['metadata_failures']==0
        and accounting['unbound_calls']==0 and accounting['open_calls']==0 and not accounting['bound_reached']
        and accounting['source_code_unchanged'] and accounting['tool_still_owned']
        and all(p['whole_module_code_verified'] and p['before']['whole_module_code_verified'] for p in pairs))
    return {'schema':'guard-sglang-usage-activity-review/1','scope_sha256':prepared['scope_sha256'],'context':context,
        'original_sha256':sha256_hex(raw),'source_module_verified':verified,'recording_closed':end=='SEALED',
        'bounded_activity_accounting_consistent':consistent,'pairs':pairs,'accounting':accounting,'unavailable':unavailable,
        'actual_file_or_network_effect_verified':False,'initial_or_periodic_JSON_report_verified':False,
        'all_reporting_paths_observed':False,'producer_authenticated':False,'whole_check_verified':False}


def project_file_activation(review):
    """Limited actual configuration/decision projection, never report absence.

    A healthy zero-event sensor, initial empty list declaration, or a write
    invocation returning None cannot satisfy this offered subcondition.
    """
    constructors={};gates=[];writes=[];fresh=True;stable=True
    for pair in sorted(review['pairs'],key=lambda p:p['started_ns']):
        actor=pair['manager_hmac_sha256']
        if pair['point']=='manager_init':
            if actor in constructors:fresh=False
            constructors[actor]=pair
        else:
            ctor=constructors.get(actor)
            if ctor is None or ctor['finished_ns']>pair['started_ns'] or not pair['constructor_return_observed']:fresh=False
        if pair['point']=='manager_enabled':
            gates.append(pair)
            if pair['before']['settings']!=pair['settings'] or pair['before']['selection']!=pair['selection']:stable=False
        elif pair['point']=='manager_write':writes.append(pair)
    disabled=lambda p:p['settings']['snapshot_complete'] and p['settings']['export_metrics_to_file'] is False and p['selection']=={'count':0,'file_exporters':0,'other_exporters':0}
    suppressed=bool(review['bounded_activity_accounting_consistent'] and constructors and gates and fresh and stable and not writes
        and all(disabled(p) for p in constructors.values()) and all(disabled(p) and p['enabled_decision'] is False for p in gates))
    return {'schema':'guard-sglang-file-export-activation-subscope/1','original_sha256':review['original_sha256'],
        'source_module_verified':review['source_module_verified'],'constructor_count':len(constructors),'enabled_decision_count':len(gates),
        'manager_write_invocation_count':len(writes),'same_constructed_manager_pairs':bool(constructors and gates and fresh),
        'stable_gate_settings_and_selection':bool(gates and stable),
        'file_export_activation_suppressed_in_observed_decisions':suppressed,
        'file_creation_absence_verified':False,'initial_or_periodic_JSON_report_verified':False,
        'actual_JSON_sender_verified':False,'all_reporting_paths_observed':False,'producer_authenticated':False,'whole_check_verified':False}


def _validate_event(v,verified):
    if (set(v)!={'operation','point','phase','manager_hmac_sha256','constructor_return_observed','settings','selection','enabled_decision',
            'whole_module_code_verified','wall_time_ns','producer_authenticated','file_or_network_effect_verified','all_reporting_paths_observed'}
            or type(v['operation']) is not int or not 1<=v['operation']<=512 or v['point'] not in sensor.POINTS or v['phase'] not in {'CALL','RETURN'}
            or not _hash(v['manager_hmac_sha256']) or type(v['constructor_return_observed']) is not bool or not _int(v['wall_time_ns'])
            or v['whole_module_code_verified'] is not verified or any(v[k] is not False for k in ('producer_authenticated','file_or_network_effect_verified','all_reporting_paths_observed'))):raise ValueError('C_USAGE_ACTIVITY_EVENT_INVALID')
    settings=v['settings'];selection=v['selection']
    if (type(settings) is not dict or set(settings)!={'export_metrics_to_file','directory_configured','snapshot_complete'}
            or any(settings[k] is not None and type(settings[k]) is not bool for k in ('export_metrics_to_file','directory_configured'))
            or type(settings['snapshot_complete']) is not bool or settings['snapshot_complete'] and any(settings[k] is None for k in ('export_metrics_to_file','directory_configured'))
            or selection is not None and (type(selection) is not dict or set(selection)!={'count','file_exporters','other_exporters'}
                or any(type(x) is not int or not 0<=x<=128 for x in selection.values()) or selection['count']!=selection['file_exporters']+selection['other_exporters'])
            or v['point']=='manager_enabled' and v['phase']=='RETURN' and type(v['enabled_decision']) is not bool
            or not (v['point']=='manager_enabled' and v['phase']=='RETURN') and v['enabled_decision'] is not None):raise ValueError('C_USAGE_ACTIVITY_METADATA_INVALID')
