"""Actual native selected getter originals -> existing private Guard ABI.

Getter consumption is separate from authority, import/hook and policy effects.
No saved summary, metadata inventory or function RETURN fills those effects.
"""
from copy import deepcopy
from importlib.resources import files
import stat
from guard.models import canonical_json,sha256_hex,DataOrigin
from guard.runtime.bounded import strict_json
from . import plugin_environment_observation as raw,ancestry_journal_observation as journal
from . import supply,startup_inputs,config_replay
from .config_executor import ConfigUseReplayExecutor
from .collection import _context,_integer
from .recording import _hash

PAIRS=('config','journal','envelope')


def plugin_environment_contract(*,version,session,directory,expected_context,**scope):
    c={'schema':'guard-sglang-plugin-environment-input/1','version':version,'session':session,
        'directory':directory,'expected_context':deepcopy(expected_context),'scope':scope}
    raw.validate_config(c,journal)
    helper=files(__package__).joinpath('ancestry_journal_observation.py').read_bytes()
    if sha256_hex(helper)!=raw.HELPER_SHA256:raise ValueError('SGLANG_PLUGIN_ENV_HELPER_CHANGED')
    source=files(__package__).joinpath('plugin_environment_observation.py').read_bytes()
    pins={'observer':sha256_hex(source),'journal_helper':raw.HELPER_SHA256,'base':journal.BASE_SHA256,
        'environ':raw.ENV_SOURCES[version][1],'plugins':raw.PLUGIN_SOURCE[1]}
    return {'schema':'guard-sglang-plugin-environment-contract/1','config':c,'config_raw':canonical_json(c),
        'config_sha256':sha256_hex(canonical_json(c)),'source':source,'helper_source':helper,
        'base_source':supply.lifecycle_base(),'source_pins':pins,'installed':False,'whole_check_verified':False}


def replay_plugin_environment(*,config_raw,config_sha256,journal_raw,journal_sha256,envelope_raw,envelope_sha256,
        environment_ref,target_sha256,binding_sha256,capture_attempt_sha256,selected_policy_sha256,
        normal_launch_plan_sha256,selected_environment_sha256):
    c=config_replay._original(config_raw,config_sha256,262144);raw.validate_config(c,journal)
    e=config_replay._original(envelope_raw,envelope_sha256,262144)
    recipe=plugin_environment_contract(**{k:c[k] for k in ('version','session','directory','expected_context')},**c['scope'])
    expected_scope={'environment_sha256':environment_ref.get('sha256') if type(environment_ref) is dict else None,
        'target_sha256':target_sha256,'binding_sha256':binding_sha256,'attempt_sha256':capture_attempt_sha256,
        'policy_sha256':selected_policy_sha256,'normal_launch_plan_sha256':normal_launch_plan_sha256}
    keys={'source_before','source_after','binding_before_sha256','binding_after_sha256','actor_before','actor_after',
        'collector_packet','transport_report','data_origin'}
    if (type(e) is not dict or set(e)!=keys or c['scope']!=expected_scope or any(not _hash(v) for v in expected_scope.values())
            or not _hash(selected_environment_sha256) or type(journal_raw) is not bytes or not 0<len(journal_raw)<=journal.MAX_JOURNAL
            or not _hash(journal_sha256) or sha256_hex(journal_raw)!=journal_sha256
            or e['source_before']!=recipe['source_pins'] or e['source_after']!=recipe['source_pins']
            or e['data_origin']!='EXAMPLE' or not _context(e['actor_before']) or not _context(e['actor_after'])):
        raise ValueError('SGLANG_PLUGIN_ENV_ORIGINAL_SCOPE_UNVERIFIED')
    packet=e['collector_packet'];pk={'sha256','collector_before','collector_after','started_ns','finished_ns','file_identity','producer_authenticated'}
    if (type(packet) is not dict or set(packet)!=pk or packet['sha256']!=journal_sha256
            or not _context(packet['collector_before']) or packet['collector_before']!=packet['collector_after']
            or any(not _integer(packet[k]) for k in ('started_ns','finished_ns')) or packet['started_ns']>packet['finished_ns']
            or type(packet['file_identity']) is not list or len(packet['file_identity'])!=8
            or any(not _integer(v) for v in packet['file_identity']) or packet['producer_authenticated'] is not False
            or packet['file_identity'][2]!=packet['collector_before']['uid'] or packet['file_identity'][2]!=c['expected_context']['uid']
            or not stat.S_ISREG(packet['file_identity'][3]) or stat.S_IMODE(packet['file_identity'][3])!=0o600
            or packet['file_identity'][4]!=1 or packet['file_identity'][5]!=len(journal_raw)):
        raise ValueError('SGLANG_PLUGIN_ENV_COLLECTOR_UNVERIFIED')
    report=e['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or type(report['capture_complete']) is not bool or type(report['collection_gap']) is not bool
            or type(report['cleanup_errors']) is not list):raise ValueError('SGLANG_PLUGIN_ENV_TRANSPORT_UNVERIFIED')
    eligible=bool(e['actor_before']==e['actor_after']==c['expected_context']
        and e['binding_before_sha256']==e['binding_after_sha256']==binding_sha256
        and report['capture_complete'] and not report['collection_gap'] and not report['cleanup_errors']
        and all(packet['collector_before'][k]==c['expected_context'][k] for k in ('boot_sha256','pid_namespace','time_namespace','time_offsets_sha256')))
    previous='0'*64;clock=-1;reads=[];final=None;closed=False;installed=False
    lines=journal_raw.splitlines(keepends=True)
    if not 1<=len(lines)<=raw.MAX_RECORDS+4:raise ValueError('SGLANG_PLUGIN_ENV_RECORD_BOUND')
    for seq,line in enumerate(lines):
        v=strict_json(line,limit=16384)
        if (type(v) is not dict or set(v)!={'seq','event','monotonic_ns','previous_sha256','payload'}
                or raw.canonical(v)+b'\n'!=line or type(v['seq']) is not int or v['seq']!=seq
                or not _integer(v['monotonic_ns']) or v['monotonic_ns']<clock or v['previous_sha256']!=previous
                or type(v['event']) is not str or type(v['payload']) is not dict):raise ValueError('SGLANG_PLUGIN_ENV_CHAIN_UNVERIFIED')
        p=v['payload'];event=v['event']
        if seq==0:
            expected={'schema':raw.SCHEMA,'profile':raw.PROFILE,'commit':'source-filter-return-not-engine-verdict',
                'session':c['session'],'settings_sha256':raw.sha(raw.canonical(c)),'sensor_sha256':recipe['source_pins']['observer'],
                'context':c['expected_context'],'producer_authenticated':False}
            if event!='START' or raw.canonical(p)!=raw.canonical(expected):raise ValueError('SGLANG_PLUGIN_ENV_START_UNVERIFIED')
        elif seq==1 and event=='INSTALL':
            installed=p=={'scope':c['scope'],'environment_source_sha256':recipe['source_pins']['environ'],
                'plugins_source_sha256':recipe['source_pins']['plugins'],'global_getter_or_environment_changed':False}
            if not installed:raise ValueError('SGLANG_PLUGIN_ENV_INSTALL_UNVERIFIED')
        elif event=='ENV_READ' and installed and final is None:
            required={'operation','phase','thread_id','started_ns','finished_ns','context','source_qualified',
                'actual_native_loader_caller_observed','environment_value_sha256','native_filter_kind','native_name_total',
                'native_name_sha256','native_name_details_omitted','exception_identity_hmac_sha256',
                'actual_plugin_import_or_hook_verified','policy_effect_verified','whole_check_verified'}
            if (set(p)!=required or any(not _integer(p[k],1) for k in ('operation','thread_id'))
                    or any(not _integer(p[k]) for k in ('started_ns','finished_ns')) or not p['started_ns']<=p['finished_ns']<=v['monotonic_ns']
                    or type(p['phase']) is not str or p['phase'] not in ('RETURN','RAISE') or not _context(p['context'])
                    or any(type(p[k]) is not bool for k in ('source_qualified','actual_native_loader_caller_observed'))
                    or any(p[k] is not False for k in ('actual_plugin_import_or_hook_verified','policy_effect_verified','whole_check_verified'))
                    or reads and p['operation']<=reads[-1]['operation']
                    or type(p['native_name_sha256']) is not list or len(p['native_name_sha256'])>32
                    or any(not _hash(x) for x in p['native_name_sha256']) or p['native_name_sha256']!=sorted(set(p['native_name_sha256']))):
                raise ValueError('SGLANG_PLUGIN_ENV_READ_UNVERIFIED')
            total=p['native_name_total'];details=p['native_name_sha256']
            if (p['native_filter_kind'] not in (None,'unrestricted','empty_set','name_set')
                    or total is not None and (not _integer(total) or p['native_name_details_omitted']!=total-len(details) or total<len(details))
                    or total is None and (details or p['native_name_details_omitted'] is not None)
                    or p['environment_value_sha256'] is not None and not _hash(p['environment_value_sha256'])
                    or p['phase']=='RETURN' and p['exception_identity_hmac_sha256'] is not None
                    or p['phase']=='RAISE' and (not _hash(p['exception_identity_hmac_sha256']) or p['environment_value_sha256'] is not None)):
                raise ValueError('SGLANG_PLUGIN_ENV_READ_UNVERIFIED')
            if (p['native_filter_kind']=='unrestricted' and (total is not None or not _hash(p['environment_value_sha256']))
                    or p['native_filter_kind']=='empty_set' and (total!=0 or details or not _hash(p['environment_value_sha256']))
                    or p['native_filter_kind']=='name_set' and (not _integer(total,1) or not _hash(p['environment_value_sha256']))
                    or p['native_filter_kind'] is None and (total is not None or p['environment_value_sha256'] is not None)
                    or p['phase']=='RAISE' and p['native_filter_kind'] is not None):
                raise ValueError('SGLANG_PLUGIN_ENV_READ_UNVERIFIED')
            reads.append(deepcopy(p))
        elif event=='FINAL' and final is None:final=p
        elif event=='END' and seq==len(lines)-1:closed=p=={'reason':'OBSERVER_CLOSED'}
        else:raise ValueError('SGLANG_PLUGIN_ENV_EVENT_UNVERIFIED')
        previous=sha256_hex(line);clock=v['monotonic_ns']
    gaps={'actual_plugin_entrypoint_import_and_hook_execution_unobserved','actual_plugin_policy_refusal_effect_unobserved',
        'actual_worker_role_and_policy_authority_unverified'}
    if not closed or final is None:eligible=False;gaps.add('native_env_observer_finalization_unobserved')
    if packet['started_ns']<clock:eligible=False;gaps.add('native_env_collector_clock_precedes_closed_original')
    if final is not None:
        fields={'active','attempted','recorded','details_omitted','metadata_omitted','export_failures','in_flight','last_gap','current_process_generation','owned_instance_callback_present',
            'journal_closed','journal_sequence','writer_authenticated','whole_check_verified'}
        if (set(final)!=fields or any(type(final[k]) is not bool for k in ('active','current_process_generation','owned_instance_callback_present','journal_closed','writer_authenticated','whole_check_verified'))
                or any(not _integer(final[k]) for k in ('attempted','recorded','details_omitted','metadata_omitted','export_failures','in_flight','journal_sequence'))
                or final['recorded']!=len(reads) or final['attempted']!=sum(final[k] for k in ('recorded','details_omitted','metadata_omitted','export_failures'))
                or any(p['operation']>final['attempted'] for p in reads)
                or final['last_gap'] not in (None,'native_env_detail_bound_reached','native_env_result_unbounded_or_unsupported',
                    'native_env_observation_or_export_unconfirmed','foreign_native_env_callback_preserved',
                    'inherited_observer_disposed_without_coverage','native_env_context_or_callback_changed')
                or final['writer_authenticated'] or final['whole_check_verified']):raise ValueError('SGLANG_PLUGIN_ENV_FINAL_UNVERIFIED')
        if (final['active'] or final['owned_instance_callback_present'] or not final['current_process_generation']
                or final['journal_closed']):eligible=False;gaps.add('native_env_callback_or_finalization_unqualified')
        if any(final[k] for k in ('details_omitted','metadata_omitted','export_failures','in_flight')) or final['last_gap'] is not None:
            gaps.add('native_env_export_or_callback_coverage_incomplete')
    if not eligible:gaps.add('native_env_source_actor_transport_unqualified')
    if not reads:gaps.add('actual_native_plugin_getter_unobserved')
    for p in reads:
        p['eligible_native_input_read']=bool(eligible and p['source_qualified'] and p['actual_native_loader_caller_observed']
            and p['context']==c['expected_context'] and p['phase']=='RETURN' and _hash(p['environment_value_sha256']))
        p['matches_selected_environment']=p['environment_value_sha256']==selected_environment_sha256 if p['eligible_native_input_read'] else None
        if not p['eligible_native_input_read']:gaps.add('native_env_read_unqualified_or_raised')
    coverage_complete=bool(eligible and final is not None and not any(final[k] for k in ('details_omitted','metadata_omitted','export_failures','in_flight')) and final['last_gap'] is None)
    analysis={'schema':'guard-sglang-plugin-environment-review/1','reads':reads,'missing':sorted(gaps),'closed':closed,
        'coverage_complete':coverage_complete,'original_final_counters':deepcopy(final),
        'source_actor_role_is_not_worker_assignment':True,'whole_check_verified':False}
    observations={'supply_boot_sessions':{'value':[{'kind':'actual_native_plugin_environment','scope':c['scope'],'context':c['expected_context']}],'collected':True},
        'supply_boot_native_consumption':{'value':reads or None,'collected':bool(reads)},'supply_boot_missing':{'value':sorted(gaps),'collected':True},
        'supply_boot_violations':{'value':None,'collected':False},'supply_boot_complete':{'value':False,'collected':True},
        'supply_boot_normal_verified':{'value':None,'collected':False},'supply_boot_change':{'value':None,'collected':False},
        'supply_boot_change_applied':{'value':None,'collected':False},'supply_boot_record_authenticated':{'value':False,'collected':True}}
    return {'version':c['version'],'analysis_available':eligible,'analysis':analysis,'observations':observations,
        'original_sha256':{'config':config_sha256,'journal':journal_sha256,'envelope':envelope_sha256},'whole_check_verified':False}


class PluginEnvironmentOriginalExecutor(ConfigUseReplayExecutor):
    version='0.1.0+sglang-plugin-environment-originals'
    implementation='sglang-owned-plugin-environment-originals-v1'
    artifact_schema='guard-sglang-plugin-environment-artifacts/1'
    artifact_name='plugin-environment-originals.json';artifact_directory='plugin-environment-originals'
    reason_prefix='SGLANG_PLUGIN_ENV';persistence_gap='protected_plugin_environment_originals_not_persisted'
    def __init__(self,**inputs):
        required={n+s for n in PAIRS for s in ('_raw','_sha256')}|{'environment_ref','target_sha256','binding_sha256',
            'capture_attempt_sha256','selected_policy_sha256','normal_launch_plan_sha256','selected_environment_sha256'}
        if set(inputs)!=required:raise ValueError('SGLANG_PLUGIN_ENV_EXECUTOR_INPUT_UNVERIFIED')
        self.inputs=deepcopy(inputs)
    def _originals(self):return {n+'_raw':self.inputs[n+'_raw'] for n in PAIRS}
    def prepare(self,check,env,values):
        if (check.id!='SUP-10' or check.executor!=self.name or check.policy_params or env.engine.name!='sglang' or not env.hash_ok()
                or (env.model.id,env.model.revision)!=(startup_inputs.MODEL,startup_inputs.REVISION)
                or env.ref().model_dump(mode='json')!=self.inputs.get('environment_ref')):
            raise ValueError('SGLANG_PLUGIN_ENV_EXECUTOR_SELECTION_UNVERIFIED')
        result=replay_plugin_environment(**self.inputs)
        if result['version']!=env.engine.version:raise ValueError('SGLANG_PLUGIN_ENV_EXECUTOR_VERSION_UNVERIFIED')
        return result


def plugin_environment_original_factory(*,manifest_sha256,payloads=None,directory=None,**selection):
    from . import original_bundle
    if (payloads is None)==(directory is None):raise ValueError('SGLANG_PLUGIN_ENV_ORIGINAL_SOURCE_REQUIRED')
    restored=(original_bundle.restore_replay_original_payloads(payloads,kind='plugin_environment',manifest_sha256=manifest_sha256)
        if payloads is not None else original_bundle.read_replay_original_bundle(directory,kind='plugin_environment',manifest_sha256=manifest_sha256))
    inputs=dict(selection)
    for name in PAIRS:
        inputs[name+'_raw']=restored['originals'][name+'_raw'];inputs[name+'_sha256']=restored['original_sha256'][name+'_raw']
    return PluginEnvironmentOriginalExecutor(**inputs)
