"""Selected CLI source support receipt -> existing OBS02 partial EVD inputs."""
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json
from guard.models import canonical_json,sha256_hex
from . import startup_inputs,inventory,parser_support_probe as probe,process_analysis,armed_exit,supply

SOURCE_SHA256='004c92aab78fd5ef0e7b6bc88f134454aa6fd255b79144d705a4218ea57a3c4b'
LEGACY_SOURCE_SHA256='c1db8c7f5ee1bbbbba9c5717ae7e930b08a159b15e3079b1c37cfb9dfb733cc4'


def _probe_source(selected):
    if type(selected) is not str or selected not in (SOURCE_SHA256,LEGACY_SOURCE_SHA256):
        raise ValueError('SGLANG_PARSER_SUPPORT_SOURCE_CHANGED')
    path='parser_support_probe.py' if selected==SOURCE_SHA256 else 'assets/parser_support_probe_c1db8c7f5ee1.py.txt'
    raw=files(__package__).joinpath(path).read_bytes()
    if sha256_hex(raw)!=selected:raise ValueError('SGLANG_PARSER_SUPPORT_SOURCE_CHANGED')
    return raw


def prepare_parser_support_input(preparation,case):
    if (type(preparation) is not dict or preparation.get('schema')!='guard-sglang-startup-trial-inputs/1'
            or type(case) is not str or case not in ('normal_start','configuration_parse_rejection')):
        raise ValueError('SGLANG_PARSER_SUPPORT_INPUT_UNVERIFIED')
    try:
        release=startup_inputs.source_candidates(preparation['version'])
        source=release['sources']['sglang/srt/server_args.py']
        selected=preparation['normal_arguments_sha256'] if case=='normal_start' else preparation['configuration_rejection_arguments_sha256']
        if (preparation['model']!=startup_inputs.MODEL or preparation['model_revision']!=startup_inputs.REVISION
                or preparation['source_catalog_sha256']!=startup_inputs.CATALOG_SHA256
                or preparation['source_commit_claim']!=release['source_commit'] or preparation['required_installed_sources']!=release['sources']
                or any(not probe._hash(preparation[k]) for k in startup_inputs.BINDINGS) or not probe._hash(selected)):
            raise ValueError
        size,digest=inventory.PLUGIN_SOURCES['sglang/srt/plugins/__init__.py']
        return {'schema':'guard-sglang-actual-cli-support-input/1','version':preparation['version'],'case':case,
            'preparation_sha256':sha256_hex(canonical_json(preparation)),'source_commit':release['source_commit'],
            'expected_arguments_sha256':selected,'sources':{probe.SERVER:{'size':source['bytes'],'sha256':source['sha256']},
                probe.PLUGINS:{'size':size,'sha256':digest}}}
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_PARSER_SUPPORT_INPUT_UNVERIFIED') from None


def parser_support_contract(preparation,case,*,probe_source_sha256=None):
    config=prepare_parser_support_input(preparation,case)
    selected=SOURCE_SHA256 if probe_source_sha256 is None else probe_source_sha256
    raw=_probe_source(selected)
    return {'schema':'guard-sglang-actual-cli-support-recipe/1','source':raw,'source_sha256':selected,
        'config':config,'config_sha256':sha256_hex(canonical_json(config)),
        'entry':'ParserSupportProbe','delegate_method':'shared_delegate','record_limit_bytes':1024**2,
        'loader_base_source':supply.lifecycle_base(),'loader_base_sha256':supply.BASE_SHA256,
        'project':partial(project_parser_support,preparation=deepcopy(preparation),case=case),
        'requires':['Load byte-pinned loader_base_source as a NEW _guard_sglang_* private module; use its code_digest for this probe; do not alter any imported common/vLLM module',
            'shared_delegate(private_loader_base) supplies CheckedLoader/code_digest ABI; append to SharedFinder bases AFTER old private finder count/removal, BEFORE vendor imports; install no second finder',
            'Main protected on_record(raw_line) writer archives unchanged originals; no unsealed common reader relaxation',
            'Optional protected Main on_snapshot(value) executes at actual registration return BEFORE parse_args in same actor',
            'Selected configuration trials require Main on_prepare_return(metadata) guard to abort unexpected successful preparation BEFORE run_server; no return value is passed to it',
            'Main owns selected phase hold/release/abort, actual actor/transport/source verification and final same-cause/cleanup policy'],
        'engine_imported':False,'new_plugin_or_parser_invocation':False,'execution_authorized':False,'whole_check_verified':False}


def _integer(v,low=0):return type(v) is int and low<=v<2**63


def _plugin_reference(value):
    return value is None or (type(value) is dict and set(value)=={'operation','phase','source_qualified','plugins_loaded_before','plugins_loaded_after'}
        and _integer(value['operation'],1) and type(value['phase']) is str and value['phase'] in ('RETURN','RAISE')
        and type(value['source_qualified']) is bool
        and all(value[k] is None or type(value[k]) is bool for k in ('plugins_loaded_before','plugins_loaded_after')))


def _rows(raw,config):
    if type(raw) is not bytes or not 0<len(raw)<=1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_PARSER_SUPPORT_RAW_UNVERIFIED')
    rows=[];previous='0'*64;stamp=-1;closed=False;opened={};plugin_opened={};seen=set()
    pairs=[];registrations=[];plugins=[];modules=set();installed=set();gaps=set();aborted=set()
    for index,line in enumerate(raw.splitlines(keepends=True)):
        if index>=256 or len(line)>16384:raise ValueError('SGLANG_PARSER_SUPPORT_RECORD_BOUND')
        def unique(pairs):
            value=dict(pairs)
            if len(value)!=len(pairs):raise ValueError
            return value
        try:r=json.loads(line,object_pairs_hook=unique)
        except (ValueError,TypeError):raise ValueError('SGLANG_PARSER_SUPPORT_JSON_UNVERIFIED') from None
        if (type(r) is not dict or set(r)!={'seq','event','payload','monotonic_ns','previous_sha256'} or closed
                or type(r['seq']) is not int or r['seq']!=index or r['previous_sha256']!=previous
                or not _integer(r['monotonic_ns']) or r['monotonic_ns']<stamp or probe.canonical(r)+b'\n'!=line
                or type(r['event']) is not str or type(r['payload']) is not dict):raise ValueError('SGLANG_PARSER_SUPPORT_ROW_UNVERIFIED')
        previous=sha256_hex(line);stamp=r['monotonic_ns'];p=r['payload'];event=r['event']
        if index==0:
            if (event!='START' or set(p)!={'schema','input_sha256','context','producer_authenticated','whole_scope_complete'}
                    or p['schema']!=probe.SCHEMA or p['input_sha256']!=sha256_hex(canonical_json(config))
                    or not probe._context(p['context']) or p['producer_authenticated'] is not False or p['whole_scope_complete'] is not False):
                raise ValueError('SGLANG_PARSER_SUPPORT_START_UNVERIFIED')
        elif event=='MODULE':
            if (set(p)!= {'module','verified','source_sha256','code_sha256'} and set(p)!={'module','verified'}
                    or type(p.get('module')) is not str or p['module'] not in config['sources'] or type(p.get('verified')) is not bool
                    or p['verified'] and (set(p)!={'module','verified','source_sha256','code_sha256'}
                        or p.get('source_sha256')!=config['sources'][p['module']]['sha256'] or not probe._hash(p.get('code_sha256')))
                    or not p['verified'] and set(p)!={'module','verified'}):
                raise ValueError('SGLANG_PARSER_SUPPORT_MODULE_UNVERIFIED')
            if p['verified']:modules.add(p['module'])
            else:modules.discard(p['module']);gaps.add('cli_module_source_unverified')
        elif event=='INSTALL':
            if set(p)!={'module','installed'} or type(p['module']) is not str or p['module'] not in config['sources'] or type(p['installed']) is not bool:
                raise ValueError('SGLANG_PARSER_SUPPORT_INSTALL_UNVERIFIED')
            if p['installed']:installed.add(p['module'])
            else:installed.discard(p['module']);gaps.add('cli_observer_installation_unverified')
        elif event=='PREPARE':
            keys={'operation','source_qualified','arguments_sha256','arguments_match_selected_input','thread_id','phase',
                'exception_kind','system_exit_code','exception_origin','latest_plugin_operation'}
            if (set(p)!=keys or not _integer(p['operation'],1) or not _integer(p['thread_id'],1)
                    or type(p['source_qualified']) is not bool or type(p['arguments_match_selected_input']) is not bool
                    or p['arguments_sha256'] is not None and not probe._hash(p['arguments_sha256'])
                    or p['arguments_match_selected_input']!=(p['arguments_sha256']==config['expected_arguments_sha256'])
                    or type(p['phase']) is not str or p['phase'] not in ('CALL','RETURN','RAISE')
                    or p['exception_kind'] not in (None,'SystemExit','other')
                    or not _plugin_reference(p['latest_plugin_operation'])
                    or p['system_exit_code'] is not None and (not _integer(p['system_exit_code']) or p['system_exit_code']>255)
                    or p['exception_origin'] not in (None,'native_prepare_call','protected_control_callback')):
                raise ValueError('SGLANG_PARSER_SUPPORT_PREPARE_UNVERIFIED')
            if p['phase']=='CALL':
                if p['operation'] in seen or any(p[k] is not None for k in ('exception_kind','system_exit_code','exception_origin')):raise ValueError('SGLANG_PARSER_SUPPORT_PAIR_UNVERIFIED')
                seen.add(p['operation'])
                opened[p['operation']]={'payload':deepcopy(p),'started_ns':stamp,'call_seq':index,
                    'source_bound':p['source_qualified'] and probe.SERVER in modules and probe.SERVER in installed}
            else:
                call=opened.pop(p['operation'],None)
                if call is None or any(p[k]!=call['payload'][k] for k in keys-{'phase','exception_kind','system_exit_code','exception_origin'}):raise ValueError('SGLANG_PARSER_SUPPORT_PAIR_UNVERIFIED')
                if p['phase']=='RETURN' and any(p[k] is not None for k in ('exception_kind','system_exit_code','exception_origin')):raise ValueError('SGLANG_PARSER_SUPPORT_PAIR_UNVERIFIED')
                if p['phase']=='RAISE' and (p['exception_kind'] is None or p['exception_origin'] is None
                        or p['exception_origin']=='protected_control_callback' and p['operation'] not in aborted
                        or p['exception_kind']!='SystemExit' and p['system_exit_code'] is not None):raise ValueError('SGLANG_PARSER_SUPPORT_PAIR_UNVERIFIED')
                pairs.append({**deepcopy(p),'started_ns':call['started_ns'],'finished_ns':stamp,'call_seq':call['call_seq'],'return_seq':index,
                    'source_pair_verified':bool(call['source_bound'] and p['source_qualified'] and probe.SERVER in modules)})
        elif event=='REGISTRATION':
            if (set(p)!={'parent_prepare_operation','source_qualified','parser_reference','thread_id','snapshot',
                    'arguments_sha256','arguments_match_selected_input'}
                    or p['parent_prepare_operation'] is not None and not _integer(p['parent_prepare_operation'],1)
                    or type(p['source_qualified']) is not bool or not probe._hash(p['parser_reference']) or not _integer(p['thread_id'],1)
                    or type(p['arguments_match_selected_input']) is not bool or p['arguments_sha256'] is not None and not probe._hash(p['arguments_sha256'])
                    or p['arguments_match_selected_input']!=(p['arguments_sha256']==config['expected_arguments_sha256'])):
                raise ValueError('SGLANG_PARSER_SUPPORT_REGISTRATION_UNVERIFIED')
            s=p['snapshot'];fields={'parser_is_stdlib','option_count','option_names_sha256','allow_abbrev','rejection_option_conflict','positional_action_count','bounded_complete'}
            if (type(s) is not dict or set(s)!=fields or any(type(s[k]) is not bool for k in ('parser_is_stdlib','bounded_complete'))
                    or s['option_count'] is not None and not _integer(s['option_count'])
                    or s['option_names_sha256'] is not None and not probe._hash(s['option_names_sha256'])
                    or any(s[k] is not None and type(s[k]) is not bool for k in ('allow_abbrev','rejection_option_conflict'))
                    or s['positional_action_count'] is not None and not _integer(s['positional_action_count'])
                    or s['bounded_complete'] and (not s['parser_is_stdlib'] or not _integer(s['option_count'],1) or s['option_count']>4096
                        or not probe._hash(s['option_names_sha256']) or any(type(s[k]) is not bool for k in ('allow_abbrev','rejection_option_conflict'))
                        or not _integer(s['positional_action_count']))):raise ValueError('SGLANG_PARSER_SUPPORT_SNAPSHOT_UNVERIFIED')
            call=opened.get(p['parent_prepare_operation'])
            if call and (p['arguments_sha256']!=call['payload']['arguments_sha256']
                    or p['arguments_match_selected_input']!=call['payload']['arguments_match_selected_input']):
                raise ValueError('SGLANG_PARSER_SUPPORT_REGISTRATION_ARGUMENTS_UNVERIFIED')
            registrations.append({**deepcopy(p),'event_ns':stamp,'event_seq':index,'same_source_prepare_active':bool(
                call and call['source_bound'] and p['source_qualified'] and call['payload']['thread_id']==p['thread_id'])})
        elif event=='PLUGIN':
            keys={'operation','point','source_qualified','phase','thread_id','parent_plugin_operation','group','plugins_loaded_before',
                'plugins_loaded_after','selected_total','selected_entries','selected_details_omitted'}
            if (set(p)!=keys or not _integer(p['operation'],1) or not _integer(p['thread_id'],1) or type(p['point']) is not str or p['point'] not in ('load_plugins','load_plugins_by_group')
                    or type(p['source_qualified']) is not bool or type(p['phase']) is not str or p['phase'] not in ('CALL','RETURN','RAISE')
                    or p['parent_plugin_operation'] is not None and not _integer(p['parent_plugin_operation'],1)
                    or p['group'] not in (None,'sglang.srt.plugins','sglang.srt.platforms')
                    or any(p[k] is not None and type(p[k]) is not bool for k in ('plugins_loaded_before','plugins_loaded_after'))
                    or type(p['selected_entries']) is not list or len(p['selected_entries'])>32
                    or p['selected_total'] is None and (p['selected_entries'] or p['selected_details_omitted'] is not None)
                    or p['selected_total'] is not None and (not _integer(p['selected_total']) or type(p['selected_details_omitted']) is not int
                        or p['selected_details_omitted']!=p['selected_total']-len(p['selected_entries']) or p['selected_details_omitted']<0)
                    or any(type(e) is not dict or set(e)!={'name_sha256','distribution_sha256'} or not probe._hash(e['name_sha256'])
                        or e['distribution_sha256'] is not None and not probe._hash(e['distribution_sha256']) for e in p['selected_entries'])):
                raise ValueError('SGLANG_PARSER_SUPPORT_PLUGIN_UNVERIFIED')
            if p['phase']=='CALL':
                if (p['operation'] in seen or p['selected_total'] is not None or p['selected_details_omitted'] is not None
                        or p['selected_entries'] or p['plugins_loaded_after'] is not None):raise ValueError('SGLANG_PARSER_SUPPORT_PLUGIN_PAIR_UNVERIFIED')
                parent=plugin_opened.get(p['parent_plugin_operation'])
                if p['parent_plugin_operation'] is not None and (parent is None or parent['payload']['point']!='load_plugins'
                        or parent['payload']['thread_id']!=p['thread_id']):raise ValueError('SGLANG_PARSER_SUPPORT_PLUGIN_PARENT_UNVERIFIED')
                seen.add(p['operation']);plugin_opened[p['operation']]={'payload':deepcopy(p),'event_ns':stamp,
                    'qualified':p['source_qualified'] and probe.PLUGINS in modules and probe.PLUGINS in installed}
            else:
                start=plugin_opened.pop(p['operation'],None)
                if (start is None or any(p[k]!=start['payload'][k] for k in keys-{
                        'phase','source_qualified','plugins_loaded_after','selected_total','selected_entries','selected_details_omitted'})):
                    raise ValueError('SGLANG_PARSER_SUPPORT_PLUGIN_PAIR_UNVERIFIED')
                plugins.append({**deepcopy(p),'event_ns':stamp,'started_ns':start['event_ns'],
                    'source_pair_verified':bool(start['qualified'] and p['source_qualified'] and probe.PLUGINS in modules)})
        elif event=='CONTROL_ABORT':
            if (set(p)!={'parent_prepare_operation'} or not _integer(p['parent_prepare_operation'],1)
                    or p['parent_prepare_operation'] not in opened):raise ValueError('SGLANG_PARSER_SUPPORT_CONTROL_UNVERIFIED')
            aborted.add(p['parent_prepare_operation'])
            gaps.add('cli_main_control_callback_aborted')
        elif event=='POST_PREPARE_CONTROL_ABORT':
            if (set(p)!={'parent_prepare_operation'} or not _integer(p['parent_prepare_operation'],1)
                    or not any(call['operation']==p['parent_prepare_operation'] and call['phase']=='RETURN' for call in pairs)):
                raise ValueError('SGLANG_PARSER_SUPPORT_POST_CONTROL_UNVERIFIED')
            gaps.add('cli_main_postprepare_return_guard_aborted')
        elif event=='OBSERVATION_GAP':
            if set(p)!={'point'} or type(p['point']) is not str or p['point'] not in ('ServerArgs.add_cli_args','load_plugins','load_plugins_by_group'):
                raise ValueError('SGLANG_PARSER_SUPPORT_DIAGNOSTIC_UNVERIFIED')
            gaps.add('cli_observation_gap')
        elif event=='END':
            if (set(p)!={'reason','callback_errors','process_exit_verified','cleanup_verified'} or type(p['reason']) is not str
                    or p['reason'] not in ('PROCESS_EXIT','SEALED','BOUND_REACHED') or not _integer(p['callback_errors'])
                    or p['process_exit_verified'] is not False or p['cleanup_verified'] is not False):raise ValueError('SGLANG_PARSER_SUPPORT_END_UNVERIFIED')
            closed=True
            if p['reason']=='BOUND_REACHED':gaps.add('cli_recording_bound_reached')
            if p['callback_errors']:gaps.add('cli_record_callback_failed')
        else:raise ValueError('SGLANG_PARSER_SUPPORT_EVENT_UNSUPPORTED')
        rows.append(r)
    if not closed:gaps.add('cli_recording_end_unobserved')
    if opened:gaps.add('cli_prepare_end_unobserved')
    if plugin_opened:gaps.add('cli_plugin_call_end_unobserved')
    return rows,pairs,registrations,plugins,gaps


def _collect_support(envelope,*,preparation,case,exit_bundle=None):
    recipe=parser_support_contract(preparation,case);config=recipe['config']
    keys={'source_before_sha256','source_after_sha256','config_sha256','binding_before_sha256','binding_after_sha256',
        'actor_before','actor_after','records_raw','data_origin','transport_report'}
    if (type(envelope) is not dict or set(envelope)!=keys
            or envelope['source_before_sha256']!=envelope['source_after_sha256']
            or envelope['config_sha256']!=recipe['config_sha256'] or type(envelope['data_origin']) is not str
            or envelope['data_origin'] not in ('EXAMPLE','FIELD_CANDIDATE')):raise ValueError('SGLANG_PARSER_SUPPORT_ENVELOPE_UNVERIFIED')
    _probe_source(envelope['source_before_sha256'])
    rows,pairs,registrations,plugins,gaps=_rows(envelope['records_raw'],config);context=rows[0]['payload']['context']
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):raise ValueError('SGLANG_PARSER_SUPPORT_TRANSPORT_UNVERIFIED')
    if any(envelope[k]!=preparation['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):gaps.add('cli_target_binding_unverified')
    if not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:gaps.add('cli_transport_or_cleanup_unverified')
    before=envelope['actor_before'];after=envelope['actor_after'];historical=None
    if (not process_analysis._metadata(before) or before['source_process_context']!=context
            or before['process_state'] in ('Z','X','x')):raise ValueError('SGLANG_PARSER_SUPPORT_ACTOR_UNVERIFIED')
    first_phase=min((row['monotonic_ns'] for row in rows if row['event'] in ('PLUGIN','PREPARE')),default=None)
    if first_phase is not None and before['observed_finished_ns']>first_phase:gaps.add('cli_actor_before_phase_window_unverified')
    if after is not None:
        if not process_analysis._metadata(after) or any(after[k]!=before[k] for k in ('context','source_process_context','namespace_pid_chain',
                'executable_link_sha256','executable_device','executable_inode','network_namespace')):raise ValueError('SGLANG_PARSER_SUPPORT_ACTOR_UNVERIFIED')
        if after['observed_started_ns']<rows[-1]['monotonic_ns']:gaps.add('cli_actor_after_phase_window_unverified')
        if after['process_state'] in ('Z','X','x') and exit_bundle is None:gaps.add('cli_actor_after_not_running_without_exit_receipt')
    elif exit_bundle is None:gaps.add('cli_actor_after_or_historical_exit_unverified')
    if exit_bundle is not None:
        if type(exit_bundle) is not dict:raise ValueError('SGLANG_PARSER_SUPPORT_EXIT_UNVERIFIED')
        if set(exit_bundle)=={'envelope','config','receipt'}:
            historical=armed_exit.project_armed_exit(exit_bundle['envelope'],config=exit_bundle['config'],receipt=exit_bundle['receipt'])
            w=exit_bundle['config']['watch']; version=exit_bundle['receipt']['version']
            interval=historical['facts']['exit_between_monotonic_ns']
            observed=historical['facts']['actual_OS_exit_interval_observed']
        elif set(exit_bundle)=={'envelope','config'}:
            # A parent CLI can fail before a scheduler/termination journal
            # exists. Use the original independent read-only process watcher;
            # never fabricate a worker or termination START to read this exit.
            w=exit_bundle['config']
            if type(w) is not dict:raise ValueError('SGLANG_PARSER_SUPPORT_EXIT_UNVERIFIED')
            version=w.get('version')
            historical=process_analysis.process_watch_contract(w)['project'](exit_bundle['envelope'])
            if any(before[k]!=v for k,v in w['expected'].items()):
                raise ValueError('SGLANG_PARSER_SUPPORT_EXIT_UNVERIFIED')
            interval=historical['packet']['exit_between_monotonic_ns']
            observed=historical['pidfd_exit_interval_observed']
        else:raise ValueError('SGLANG_PARSER_SUPPORT_EXIT_UNVERIFIED')
        if (any(w[k]!=preparation[k] for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256'))
                or w['expected']['source_process_context']!=context or version!=config['version']):
            raise ValueError('SGLANG_PARSER_SUPPORT_EXIT_UNVERIFIED')
        if not observed:gaps.add('cli_independent_exit_unverified')
        if interval and rows[-1]['monotonic_ns']>interval[1]:gaps.add('cli_record_after_independent_exit_upper')
    return config,rows,pairs,registrations,plugins,gaps,historical


def project_parser_support(envelope,*,preparation,case,exit_bundle=None):
    config,rows,pairs,registrations,plugins,gaps,historical=_collect_support(
        envelope,preparation=preparation,case=case,exit_bundle=exit_bundle)
    matched=[]
    for call in pairs:
        registered=[r for r in registrations if r['parent_prepare_operation']==call['operation'] and r['same_source_prepare_active']
            and r['snapshot']['bounded_complete'] and r['snapshot']['rejection_option_conflict'] is False and r['snapshot']['positional_action_count']==0]
        plugin_id=(call['latest_plugin_operation'] or {}).get('operation') if type(call['latest_plugin_operation']) is dict else None
        prior=[p for p in plugins if p['operation']==plugin_id and p['point']=='load_plugins' and p['phase']=='RETURN'
            and p['source_pair_verified'] and p['event_ns']<=call['started_ns']]
        support=bool(call['source_pair_verified'] and call['arguments_match_selected_input'] and len(registered)==1 and len(prior)==1)
        rejected=bool(support and case=='configuration_parse_rejection' and call['phase']=='RAISE'
            and call['exception_kind']=='SystemExit' and call['system_exit_code']==2 and call['exception_origin']=='native_prepare_call')
        matched.append({'prepare':call,'registrations':registered,'prior_actual_plugin_calls':prior,
            'selected_actual_parser_support_observed':support,'native_configuration_rejection_observed':rejected})
    if not any(x['selected_actual_parser_support_observed'] for x in matched):gaps.add('cli_same_actor_active_parser_and_plugin_support_unobserved')
    missing=sorted(gaps|{'independent_protected_same_cause_error_original','actual_worker_and_cleanup_component_state_where_claimed',
        'original_OBS02_component_policy_and_Guard_result_consumer'})
    facts={'input_support':matched,'actual_plugin_calls':plugins,'registrations':registrations,'independent_exit':historical,
        'kernel_exit_is_not_cleanup':True,'worker_failure_inferred_from_parent_CLI_rejection':False}
    return {'schema':'guard-sglang-actual-cli-support-review/1','version':config['version'],'case':case,'data_origin':envelope['data_origin'],
        'original_sha256':sha256_hex(envelope['records_raw']),'collection_usable':not gaps,'collection_gaps':sorted(gaps),
        'facts':facts,'missing':missing,'observations':{'activation_steps':{'value':[{'component':'actual_source_cli_support','observations':facts}],
            'collected':True},'activation_missing':{'value':missing,'collected':True},'activation_violations':{'value':None,'collected':False},
            'activation_scope_complete':{'value':False,'collected':True}},'producer_authenticated':False,'whole_check_verified':False}


def project_plugin_actor_support(envelope,*,preparation,exit_bundle=None):
    """Natural plugin calls from a current actor, not a CLI-readiness claim.

    Spawned workers do not normally call prepare_server_args. Reuse exactly
    the same source/record/actor/clock/target/transport gates; no CLI-supported
    flag or worker role is invented. Every real source/installation/recording
    gap remains. Main separately supplies actual scheduler role evidence.
    """
    config,rows,pairs,registrations,plugins,gaps,historical=_collect_support(
        envelope,preparation=preparation,case='normal_start',exit_bundle=exit_bundle)
    return {'schema':'guard-sglang-plugin-actor-collection/1','version':config['version'],
        'data_origin':envelope['data_origin'],'original_sha256':sha256_hex(envelope['records_raw']),
        'collection_usable':not gaps,'collection_gaps':sorted(gaps),
        'facts':{'context':deepcopy(rows[0]['payload']['context']),'actual_plugin_calls':plugins,
            'recorded_prepare_calls':pairs,'registrations':registrations,'independent_exit':historical,
            'CLI_support_required_or_verified':False,'source_worker_role_verified':False},
        'missing':sorted(gaps|{'independent_worker_role_and_original_SUP10_policy'}),
        'producer_authenticated':False,'whole_check_verified':False}
