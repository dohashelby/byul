"""Exact invocation ancestry joined to existing independent original consumers.

An ancestry observation is distinct from an error/stop cause, a successful
primary log write, actual resource release and whole OBS02 qualification.
"""
import base64
from copy import deepcopy
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from . import initialization,termination,startup_exit,armed_exit
from . import termination_ancestry_observation as raw
from .collection import _context,_integer

SCOPE=('environment_sha256','target_sha256','binding_sha256','attempt_sha256')


def termination_ancestry_contract(startup_receipt,termination_receipt,*,expected_context,**scope):
    initialization.validate_initialization_receipt(startup_receipt)
    termination.validate_termination_receipt(termination_receipt)
    if (startup_receipt['schema']!=initialization.CAUSE_SCHEMA
            or startup_receipt['version']!=termination_receipt['version'] or set(scope)!=set(SCOPE)
            or not _context(expected_context)
            or any(type(v) is not str or len(v)!=64 or any(c not in '0123456789abcdef' for c in v) for v in scope.values())):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_SCOPE_UNVERIFIED')
    config={'schema':'guard-sglang-termination-ancestry-input/1','version':startup_receipt['version'],**scope,
        'expected_context':deepcopy(expected_context),
        'startup_receipt_sha256':sha256_hex(canonical_json(startup_receipt)),
        'termination_receipt_sha256':sha256_hex(canonical_json(termination_receipt))}
    source=files(__package__).joinpath('termination_ancestry_observation.py').read_bytes()
    return {'schema':'guard-sglang-termination-ancestry-contract/1','config':config,
        'input_sha256':sha256_hex(canonical_json(config)),'source':source,'source_sha256':sha256_hex(source),
        'entry':'attach_termination_ancestry','existing_dependency_sha256':{'cause':raw.CAUSE_SOURCE,
            'termination':raw.TERM_SOURCE,'base':raw.BASE_SOURCE},'max_records':raw.MAX_RECORDS,
        'max_record_bytes':raw.MAX_BYTES,'protected_callback_and_final_status_required':True,
        'additional_reads':'Existing exact base _context procfs metadata at each selected termination event, bounded to 16 records. No device query or synchronization.',
        'whole_check_verified':False}


def review_termination_ancestry(bundle,*,worker_bundle,termination_bundle):
    if type(bundle) is not dict or set(bundle)!={'config','envelope'}:
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_BUNDLE_UNVERIFIED')
    c,e=bundle['config'],bundle['envelope']
    if type(c) is not dict or any(k not in c for k in SCOPE):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_SCOPE_UNVERIFIED')
    recipe=termination_ancestry_contract(worker_bundle['receipt'],termination_bundle['receipt'],
        expected_context=c.get('expected_context'),**{k:c[k] for k in SCOPE})
    if c!=recipe['config']:raise ValueError('SGLANG_TERMINATION_ANCESTRY_SCOPE_UNVERIFIED')
    for item in (worker_bundle,termination_bundle):
        if (item['receipt']['version']!=c['version']
                or any(item['config']['watch'].get(k)!=c[k] for k in SCOPE)):
            raise ValueError('SGLANG_TERMINATION_ANCESTRY_SCOPE_UNVERIFIED')
    env_keys={'source_before_sha256','source_after_sha256','input_sha256','binding_before_sha256',
        'binding_after_sha256','records_raw','observer_status','transport_report','data_origin'}
    if (type(e) is not dict or set(e)!=env_keys or e['input_sha256']!=recipe['input_sha256']
            or any(e[k]!=recipe['source_sha256'] for k in ('source_before_sha256','source_after_sha256'))
            or type(e['records_raw']) is not bytes or len(e['records_raw'])>raw.MAX_RECORDS*raw.MAX_BYTES
            or e['data_origin']!=worker_bundle['envelope']['data_origin']
            or e['data_origin']!=termination_bundle['envelope']['data_origin']):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_ENVELOPE_UNVERIFIED')
    startup=startup_exit.project_startup_exit(worker_bundle['envelope'],config=worker_bundle['config'],receipt=worker_bundle['receipt'])
    stopped=armed_exit.project_armed_exit(termination_bundle['envelope'],config=termination_bundle['config'],receipt=termination_bundle['receipt'])
    ws=startup['facts']['historical_recording_summary'];ts=stopped['facts']['historical_summary']
    context=worker_bundle['config']['watch']['expected']['source_process_context']
    if c['expected_context']!=context:raise ValueError('SGLANG_TERMINATION_ANCESTRY_CONTEXT_UNVERIFIED')
    physical=worker_bundle['config']['watch']['expected']==termination_bundle['config']['watch']['expected']
    gaps=set();report=e['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or type(report['capture_complete']) is not bool or type(report['collection_gap']) is not bool
            or type(report['cleanup_errors']) is not list):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_TRANSPORT_UNVERIFIED')
    usable=bool(physical and startup['collection_usable'] and stopped['collection_usable']
        and report['capture_complete'] and not report['collection_gap'] and not report['cleanup_errors']
        and all(e[k]==c['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')))
    startup_exit_view=startup['facts']['independent_exit_view']
    left=(startup_exit_view['packet'].get('exit_between_monotonic_ns')
        if startup_exit_view is not None and startup_exit_view['pidfd_exit_interval_observed'] else None)
    right=stopped['facts']['exit_between_monotonic_ns']
    if left is None or right is None or max(left[0],right[0])>min(left[1],right[1]):
        gaps.add('ancestry_independent_same_process_exit_intervals_unverified');usable=False
    if not usable:gaps.add('ancestry_independent_original_or_transport_unqualified')
    term_rows=[];startup_rows=[]
    if ws is not None:
        original=base64.b64decode(worker_bundle['envelope']['packet']['recording_base64'],validate=True)
        startup_rows=[strict_json(line,limit=65536) for line in original.splitlines()]
    if ts is not None:
        original=base64.b64decode(termination_bundle['envelope']['packet']['recording_base64'],validate=True)
        term_rows=[strict_json(line,limit=16384) for line in original.splitlines()]
    status=e['observer_status']
    keys={'active','attempted_records','returned_records','last_gap','detail_bound_reached',
        'current_process_generation','owned_instance_callback_present','writer_authenticated','whole_check_verified'}
    if (type(status) is not dict or set(status)!=keys
            or any(type(status[k]) is not bool for k in ('active','detail_bound_reached','current_process_generation',
                'owned_instance_callback_present','writer_authenticated','whole_check_verified'))
            or any(not _integer(status[k]) or status[k]>raw.MAX_RECORDS for k in ('attempted_records','returned_records'))
            or status['returned_records']>status['attempted_records']
            or status['last_gap'] not in (None,'ancestry_detail_bound_reached','ancestry_observation_or_export_unconfirmed',
                'foreign_termination_callback_preserved') or status['writer_authenticated'] or status['whole_check_verified']):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_STATUS_UNVERIFIED')
    lines=e['records_raw'].splitlines(keepends=True)
    if len(lines)>raw.MAX_RECORDS:raise ValueError('SGLANG_TERMINATION_ANCESTRY_RECORD_BOUND')
    if (status['active'] or status['owned_instance_callback_present'] or not status['current_process_generation']
            or status['attempted_records']!=status['returned_records'] or status['returned_records']!=len(lines)
            or status['detail_bound_reached'] or status['last_gap'] is not None):
        gaps.add('ancestry_export_or_finalization_incomplete')
    if (status['active'] or status['owned_instance_callback_present'] or not status['current_process_generation']
            or status['last_gap']=='foreign_termination_callback_preserved'):usable=False
    rows=[];seen=set();sequences=[]
    fields={'schema','sequence','pid','thread_id','startup_session','termination_session','context',
        'termination_payload_sha256','termination_operation','termination_phase','observed_started_ns','observed_finished_ns',
        'source_process_operation','source_native_frame_hmac_sha256','actual_same_native_invocation_on_stack_observed',
        'cause_source_sha256','termination_source_sha256','actual_error_or_stop_cause_verified',
        'resource_reclamation_verified','writer_authenticated','whole_check_verified'}
    for index,line in enumerate(lines):
        p=strict_json(line,limit=raw.MAX_BYTES)
        if (type(p) is not dict or set(p)!=fields or raw.canonical(p)+b'\n'!=line
                or p['schema']!='guard-sglang-termination-ancestry-observation/1'
                or not raw.integer(p['sequence']) or p['sequence']>status['attempted_records']
                or sequences and p['sequence']<=sequences[-1]
                or not raw.integer(p['pid']) or not raw.integer(p['thread_id'])
                or not raw.integer(p['termination_operation']) or type(p['termination_phase']) is not str
                or p['termination_phase'] not in ('CALL','RETURN','RAISE')
                or any(not _integer(p[k]) for k in ('observed_started_ns','observed_finished_ns'))
                or p['observed_started_ns']>p['observed_finished_ns']
                or p['startup_session']!=worker_bundle['receipt']['session']
                or p['termination_session']!=termination_bundle['receipt']['session']
                or p['cause_source_sha256']!=raw.CAUSE_SOURCE or p['termination_source_sha256']!=raw.TERM_SOURCE
                or type(p['termination_payload_sha256']) is not str or len(p['termination_payload_sha256'])!=64
                or any(c not in '0123456789abcdef' for c in p['termination_payload_sha256'])
                or type(p['actual_same_native_invocation_on_stack_observed']) is not bool
                or p['context'] is not None and (not _context(p['context']) or p['context']['pid']!=p['pid'])
                or any(p[k] is not False for k in ('actual_error_or_stop_cause_verified','resource_reclamation_verified',
                    'writer_authenticated','whole_check_verified'))):
            raise ValueError('SGLANG_TERMINATION_ANCESTRY_RECORD_UNVERIFIED')
        sequences.append(p['sequence'])
        observed=p['actual_same_native_invocation_on_stack_observed']
        h=p['source_native_frame_hmac_sha256']
        if (observed and (not raw.integer(p['source_process_operation']) or type(h) is not str
                or len(h)!=64 or any(c not in '0123456789abcdef' for c in h) or p['context'] is None)
                or not observed and (p['source_process_operation'] is not None or h is not None)):
            raise ValueError('SGLANG_TERMINATION_ANCESTRY_RECORD_UNVERIFIED')
        identity=(p['termination_operation'],p['termination_phase'])
        if identity in seen:raise ValueError('SGLANG_TERMINATION_ANCESTRY_DUPLICATE')
        seen.add(identity)
        matches=[r for r in term_rows if r['event']=='TERM_CALL' and r['payload']['operation']==identity[0]
            and r['payload']['phase']==identity[1] and raw.sha(raw.canonical(r['payload']))==p['termination_payload_sha256']
            and r['payload']['thread_id']==p['thread_id'] and r['payload']['point']=='Scheduler.release_host_resources'
            and r['payload']['source_verified'] and r['payload']['owner_class_qualified']
            and r['monotonic_ns']<=p['observed_started_ns']]
        roles=[] if ws is None else [v for v in ws['process_contexts'] if v['operation']==p['source_process_operation']
            and v['source_verified'] and v['source_module'] in ws['source_modules_observed']
            and v['tp_rank'] is not None and v['pp_rank'] is not None
            and ws['observer_installations'].get(v['source_module']) is True]
        ends=[] if ws is None else [v for v in ws.get('startup_process_ends',[]) if v['process_operation']==p['source_process_operation']]
        starts=[v for v in startup_rows if v['event']=='SG_INIT_PROCESS' and v['payload']['operation']==p['source_process_operation']]
        qualified=bool(usable and observed and p['context']==context and len(matches)==1 and len(roles)==1
            and len(starts)==1 and starts[0]['monotonic_ns']<=matches[0]['monotonic_ns']
            and (not ends or len(ends)==1 and ends[0]['source_pair_verified']
                and p['observed_finished_ns']<=ends[0]['event_ns']))
        # A startup journal may be sealed before this late stop. The actual
        # current-stack source fact needs the original entry prefix, not a
        # fabricated future END. Preserve the missing end as its own gap.
        if not ends:gaps.add('ancestry_source_process_end_unobserved')
        if not qualified:gaps.add('ancestry_source_invocation_correspondence_unqualified')
        rows.append({'record_sha256':sha256_hex(line),**deepcopy(p),
            'qualified_same_source_invocation_correspondence':qualified,
            'matching_termination_row_sequences':[v['seq'] for v in matches],
            'source_process_end_observed':len(ends)==1,
            'current_stack_prefix_fact_is_not_source_function_exit':True})
    if not rows:gaps.add('ancestry_record_unobserved')
    if sequences!=list(range(1,status['attempted_records']+1)):gaps.add('ancestry_export_sequence_incomplete')
    return {'schema':'guard-sglang-termination-ancestry-review/1','version':c['version'],**{k:c[k] for k in SCOPE},
        'data_origin':e['data_origin'],'context':deepcopy(context),'records':rows,'missing':sorted(gaps),
        'original_recording_sha256':{'startup':startup['facts']['original_recording_sha256'],
            'termination':stopped['facts']['original_recording_sha256'],'ancestry':sha256_hex(e['records_raw'])},
        'source_stack_correspondence_is_not_error_or_stop_cause':True,'actual_error_or_stop_cause_verified':False,
        'resource_reclamation_verified':False,'producer_authenticated':False,'whole_check_verified':False}


def encode_bundle(bundle):
    if (type(bundle) is not dict or set(bundle)!={'config','envelope'} or type(bundle['envelope']) is not dict
            or type(bundle['envelope'].get('records_raw')) is not bytes
            or len(bundle['envelope']['records_raw'])>raw.MAX_RECORDS*raw.MAX_BYTES):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_ARCHIVE_UNVERIFIED')
    value=deepcopy(bundle);original=value['envelope']['records_raw']
    value['envelope']['records_raw']={'bytes':len(original),'sha256':sha256_hex(original),
        'base64':base64.b64encode(original).decode()}
    return canonical_json(value)


def decode_bundle(original):
    value=strict_json(original,limit=262144)
    try:
        box=value['envelope']['records_raw']
        if (type(box) is not dict or set(box)!={'bytes','sha256','base64'} or type(box['bytes']) is not int
                or not 0<=box['bytes']<=raw.MAX_RECORDS*raw.MAX_BYTES or type(box['base64']) is not str
                or len(box['base64'])>174764):raise ValueError
        content=base64.b64decode(box['base64'],validate=True)
        if (base64.b64encode(content).decode()!=box['base64'] or len(content)!=box['bytes']
                or sha256_hex(content)!=box['sha256']):raise ValueError
        value['envelope']['records_raw']=content
        if encode_bundle(value)!=original:raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_TERMINATION_ANCESTRY_ARCHIVE_UNVERIFIED') from None
    return value
