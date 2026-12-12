"""Original bounded status records/final snapshot -> diagnostic correspondence.

No new file reader or writer. Main's existing protected callback/transport
provides exact original bytes and current source/process evidence. Status is
never a substitute for a native trial, sealed body, authority or durability.
"""
import base64
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from . import reader_worker_status as status,reader_worker_file as file,process_analysis
from .config_replay import _original

SOURCE_SHA256='d075bce8e8380ea87682ab6d4076b3c0855acb56600f3275ad7f5eaadcc9670f'


def make_status_original_bundle(records,final_status,envelope):
    """Controller framing only; preserves each original callback byte string."""
    if (type(records) is not list or len(records)>status.MAX_RECORDS
            or any(type(r) is not bytes or not 0<len(r)<=16384 for r in records)):
        raise ValueError('SGLANG_READER_STATUS_ORIGINAL_RECORD_BOUND')
    inputs={}
    values={'records':{'schema':'guard-sglang-worker-reader-status-record-set/1',
        'records_base64':[base64.b64encode(r).decode() for r in records]},'final':final_status,'envelope':envelope}
    for name,value in values.items():
        raw=canonical_json(value);inputs[name+'_raw']=raw;inputs[name+'_sha256']=sha256_hex(raw)
    return inputs


def review_status_original_bundle(bundle,*,file_config,expected_dependency_export_sha256):
    required={n+s for n in ('records','final','envelope') for s in ('_raw','_sha256')}
    if type(bundle) is not dict or set(bundle)!=required:raise ValueError('SGLANG_READER_STATUS_ORIGINAL_BUNDLE_UNVERIFIED')
    if expected_dependency_export_sha256 is not None and not process_analysis._hash(expected_dependency_export_sha256):
        raise ValueError('SGLANG_READER_STATUS_DEPENDENCY_PIN_REQUIRED')
    file.dependencies(file_config);config=file_config['header_config'];expected=file_config['watch']['expected']
    context=expected['source_process_context'];scope=('version','session','environment_ref','target_sha256','binding_sha256','attempt_sha256','input_kind')
    group=_original(bundle['records_raw'],bundle['records_sha256'],524288)
    final=_original(bundle['final_raw'],bundle['final_sha256'],16384)
    envelope=_original(bundle['envelope_raw'],bundle['envelope_sha256'],16384)
    if (set(group)!={'schema','records_base64'} or group['schema']!='guard-sglang-worker-reader-status-record-set/1'
            or type(group['records_base64']) is not list or len(group['records_base64'])>status.MAX_RECORDS):
        raise ValueError('SGLANG_READER_STATUS_ORIGINAL_RECORD_BOUND')
    keys={'attempted_records','callback_returned_records','last_gap','status_bound_reached',
          'status_callback_return_is_durability','producer_authenticated','whole_check_verified'}
    if (set(final)!=keys or any(type(final[k]) is not int or not 0<=final[k]<=status.MAX_RECORDS
            for k in ('attempted_records','callback_returned_records'))
            or final['callback_returned_records']>final['attempted_records']
            or type(final['status_bound_reached']) is not bool
            or final['last_gap'] not in (None,'inherited_status_export_inactive','status_detail_bound_reached','status_private_export_unconfirmed')
            or final['last_gap'] is not None and type(final['last_gap']) is not str
            or any(final[k] is not False for k in ('status_callback_return_is_durability','producer_authenticated','whole_check_verified'))
            or final['status_bound_reached'] and final['attempted_records']!=status.MAX_RECORDS):
        raise ValueError('SGLANG_READER_STATUS_FINAL_UNVERIFIED')
    fields={'schema','source_before_sha256','source_after_sha256','binding_before_sha256','binding_after_sha256',
        'actor_before','actor_after','started_ns','finished_ns','transport_report'}
    integer=lambda v:type(v) is int and 0<=v<2**63
    if (set(envelope)!=fields or envelope['schema']!='guard-sglang-worker-reader-status-collection/1'
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or any(not integer(envelope[k]) for k in ('started_ns','finished_ns')) or envelope['started_ns']>envelope['finished_ns']):
        raise ValueError('SGLANG_READER_STATUS_COLLECTION_UNVERIFIED')
    gaps=set()
    if expected_dependency_export_sha256 is None:gaps.add('worker_reader_status_original_dependency_unavailable')
    if any(envelope[k]!=config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):
        gaps.add('worker_reader_status_target_binding_unverified')
    for k in ('actor_before','actor_after'):
        actor=envelope[k]
        if actor is not None and not process_analysis._metadata(actor):raise ValueError('SGLANG_READER_STATUS_ACTOR_UNVERIFIED')
        if actor is None or any(actor[n]!=v for n,v in expected.items()):gaps.add('worker_reader_status_actor_generation_unverified')
        elif not envelope['started_ns']<=actor['observed_started_ns']<=actor['observed_finished_ns']<=envelope['finished_ns']:
            gaps.add('worker_reader_status_actor_sample_order_unverified')
    transport=envelope['transport_report']
    if (type(transport) is not dict or set(transport)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(transport[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(transport['cleanup_errors']) is not list or len(transport['cleanup_errors'])>32
            or any(type(g) is not str or not 0<len(g)<=256 for g in transport['cleanup_errors'])):
        raise ValueError('SGLANG_READER_STATUS_TRANSPORT_UNVERIFIED')
    if not transport['capture_complete'] or transport['collection_gap'] or transport['cleanup_errors']:
        gaps.add('worker_reader_status_transport_or_cleanup_unverified')
    record_keys={'schema',*scope,'header_config_sha256','dependency_config_sha256','worker_source_sha256','pid','sequence',
        'started_ns','finished_ns','original_callback_raised','original_dependency_export_sha256','header_status',
        'context_before','context_after','status_callback_return_is_durability','writer_authenticated','whole_check_verified'}
    rows=[];sequences=[]
    for encoded in group['records_base64']:
        try:
            if type(encoded) is not str or len(encoded)>21848:raise ValueError
            raw=base64.b64decode(encoded,validate=True)
            if not 0<len(raw)<=16384:raise ValueError
            value=file.json.loads(raw,object_pairs_hook=file.unique)
            if file.canonical(value)+b'\n'!=raw:raise ValueError
        except (ValueError,TypeError,RecursionError):raise ValueError('SGLANG_READER_STATUS_RECORD_UNVERIFIED') from None
        if (type(value) is not dict or set(value)!=record_keys or value['schema']!='guard-sglang-worker-reader-status-export/1'
                or any(value[k]!=config[k] for k in scope) or value['header_config_sha256']!=file.sha(file.canonical(config))
                or value['dependency_config_sha256']!=file_config['dependency_config_sha256']
                or value['worker_source_sha256']!=status.WORKER_SOURCE or type(value['pid']) is not int or value['pid']!=context['pid']
                or not integer(value['sequence']) or not 1<=value['sequence']<=status.MAX_RECORDS
                or any(not integer(value[k]) for k in ('started_ns','finished_ns')) or value['started_ns']>value['finished_ns']
                or type(value['original_callback_raised']) is not bool):
            raise ValueError('SGLANG_READER_STATUS_RECORD_UNVERIFIED')
        if (value['original_dependency_export_sha256'] is not None and not process_analysis._hash(value['original_dependency_export_sha256'])
                or any(value[k] is not False for k in ('status_callback_return_is_durability','writer_authenticated','whole_check_verified'))
                or any(value[k] is not None and not file_context(value[k]) for k in ('context_before','context_after'))):
            raise ValueError('SGLANG_READER_STATUS_RECORD_UNVERIFIED')
        status.validate_status(value['header_status']);sequences.append(value['sequence'])
        if expected_dependency_export_sha256 is not None and value['original_dependency_export_sha256']!=expected_dependency_export_sha256:
            gaps.add('worker_reader_status_dependency_original_hash_unmatched')
        if value['context_before']!=context or value['context_after']!=context:gaps.add('worker_reader_status_current_context_unverified')
        if value['finished_ns']>envelope['started_ns']:gaps.add('worker_reader_status_not_finished_before_collection')
        if rows and rows[-1]['record']['finished_ns']>value['started_ns']:gaps.add('worker_reader_status_order_unverified')
        if value['original_callback_raised']:gaps.add('worker_reader_original_dependency_callback_raised')
        if value['header_status']['gap']:
            gaps.add('worker_reader_status_stage_'+value['header_status']['stage'])
            gaps.add('worker_reader_status_'+value['header_status']['gap'])
        rows.append({'sha256':sha256_hex(raw),'bytes':len(raw),'record':value})
    if not rows:gaps.add('worker_reader_status_callback_unobserved')
    if sequences!=list(range(1,final['attempted_records']+1)) or len(rows)!=final['callback_returned_records']:
        gaps.add('worker_reader_status_original_detail_missing_or_ambiguous')
    if final['status_bound_reached']:gaps.add('worker_reader_status_detail_bound_reached')
    if final['last_gap']:gaps.add('worker_reader_status_'+final['last_gap'])
    return {'schema':'guard-sglang-worker-reader-status-original-review/1','version':config['version'],
        'original_sha256':{n:bundle[n+'_sha256'] for n in ('records','final','envelope')},'records':rows,
        'final_status':deepcopy(final),'collection_gaps':sorted(gaps),'diagnostic_correspondence_complete':not gaps,
        'attempted_records_is_not_total_callback_count_after_bound':True,'producer_authenticated':False,
        'native_trial_or_model_consumption_verified':False,'durable_storage_verified':False,'whole_check_verified':False}


def file_context(value):
    from .process_observation import _context
    return _context(value)
