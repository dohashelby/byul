"""Protected pre-entry status and independent store originals, without IO.

Reuses the existing source/file/record/manifest consumer. This correspondence
does not authenticate the status sender, original log sink or resource cleanup.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from .config_replay import _original
from . import worker_error_log_observation as observer,worker_log_session


def join_worker_log_entry_originals(status_raw,*,status_sha256,envelope_raw,envelope_sha256,template,directory):
    status=_original(status_raw,status_sha256,262144)
    envelope=_original(envelope_raw,envelope_sha256,1048576)
    observer.validate_template(template)
    fields={'schema','version','context','resolved_input','input_sha256','directory_sha256','entry_returned',
        'session_installed','session_close','last_gap','entry_return_is_not_ready_or_cleanup','whole_scope_complete'}
    if (type(status) is not dict or set(status)!=fields or status['schema']!='guard-sglang-worker-log-entry-status/1'
            or status['version']!=template['version'] or type(status['entry_returned']) is not bool
            or type(status['session_installed']) is not bool or status['whole_scope_complete'] is not False
            or status['entry_return_is_not_ready_or_cleanup'] is not True
            or status['last_gap'] is not None and (type(status['last_gap']) is not str or not 0<len(status['last_gap'])<=96)):
        raise ValueError('SGLANG_WORKER_LOG_ENTRY_STATUS_UNVERIFIED')
    config=status['resolved_input'];observer.validate_input(config)
    selected={k:v for k,v in config.items() if k not in ('expected_context','logging_source_sha256','logging_source_bytes')}
    selected['schema']='guard-sglang-worker-error-log-template/1'
    recipe=worker_log_session.worker_log_session_contract(template,directory=directory)
    if (selected!=template or status['context']!=config['expected_context']
            or status['input_sha256']!=sha256_hex(canonical_json(config))
            or status['directory_sha256']!=recipe['directory_sha256']):
        raise ValueError('SGLANG_WORKER_LOG_ENTRY_COLLECTION_SCOPE_UNVERIFIED')
    close=status['session_close']
    if close is not None and (type(close) is not dict or set(close)!={'schema','gaps','observer_status','store_status',
            'native_return_exception_or_primary_sink_changed','whole_scope_complete'}
            or close['schema']!='guard-sglang-worker-log-session-close/1'
            or close['native_return_exception_or_primary_sink_changed'] is not False or close['whole_scope_complete'] is not False
            or type(close['gaps']) is not list or any(type(g) is not str or not 0<len(g)<=96 for g in close['gaps'])):
        raise ValueError('SGLANG_WORKER_LOG_ENTRY_CLOSE_UNVERIFIED')
    # Keep the full independently read record/manifest bytes, including gaps;
    # a failed or absent close never erases independently verified log facts.
    review=worker_log_session.project_worker_log_session(envelope,config=config,directory=directory)
    manifest=envelope['packet']['manifest'];agrees=False
    if close is not None and type(manifest) is dict:
        store=close['store_status']
        fields={'closed','attempted_records','last_gap','manifest_published','published_records','current_process',
            'source_or_writer_authenticated','whole_scope_complete'}
        agrees=bool(type(store) is dict and set(store)==fields
            and store['closed'] is True and store['manifest_published'] is True and store['current_process'] is True
            and store['source_or_writer_authenticated'] is False and store['whole_scope_complete'] is False
            and type(store['attempted_records']) is int and store['attempted_records']==manifest.get('attempted_records')
            and type(manifest.get('records')) is list and type(store['published_records']) is int
            and store['published_records']==len(manifest['records'])
            and store['last_gap']==manifest.get('last_gap') and close['observer_status']==manifest.get('observer_status'))
    missing=set(review['private_collection_missing'])|set(review['log_review']['missing'])
    if not status['session_installed']:missing.add('worker_entry_session_install_unconfirmed')
    if status['last_gap'] is not None:missing.add('worker_entry_observation_gap')
    if close is None or close['gaps']:missing.add('worker_entry_session_close_unconfirmed')
    if not agrees:missing.add('worker_entry_close_and_manifest_unconfirmed')
    return {'schema':'guard-sglang-worker-entry-original-correspondence/1','version':template['version'],
        'entry_status_sha256':status_sha256,'collection_envelope_sha256':envelope_sha256,
        'template_sha256':sha256_hex(canonical_json(template)),'entry_returned':status['entry_returned'],
        'entry_close_and_collected_manifest_agree':agrees,
        'entry_and_independent_collection_correspondence_complete':not missing,'missing':sorted(missing),
        'worker_log_session_bundle':{'directory':directory,'config':deepcopy(config),'envelope':deepcopy(envelope)},
        'review':review,'originals':{'entry_status_raw':status_raw,'collection_envelope_raw':envelope_raw},
        'status_sender_authenticated':False,'worker_current_generation_authenticated':False,
        'entry_return_is_ready_or_cleanup':False,'resource_reclamation_verified':False,'whole_check_verified':False}
