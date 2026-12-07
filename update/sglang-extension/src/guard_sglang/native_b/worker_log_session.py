"""B62 sideband recipe and source-bound private-store -> existing consumer.

The native bootstrap and actual target/transport authority stay Main-owned.
No change to B62/B65 original formats or common Guard/runtime is required.
"""
import base64
from copy import deepcopy
from importlib.resources import files
from pathlib import PurePosixPath
from guard.models import canonical_json,sha256_hex
from . import worker_log_session_observation as raw,worker_error_log,startup_exit


def worker_log_session_contract(template,*,directory):
    from . import worker_error_log_observation as observer
    observer.validate_template(template)
    path=PurePosixPath(directory) if type(directory) is str else None
    if path is None or not path.is_absolute() or str(path)!=directory or '..' in path.parts:
        raise ValueError('SGLANG_WORKER_LOG_SESSION_DIRECTORY_UNVERIFIED')
    assets={name:files(__package__).joinpath(name).read_bytes() for name in
        ('worker_log_session_observation.py','worker_error_log_observation.py','startup_exit_observation.py')}
    if (sha256_hex(assets['worker_error_log_observation.py'])!=raw.OBSERVER_SHA256
            or sha256_hex(assets['startup_exit_observation.py'])!=raw.FILES_SHA256):
        raise ValueError('SGLANG_WORKER_LOG_SESSION_SOURCE_CHANGED')
    return {'schema':'guard-sglang-worker-log-session-contract/1','template':deepcopy(template),'directory':directory,
        'directory_sha256':sha256_hex(directory.encode()),'assets':assets,
        'asset_sha256':{k:sha256_hex(v) for k,v in assets.items()},'entry':'install_current_worker_session',
        'collect':'collect_worker_log_store','worker_hook_required':'After exact scheduler module execution, before its actual worker entry; fresh after fork/exec',
        'preexisting_current_actor_owned_0700_directory_required':True,'original_logger_or_journal_replaced':False,
        'native_source_or_control_authorized':False,'whole_scope_complete':False}


def project_worker_log_session(envelope,*,config,directory):
    """Keep bounded collection originals and use unchanged B62 row consumer."""
    from . import worker_error_log_observation as observer
    observer.validate_input(config)
    template={k:v for k,v in config.items() if k not in ('expected_context','logging_source_sha256','logging_source_bytes')}
    template['schema']='guard-sglang-worker-error-log-template/1';recipe=worker_log_session_contract(template,directory=directory)
    keys={'source_before_sha256','source_after_sha256','input_sha256','binding_before_sha256','binding_after_sha256',
        'packet','transport_report','data_origin'}
    if (type(envelope) is not dict or set(envelope)!=keys
            or envelope['source_before_sha256']!=recipe['asset_sha256'] or envelope['source_after_sha256']!=recipe['asset_sha256']
            or envelope['input_sha256']!=sha256_hex(canonical_json(config))):
        raise ValueError('SGLANG_WORKER_LOG_SESSION_ENVELOPE_UNVERIFIED')
    p=envelope['packet'];pk={'schema','input_sha256','started_ns','finished_ns','collector_before','collector_after',
        'directory_before','directory_after','manifest','manifest_original_base64','records','records_raw_base64',
        'unexpected_selected_file_count','gaps','historical_private_export_only','writer_current_generation_verified',
        'producer_authenticated','primary_log_sink_write_verified','resource_reclamation_verified','whole_scope_complete'}
    try:
        if (type(p) is not dict or set(p)!=pk or p['schema']!='guard-sglang-worker-log-store-collection/1'
                or p['input_sha256']!=envelope['input_sha256'] or any(not raw.integer(p[k]) for k in ('started_ns','finished_ns'))
                or p['started_ns']>p['finished_ns'] or p['historical_private_export_only'] is not True
                or any(p[k] is not False for k in ('writer_current_generation_verified','producer_authenticated',
                    'primary_log_sink_write_verified','resource_reclamation_verified','whole_scope_complete'))
                or type(p['records_raw_base64']) is not str or len(p['records_raw_base64'])>174764
                or type(p['records']) is not list or len(p['records'])>raw.MAX_RECORDS
                or not raw.integer(p['unexpected_selected_file_count']) or p['unexpected_selected_file_count']>128
                or type(p['gaps']) is not list or len(p['gaps'])>32
                or any(type(g) is not str or not 0<len(g)<=96 for g in p['gaps'])):raise ValueError
        original=base64.b64decode(p['records_raw_base64'],validate=True)
        if base64.b64encode(original).decode()!=p['records_raw_base64'] or len(original)>131072:raise ValueError
        lines=original.splitlines(keepends=True)
        if len(lines)!=len(p['records']):raise ValueError
        prefix='error-'+str(config['expected_context']['pid'])+'-'+str(config['expected_context']['start_ticks'])+'-'+sha256_hex(canonical_json(config))[:16]
        seqs=[]
        for proof,line in zip(p['records'],lines):
            if (type(proof) is not dict or set(proof)!={'name','sha256','bytes','identity','sequence'}
                    or not raw.integer(proof['sequence'],1) or proof['sequence']>raw.MAX_RECORDS
                    or proof['name']!=prefix+'-'+str(proof['sequence'])+'.jsonl'
                    or not startup_exit._identity(proof['identity'],True)
                    or proof['identity'][2]!=config['expected_context']['uid']
                    or type(proof['bytes']) is not int or proof['bytes']!=len(line) or proof['identity'][5]!=len(line)
                    or proof['sha256']!=sha256_hex(line)):raise ValueError
            seqs.append(proof['sequence'])
        if seqs!=sorted(set(seqs)):raise ValueError
    except (KeyError,ValueError,TypeError):raise ValueError('SGLANG_WORKER_LOG_SESSION_ORIGINAL_UNVERIFIED') from None
    gaps=set(p['gaps'])
    for key in ('collector_before','collector_after'):
        value=p[key]
        if (not observer.context(value) or any(value[k]!=config['expected_context'][k] for k in
                ('uid','boot_sha256','time_namespace','time_offsets_sha256'))):gaps.add('private_store_collector_context_unverified')
    if p['collector_before']!=p['collector_after']:gaps.add('private_store_collector_generation_changed')
    if (not startup_exit._identity(p['directory_before'],False) or not startup_exit._identity(p['directory_after'],False)
            or p['directory_before']!=p['directory_after'] or p['directory_before'][2]!=config['expected_context']['uid']):
        gaps.add('private_store_directory_identity_unverified')
    manifest=p['manifest'];status=None
    if manifest is None:gaps.add('private_store_final_manifest_unavailable')
    else:
        try:
            value=base64.b64decode(p['manifest_original_base64'],validate=True)
            keys={'schema','input_sha256','context','directory_identity','directory_sha256','records','attempted_records','last_gap',
                'observer_status','closed_ns','producer_authenticated','primary_log_sink_write_verified','whole_scope_complete'}
            if (type(manifest) is not dict or set(manifest)!=keys or manifest['schema']!='guard-sglang-worker-log-store-manifest/1'
                    or canonical_json(manifest)!=value or len(value)>raw.MAX_MANIFEST_BYTES
                    or manifest['input_sha256']!=envelope['input_sha256'] or manifest['context']!=config['expected_context']
                    or manifest['directory_sha256']!=recipe['directory_sha256']
                    or not startup_exit._identity(manifest['directory_identity'],False)
                    or manifest['directory_identity'][:5]!=p['directory_before'][:5]
                    or manifest['records']!=p['records'] or manifest['last_gap'] is not None
                    or not raw.integer(manifest['closed_ns']) or manifest['closed_ns']>p['started_ns']
                    or type(manifest['attempted_records']) is not int or manifest['attempted_records']!=len(lines)
                    or any(manifest[k] is not False for k in ('producer_authenticated','primary_log_sink_write_verified','whole_scope_complete'))):raise ValueError
            status=manifest['observer_status']
        except (KeyError,ValueError,TypeError):gaps.add('private_store_manifest_original_or_coverage_unverified')
    # Source/target/transport qualification remains the original B62 boundary;
    # new-store gaps do not fill missing detailed rows or source operations.
    report=deepcopy(envelope['transport_report'])
    if type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}:
        raise ValueError('SGLANG_WORKER_LOG_SESSION_TRANSPORT_UNVERIFIED')
    if gaps:report.update(capture_complete=False,collection_gap=True)
    legacy={'source_before_sha256':worker_error_log.SOURCE_SHA256,'source_after_sha256':worker_error_log.SOURCE_SHA256,
        'input_sha256':envelope['input_sha256'],'binding_before_sha256':envelope['binding_before_sha256'],
        'binding_after_sha256':envelope['binding_after_sha256'],'data_origin':envelope['data_origin'],
        'records_raw':original,'transport_report':report,'observer_status':status}
    review=worker_error_log.project_worker_error_log(legacy,config=config)
    if [row['record']['sequence'] for row in review['records']]!=seqs:
        raise ValueError('SGLANG_WORKER_LOG_SESSION_FILE_RECORD_SEQUENCE_UNVERIFIED')
    # The original private writer serializes record publication and close
    # under one lock. Every record observation must therefore end no later
    # than manifest closure, which itself precedes this readout. A canonical
    # manifest/hash match alone cannot fill an impossible clock relation.
    closed_ns=None if status is None else manifest['closed_ns']
    times=[]
    for item in review['records']:
        row=item['record']
        times.append({'record_sha256':item['record_sha256'],'sequence':row['sequence'],
            'observed_started_ns':row['observed_started_ns'],'observed_finished_ns':row['observed_finished_ns'],
            'manifest_closed_ns':closed_ns,'collection_started_ns':p['started_ns'],
            'record_finished_before_manifest_closed':closed_ns is not None and row['observed_finished_ns']<=closed_ns,
            'record_finished_before_collection_started':row['observed_finished_ns']<=p['started_ns']})
    if status is not None and any(not row['record_finished_before_manifest_closed']
            or not row['record_finished_before_collection_started'] for row in times):
        gaps.add('private_store_record_time_order_unverified')
        legacy['transport_report'].update(capture_complete=False,collection_gap=True)
        # Keep exact records and manifest; invalidate only their collection
        # qualification through the original source/log consumer.
        review=worker_error_log.project_worker_error_log(legacy,config=config)
    return {'schema':'guard-sglang-worker-log-session-review/1','log_review':review,'legacy_log_bundle':{'config':deepcopy(config),'envelope':legacy},
        'record_publication_time_correspondence':times,
        'private_record_times_precede_manifest_closure':bool(times and status is not None and all(
            row['record_finished_before_manifest_closed'] and row['record_finished_before_collection_started'] for row in times)),
        'private_collection_missing':sorted(gaps),'private_collection_sha256':sha256_hex(canonical_json(p)),
        'published_record_files':deepcopy(p['records']),'writer_current_generation_verified':False,
        'actual_primary_log_sink_write_verified':False,'metadata_export_is_not_native_cleanup':True,
        'whole_check_verified':False}
