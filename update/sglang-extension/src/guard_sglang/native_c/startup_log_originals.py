"""Retained error-log bytes -> existing B historical cause consumer.

No new sensor, pidfd collector, engine action, message normalization or key
publication. Exact byte correspondence is not an authenticated log emission,
termination cause or cleanup effect. Caller retains the protected original.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context,_integer

MAX_LOG_BYTES=2*1024**2


def _messages(raw,metadata,selections,source_context,message_limit):
    fields={'schema','source_context','reader_context','observed_started_ns','observed_finished_ns','original_sha256'}
    if (type(raw) is not bytes or not 0<len(raw)<=MAX_LOG_BYTES or type(metadata) is not dict or set(metadata)!=fields
            or metadata['schema']!='guard-sglang-retained-error-log-read/1' or metadata['original_sha256']!=sha256_hex(raw)
            or metadata['source_context']!=source_context or not _context(source_context) or not _context(metadata['reader_context'])
            or not _integer(metadata['observed_started_ns']) or not _integer(metadata['observed_finished_ns'])
            or metadata['observed_started_ns']>metadata['observed_finished_ns']):
        raise ValueError('C_STARTUP_LOG_ORIGINAL_OR_READ_METADATA_INVALID')
    reader=metadata['reader_context']
    if any(reader[k]!=source_context[k] for k in ('boot_sha256','time_namespace','time_offsets_sha256')):
        raise ValueError('C_STARTUP_LOG_CLOCK_DOMAIN_UNVERIFIED')
    if all(reader[k]==source_context[k] for k in ('pid','start_ticks','pid_namespace','boot_sha256')):
        raise ValueError('C_STARTUP_LOG_INDEPENDENT_READER_REQUIRED')
    # A decision-preserving projection deliberately lacks original messages.
    # Never treat its public GP_* strings as retained engine error-log bytes.
    if raw.lstrip().startswith(b'{'):
        try:doc=strict_json(raw,limit=MAX_LOG_BYTES)
        except ValueError:doc=None
        if type(doc) is dict and (doc.get('redaction')=='guard-log-predicate-projection/1'
                or type(doc.get('capture')) is dict and str(doc['capture'].get('schema','')).startswith('guard-log-analysis-capture/')):
            raise ValueError('C_STARTUP_LOG_PROJECTED_VALUES_ARE_NOT_RAW_MESSAGES')
    if type(selections) is not list or len(selections)>32:raise ValueError('C_STARTUP_LOG_SELECTIONS_INVALID')
    seen=set();spans=[];messages=[]
    for row in selections:
        if (type(row) is not dict or set(row)!={'record_index','byte_offset','bytes'}
                or any(not _integer(row[k]) for k in row) or not 0<row['bytes']<=message_limit
                or row['byte_offset']+row['bytes']>len(raw) or row['record_index'] in seen):
            raise ValueError('C_STARTUP_LOG_SELECTIONS_INVALID')
        start,end=row['byte_offset'],row['byte_offset']+row['bytes']
        if any(start<b and a<end for a,b in spans):raise ValueError('C_STARTUP_LOG_SELECTIONS_OVERLAP')
        seen.add(row['record_index']);spans.append((start,end))
        messages.append({'context':deepcopy(source_context),'message_bytes':raw[start:end],
            'origin_raw_sha256':sha256_hex(raw),'record_index':row['record_index'],
            'observed_started_ns':metadata['observed_started_ns'],'observed_finished_ns':metadata['observed_finished_ns']})
    return messages


def review_retained_startup_error_log(raw,*,read_metadata,selections,envelope,config,receipt,private_key_raw=None):
    # Existing B pure validation/parser only. Nothing starts an observer/process.
    from ..native_b import historical_cause,startup_exit,startup_cause
    startup_exit.startup_exit_collection_contract(config,receipt)
    source=config['watch']['expected']['source_process_context']
    messages=_messages(raw,read_metadata,selections,source,65536+len(startup_cause.sensor.PREFIX))
    contribution=historical_cause.historical_startup_cause_evidence_inputs(envelope,config=config,receipt=receipt,
        messages=messages,private_key_raw=private_key_raw)
    review=contribution['review']
    return {'schema':'guard-sglang-retained-startup-error-log-review/1','version':receipt['version'],
        **{k:config['watch'][k] for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256')},
        'original_log_sha256':sha256_hex(raw),'original_log_bytes':len(raw),'selected_record_spans':deepcopy(selections),
        'read_metadata_sha256':sha256_hex(canonical_json(read_metadata)),
        'reader_context':deepcopy(read_metadata['reader_context']),
        'observed_read_interval_ns':[read_metadata['observed_started_ns'],read_metadata['observed_finished_ns']],
        'clock_domain_metadata_matches':True,'read_interval_is_not_emission_time':True,
        'historical_cause_review':review,'observations':deepcopy(contribution['observations']),
        'message_or_private_key_returned':False,
        'actual_log_writer_and_sink_authenticated':False,'independent_clock_calibration_verified':False,
        'same_actual_failure_cause_verified':False,'actual_cleanup_effect_verified':False,'whole_check_verified':False}


def recipe_files():
    from pathlib import Path
    from guard import models
    from guard.runtime import bounded
    from ..native_b import historical_cause
    from . import candidate_recording_files
    return {Path(__file__),Path(bounded.__file__),Path(candidate_recording_files.__file__),
        *Path(models.__file__).parent.rglob('*.py'),
        *[p for p in Path(historical_cause.__file__).parent.rglob('*') if p.is_file() and p.suffix in {'.py','.json','.txt'}]}
