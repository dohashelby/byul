"""Read one staged SGLang Gateway audit projection, without sending any request."""

from datetime import datetime, timezone
import time

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import DataOrigin, sha256_hex
from guard.runtime.bounded import strict_json
from .observation_contract import FIELDS, fingerprint
from .owned_capture import MAX_BYTES
from .record_time import parse_record_time


SCHEMA = 'guard-sglang-env-s-obs01-original-record/2'
DIAGNOSTICS = {'SGLANG_GATEWAY_RECORD_NOT_PUBLISHED', 'SGLANG_GATEWAY_RECORD_BINDING_INVALID',
               'SGLANG_GATEWAY_RECORD_ROW_INVALID', 'SGLANG_GATEWAY_RECORD_TIME_INVALID'}
FINGERPRINTS = {'target_sha256', 'gateway_owner_sha256', 'runtime_session_sha256', 'runtime_policy_sha256',
                'declared_producer_sha256', 'gateway_preparation_sha256', 'gateway_status_sha256', 'journal_sha256',
                'record_sha256', 'collection_session_sha256'}
UNVERIFIED = {'producer_authenticated', 'independent_trigger_verified', 'event_arrival_time_verified',
              'whole_scope_complete', 'gpu_execution'}
RECEIPT_FIELDS = {'schema', 'data_origin', 'environment_ref', 'journal_bytes', 'source_reported_recorded_at',
                  'record'} | FINGERPRINTS | UNVERIFIED


def read_published(path, transport, *, pending_code):
    """Read one atomically published receipt within the existing transport budget."""
    while True:
        remaining = transport.deadline - transport.clock()
        if remaining <= 0:
            raise ValueError(pending_code)
        try:
            return dependency(path, None)
        except FileNotFoundError:
            time.sleep(min(0.25, remaining))


def read_record(path, *, env, transport, values):
    raw = read_published(path, transport, pending_code='SGLANG_GATEWAY_RECORD_NOT_PUBLISHED')
    document = strict_json(raw, limit=MAX_BYTES)
    if (type(document) is not dict or document.keys() != RECEIPT_FIELDS
            or document['schema'] != SCHEMA or env.engine.name != 'sglang'
            or document['environment_ref'] != env.ref().model_dump(mode='json')
            or document['data_origin'] not in {DataOrigin.EXAMPLE.value, DataOrigin.DECLARED.value}
            or (document['data_origin'] == DataOrigin.EXAMPLE.value) != (env.data_origin == DataOrigin.EXAMPLE)
            or any(document[key] is not False for key in UNVERIFIED)
            or not all(fingerprint(document[key]) for key in FINGERPRINTS)
            or type(document['journal_bytes']) is not int or not 1 <= document['journal_bytes'] <= MAX_BYTES
            or document['target_sha256'] != values['observation_target_sha256']
            or document['declared_producer_sha256'] != values['observation_expected_source_sha256']
            or document['collection_session_sha256'] != sha256_hex(values['observation_session'].encode('ascii'))):
        raise ValueError('SGLANG_GATEWAY_RECORD_BINDING_INVALID')
    row = document['record']
    if (type(row) is not dict or row.keys() != {'seq', 'event_id_sha256', 'event', *FIELDS}
            or type(row['seq']) is not int or row['seq'] != 0 or row['event'] != 'ACCESS_ALLOWED'
            or row['approval_sha256'] is not None or row['source_sha256'] is not None
            or not all(fingerprint(row[key]) for key in (FIELDS - {'approval_sha256', 'source_sha256'}) | {'event_id_sha256'})
            or row['run_sha256'] != sha256_hex(transport.binding['run_id'].encode())
            or row['actor_sha256'] != values['observation_allowed_actor_sha256']
            or row['policy_sha256'] != document['runtime_policy_sha256']
            or 'ACCESS_ALLOWED' not in values['observation_required_events']):
        raise ValueError('SGLANG_GATEWAY_RECORD_ROW_INVALID')
    recorded = parse_record_time(document['source_reported_recorded_at'])
    if not parse_record_time(transport.binding['engine']['started_at']) <= recorded <= datetime.now(timezone.utc):
        raise ValueError('SGLANG_GATEWAY_RECORD_TIME_INVALID')
    return document, sha256_hex(raw)
