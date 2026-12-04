"""Project a saved, ordinary Environment S Gateway final into OBS-01 evidence."""

from datetime import datetime, timezone
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.kubernetes_gateway_observation import MAX_BYTES, snapshot_record
from guard.executors import kubernetes_gateway_route_control as route_control
from guard.executors.observation_contract import fingerprint
from guard.executors.record_time import parse_record_time
from guard.executors.sglang_gateway_audit import SCHEMA
from guard.models import DataOrigin, Ref, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_binding import validate_container_binding
from tools.sglang_env_s_gateway import (RESPONSE_BODY_FILE, RESPONSE_CAPTURE_FILE, RESPONSE_CAPTURE_SCHEMA,
                                        RESPONSE_LIMIT, response_projection)
from tools.sglang_env_s_targets import _read, _write_documents


def prepare(*, gateway, status, journal, producer, producer_sha256, request_sha256, actor_sha256, out,
            collection_session=None, response_capture=None):
    """Bind an existing audit row to saved Gateway status and externally pinned producer bytes."""
    try:
        if not all(fingerprint(value) for value in (producer_sha256, request_sha256, actor_sha256)):
            raise ValueError
        if response_capture is not None and collection_session is None:
            raise ValueError
        if collection_session is not None and (type(collection_session) is not str
                                                or not re.fullmatch('[0-9a-f]{32}', collection_session)):
            raise ValueError
        gateway_raw = dependency(gateway, None)
        prepared = strict_json(gateway_raw, limit=65536)
        status_sha256 = prepared['inputs_sha256']['status']
        if not fingerprint(status_sha256):
            raise ValueError
        status_raw = dependency(status, status_sha256)
        gateway_status = strict_json(status_raw, limit=65536)
        origin = DataOrigin(prepared['data_origin'])
        env = Ref.model_validate(prepared['environment_ref'])
        run_id = prepared['run_id']
        session = gateway_status['observation_session_id']
        policy = gateway_status['policy']
        policy_sha256 = policy['sha256']
        if (prepared['schema'] != 'guard-sglang-env-s-gateway-preparation/1'
                or origin not in {DataOrigin.EXAMPLE, DataOrigin.DECLARED}
                or prepared['saved_records_consistent'] is not True or prepared['policy_profile'] != 'default'
                or env.kind != 'ENV' or not env.id or env.revision < 1 or not fingerprint(env.sha256)
                or not fingerprint(prepared['target_sha256'])
                or gateway_status['status'] != 'ok' or gateway_status['backend_kind'] != 'sglang'
                or type(run_id) is not str or not run_id or run_id != gateway_status['run_id']
                or type(session) is not str or not re.fullmatch('[0-9a-f]{32}', session)
                or policy['target_id'] != prepared['runtime_target_id'] or policy['profile'] != 'default'
                or not fingerprint(policy_sha256) or type(gateway_status['environment']) is not str
                or not gateway_status['environment']):
            raise ValueError
        producer_raw = dependency(producer, producer_sha256)
        journal_raw = dependency(journal, None)
        if len(journal_raw) > MAX_BYTES:
            raise ValueError
        source = {'environment': gateway_status['environment'], 'target_id': prepared['runtime_target_id'],
                  'runtime_policy_sha256': policy_sha256, 'request_sha256': request_sha256}
        values = {'observation_session': session, 'observation_allowed_actor_sha256': actor_sha256}
        record, row_sha256, recorded_at = snapshot_record(journal_raw, source=source, values=values,
            run_id=run_id, backend_kind='sglang', required_role='inference' if collection_session is not None else None)
        if collection_session is not None:
            validate_container_binding(prepared['gateway'])
            auth = gateway_status['auth']
            if auth.get('state') != 'ok' or auth.get('method') != 'bearer_sha256':
                raise ValueError
            route_roles = route_control.role_projection(auth['route_roles'])
        if not (parse_record_time(prepared['gateway']['started_at']) <= parse_record_time(recorded_at)
                <= datetime.now(timezone.utc)):
            raise ValueError
        normal_response = None
        if response_capture is not None:
            captured = strict_json(_read(response_capture / RESPONSE_CAPTURE_FILE, 65536), limit=65536)
            response_body = _read(response_capture / RESPONSE_BODY_FILE, RESPONSE_LIMIT)
            model = captured['model']
            if type(model) is not str or not model:
                raise ValueError
            normal_response = route_control.validate_normal_response(
                {'request_sha256': request_sha256, 'status': 200, **response_projection(response_body, model)}, model=model)
            if captured != {'schema': RESPONSE_CAPTURE_SCHEMA, 'gateway_preparation_sha256': sha256_hex(gateway_raw),
                            'target_sha256': prepared['target_sha256'], 'model': model, **normal_response}:
                raise ValueError
    except (KeyError, OSError, TypeError, ValueError, AttributeError):
        raise ValueError('SGLANG_ENV_S_OBS01_ORIGINAL_RECORD_UNVERIFIED') from None

    result = {'schema': SCHEMA if collection_session is not None else 'guard-sglang-env-s-obs01-original-record/1',
              'data_origin': origin.value,
              'environment_ref': env.model_dump(mode='json'), 'target_sha256': prepared['target_sha256'],
              'gateway_owner_sha256': sha256_hex(canonical_json(prepared['gateway'])),
              'runtime_session_sha256': sha256_hex(session.encode()), 'runtime_policy_sha256': policy_sha256,
              'declared_producer_sha256': sha256_hex(producer_raw), 'producer_authenticated': False,
              'gateway_preparation_sha256': sha256_hex(gateway_raw), 'gateway_status_sha256': status_sha256,
              'journal_sha256': sha256_hex(journal_raw), 'journal_bytes': len(journal_raw),
              'record_sha256': row_sha256, 'source_reported_recorded_at': recorded_at, 'record': record,
              'independent_trigger_verified': False, 'event_arrival_time_verified': False,
              'whole_scope_complete': False, 'gpu_execution': False}
    outputs = {}
    if collection_session is not None:
        result['collection_session_sha256'] = sha256_hex(collection_session.encode('ascii'))
        projection = {'schema': route_control.SCHEMA, 'environment_ref': result['environment_ref'],
            'data_origin': origin.value, 'gateway': prepared['gateway'], 'route_roles': route_roles,
            'recorded_at': recorded_at, 'target_sha256': result['target_sha256'],
            'session_sha256': result['collection_session_sha256'], 'run_sha256': sha256_hex(run_id.encode()),
            'producer_sha256': result['declared_producer_sha256'], 'gateway_status_sha256': status_sha256,
            'gateway_preparation_sha256': result['gateway_preparation_sha256'], 'journal_sha256': result['journal_sha256'],
            'record_sha256': row_sha256, 'actor_sha256': actor_sha256}
        if normal_response is not None:
            projection['normal_response'] = normal_response
        outputs[route_control.CONTROL_FILE] = canonical_json(projection)
    _write_documents(out, {'obs01-original-record.json': canonical_json(result), **outputs})
    return result
