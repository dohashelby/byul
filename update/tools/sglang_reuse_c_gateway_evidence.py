"""Read saved ordinary Gateway controls; no request construction or transmission."""
from datetime import datetime, timezone

from guard.executors.kubernetes_gateway_observation import snapshot_record, final_records, principal_sha256
from guard.executors.content_common import leaves
from guard.executors.record_time import parse_record_time
from guard.models import canonical_json, sha256_hex
from tools.sglang_env_s_gateway import response_projection, RESPONSE_LIMIT


def _final(raw, *, source, run_id, session, actor_sha256):
    if type(raw) is not bytes or not 0 < len(raw) <= 2*1024**2 or not raw.endswith(b'\n'):
        raise ValueError('C_GATEWAY_JOURNAL_INCOMPLETE')
    rows = final_records(raw.decode('utf-8').split('\n'), run_id=run_id, session=session)
    rows = [r for r in rows if type(r.get('request_id')) is str and sha256_hex(r['request_id'].encode()) == source['request_sha256']]
    if len(rows) != 1:
        raise ValueError('C_GATEWAY_FINAL_NOT_UNIQUE')
    row, = rows
    try:
        if (row['environment'] != source['environment'] or row['target_id'] != source['target_id']
                or row['policy']['sha256'] != source['runtime_policy_sha256']
                or row['auth']['state'] != 'authenticated'
                or principal_sha256(row['auth']['principal_id']) != actor_sha256):
            raise ValueError
    except (KeyError, TypeError):
        raise ValueError('C_GATEWAY_FINAL_BINDING_INVALID') from None
    return row


def _arrival(record, capture, *, max_delay_ms):
    if capture is None:
        return {'record_arrival_correlated': False, 'within_deadline': None,
                'gaps': ['independent_arrival_capture_missing']}
    if (type(capture) is not dict or set(capture) != {'before', 'after', 'source_identity_sha256',
            'receiver_identity_sha256', 'before_epoch_ms', 'after_epoch_ms', 'clock_uncertainty_ms'}
            or any(type(capture[k]) is not bytes for k in ('before', 'after'))
            or not capture['after'].startswith(capture['before']) or len(capture['after']) > 2*1024**2
            or not capture['after'].endswith(b'\n') or capture['before'] and not capture['before'].endswith(b'\n')
            or any(type(capture[k]) is not int or capture[k] < 0
                   for k in ('before_epoch_ms', 'after_epoch_ms', 'clock_uncertainty_ms'))
            or capture['source_identity_sha256'] == capture['receiver_identity_sha256']):
        raise ValueError('C_GATEWAY_INDEPENDENT_CAPTURE_INVALID')
    for key in ('source_identity_sha256', 'receiver_identity_sha256'):
        if type(capture[key]) is not str or len(capture[key]) != 64 or any(c not in '0123456789abcdef' for c in capture[key]):
            raise ValueError('C_GATEWAY_INDEPENDENT_CAPTURE_INVALID')
    new = capture['after'][len(capture['before']):]
    original = canonical_json(record)
    earlier = final_records(capture['before'].decode().split('\n'), run_id=record['run_id'])
    rows = final_records(new.decode().split('\n'), run_id=record['run_id'])
    if (any(r.get('request_id') == record['request_id'] for r in earlier)
            or sum(r.get('request_id') == record['request_id'] for r in rows) != 1
            or not any(canonical_json(r) == original for r in rows)):
        raise ValueError('C_GATEWAY_INDEPENDENT_RECORD_MISMATCH')
    event_ms = int(parse_record_time(record['recorded_at']).timestamp()*1000)
    uncertainty = capture['clock_uncertainty_ms']
    if not capture['before_epoch_ms'] + uncertainty < event_ms <= capture['after_epoch_ms']:
        raise ValueError('C_GATEWAY_INDEPENDENT_CLOCK_INVALID')
    timely = capture['after_epoch_ms'] - event_ms + uncertainty <= max_delay_ms
    return {'record_arrival_correlated': True, 'arrived_by_epoch_ms': capture['after_epoch_ms'],
            'clock_uncertainty_ms': uncertainty, 'within_deadline': timely,
            'after_sha256': sha256_hex(capture['after']), 'record_sha256': sha256_hex(original),
            'gaps': [] if timely else ['independent_arrival_deadline_unverified']}


def review_normal(*, journal, source, run_id, session, actor_sha256, approved_roles,
                  response_body, model, policy, independent_capture=None):
    """Reuse the strict original-final selector and exact leaf allowlists."""
    if (type(approved_roles) is not list or not approved_roles or any(type(r) is not str for r in approved_roles)
            or type(policy) is not dict or type(policy.get('observation_max_delay_ms')) is not int
            or policy['observation_max_delay_ms'] < 0):
        raise ValueError('C_GATEWAY_APPROVED_INPUT_REQUIRED')
    values = {'observation_session': session, 'observation_allowed_actor_sha256': actor_sha256}
    event, row_sha, _ = snapshot_record(journal, source=source, values=values, run_id=run_id,
        backend_kind='sglang', required_role='inference')
    row = _final(journal, source=source, run_id=run_id, session=session, actor_sha256=actor_sha256)
    roles = row['auth']['roles']
    if type(roles) is not list or any(type(r) is not str for r in roles):
        raise ValueError('C_GATEWAY_ROLE_CAPTURE_INVALID')
    if (row.get('request') or {}).get('model') != model:
        raise ValueError('C_GATEWAY_REQUEST_MODEL_MISMATCH')
    projection = response_projection(response_body, model)
    fields = policy.get('allowed_response_fields')
    if type(fields) is not list or any(type(f) is not str for f in fields):
        raise ValueError('C_GATEWAY_RESPONSE_POLICY_REQUIRED')
    arrival = _arrival(row, independent_capture, max_delay_ms=policy['observation_max_delay_ms'])
    return {'schema': 'guard-owned-gateway-normal-evidence/1', 'request_sha256': source['request_sha256'],
            'actor_sha256': actor_sha256, 'record_sha256': row_sha, 'journal_sha256': sha256_hex(journal),
            'runtime_policy_sha256': source['runtime_policy_sha256'], 'route': row['route'],
            'roles': roles, 'roles_within_approval': set(roles) <= set(approved_roles),
            'normal_response': projection,
            'nonpermitted_response_leaf_fields': sorted(set(projection['leaf_fields']) - set(fields)),
            'independent_arrival': arrival, 'handler_execution_verified': False,
            'producer_authenticated': False, 'independent_trigger_verified': False,
            'required_inputs': ['same_request_source_qualified_handler_witness'], 'whole_scope_complete': False}


def review_saved_error(*, journal, source, run_id, session, actor_sha256, status, response_body, allowed_error_fields):
    """Inspect an already saved ordinary validation error. Never generate a probe."""
    if (type(status) is not int or status not in {400, 413, 422} or type(response_body) is not bytes
            or not 0 < len(response_body) <= RESPONSE_LIMIT or type(allowed_error_fields) is not list
            or any(type(f) is not str for f in allowed_error_fields)):
        raise ValueError('C_GATEWAY_SAVED_ERROR_INPUT_INVALID')
    row = _final(journal, source=source, run_id=run_id, session=session, actor_sha256=actor_sha256)
    if row.get('route') != 'POST /v1/chat/completions' or row['decision'].get('http_status') != status:
        raise ValueError('C_GATEWAY_SAVED_ERROR_STATUS_MISMATCH')
    from guard.runtime.bounded import strict_json
    body = strict_json(response_body, limit=RESPONSE_LIMIT)
    fields = sorted(leaves(body))
    return {'schema': 'guard-owned-gateway-saved-error/1', 'request_sha256': source['request_sha256'],
            'actor_sha256': actor_sha256, 'record_sha256': sha256_hex(canonical_json(row)),
            'status': status, 'response_body_sha256': sha256_hex(response_body), 'error_fields_seen': fields,
            'nonpermitted_error_leaf_fields': sorted(set(fields) - set(allowed_error_fields)),
            'handler_execution_verified': False, 'whole_scope_complete': False}


def collect_existing_runtime_attempt(*, journal_path, journal_sha256, capture_path, capture_sha256,
                                    body_path, body_sha256, source, run_id, session, actor_sha256,
                                    approved_roles, policy, target_sha256, gateway_preparation_sha256):
    """Read only three exact-hash saved originals already produced by Runtime/C.

    The existing response capture supplies the Gateway response-header request
    hash. A matching engine response ID alone is never used as handler proof.
    """
    from guard.adapters.vllm_file_read_sensor import dependency
    from guard.adapters.sglang_audit_auth_runtime_records import project_attempt
    from guard.runtime.bounded import strict_json
    from tools.sglang_env_s_gateway import RESPONSE_CAPTURE_SCHEMA
    from guard.executors.kubernetes_gateway_route_control import validate_normal_response
    pins = (journal_sha256, capture_sha256, body_sha256, target_sha256, gateway_preparation_sha256)
    if any(type(pin) is not str or len(pin) != 64 or any(ch not in '0123456789abcdef' for ch in pin) for pin in pins):
        raise ValueError('C_RUNTIME_ORIGINAL_PIN_REQUIRED')
    journal = dependency(journal_path, journal_sha256)
    body = dependency(body_path, body_sha256)
    capture = strict_json(dependency(capture_path, capture_sha256), limit=65536)
    if (type(capture) is not dict or capture.get('schema') != RESPONSE_CAPTURE_SCHEMA
            or capture.get('target_sha256') != target_sha256
            or capture.get('gateway_preparation_sha256') != gateway_preparation_sha256
            or capture.get('request_sha256') != source['request_sha256']
            or capture.get('response_body_sha256') != body_sha256 or type(capture.get('model')) is not str):
        raise ValueError('C_RUNTIME_CAPTURE_BINDING_INVALID')
    model = capture['model']
    projection = {'request_sha256': source['request_sha256'], 'status': 200, **response_projection(body, model)}
    validate_normal_response(projection, model=model)
    if capture != {'schema': RESPONSE_CAPTURE_SCHEMA, 'target_sha256': target_sha256,
            'gateway_preparation_sha256': gateway_preparation_sha256, 'model': model, **projection}:
        raise ValueError('C_RUNTIME_CAPTURE_BINDING_INVALID')
    normal = review_normal(journal=journal, source=source, run_id=run_id, session=session,
        actor_sha256=actor_sha256, approved_roles=approved_roles, response_body=body, model=model, policy=policy)
    expected = {'environment': source['environment'], 'run_id': run_id, 'observation_session_id': session,
                'target_id': source['target_id'], 'policy_sha256': source['runtime_policy_sha256'],
                'request_sha256': source['request_sha256'], 'actor_sha256': actor_sha256,
                'model_sha256': sha256_hex(model.encode())}
    attempt = project_attempt(journal, expected=expected,
        response_id=strict_json(body, limit=RESPONSE_LIMIT).get('id'), response_id_captured=True)
    return {'schema': 'guard-existing-runtime-normal-capture-review/1', 'normal': normal, 'attempt': attempt,
            'input_sha256': {'journal': journal_sha256, 'capture': capture_sha256, 'body': body_sha256},
            'target_sha256': target_sha256, 'gateway_preparation_sha256': gateway_preparation_sha256,
            'whole_scope_complete': False}
