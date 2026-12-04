"""Bounded projection of existing Runtime Gateway started/final records.

This is a record-format adapter, not a native model-handler or transport producer.
No source identities, engine events or approvals are synthesized.
"""
from datetime import datetime
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

_HASH = re.compile('[0-9a-f]{64}')
_SCOPE = {'environment', 'run_id', 'observation_session_id', 'target_id', 'policy_sha256',
          'request_sha256', 'actor_sha256', 'model_sha256'}
_RECEIPTS = {'engine_response_id_matched', 'engine_response_id_mismatch', 'engine_response_id_absent',
             'not_available', 'not_queried'}


def _stamp(value):
    if type(value) is not str:
        raise ValueError('RUNTIME_GATEWAY_ATTEMPT_CLOCK_INVALID')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed
    except ValueError:
        raise ValueError('RUNTIME_GATEWAY_ATTEMPT_CLOCK_INVALID') from None


def _identity(row):
    auth, request, policy = row.get('auth'), row.get('request'), row.get('policy')
    if (not all(type(v) is dict for v in (auth, request, policy))
            or type(auth.get('principal_id')) is not str or type(request.get('model')) is not str
            or type(row.get('upstream_request_id')) is not str or not row['upstream_request_id']):
        return None
    return {'environment': row.get('environment'), 'run_id': row.get('run_id'),
        'observation_session_id': row.get('observation_session_id'), 'target_id': row.get('target_id'),
        'policy_sha256': policy.get('sha256'), 'request_sha256': sha256_hex(row['request_id'].encode()),
        'actor_sha256': sha256_hex(('principal:' + auth['principal_id']).encode()),
        'model_sha256': sha256_hex(request['model'].encode()),
        'upstream_sha256': sha256_hex(row['upstream_request_id'].encode()),
        'roles_sha256': sha256_hex(canonical_json(auth.get('roles'))), 'auth_state': auth.get('state')}


def project_attempt(raw, *, expected, response_id=None, response_id_captured=False):
    """Join only an unambiguous ordinary non-stream success in the exact saved scope."""
    if (type(expected) is not dict or set(expected) != _SCOPE
            or any(type(expected[k]) is not str or not expected[k] for k in _SCOPE)
            or any(not _HASH.fullmatch(expected[k]) for k in
                   ('policy_sha256', 'request_sha256', 'actor_sha256', 'model_sha256'))
            or type(response_id_captured) is not bool
            or type(raw) is not bytes or not 0 < len(raw) <= 2*1024**2 or not raw.endswith(b'\n')):
        raise ValueError('RUNTIME_GATEWAY_ATTEMPT_INPUT_INVALID')
    rows = []
    for line in raw[:-1].split(b'\n'):
        if not line.strip():
            continue
        row = strict_json(line, limit=128*1024)
        if type(row) is not dict or row.get('schema_version') != 'runtime-mvp-record/1.0':
            raise ValueError('RUNTIME_GATEWAY_ATTEMPT_SCHEMA_INVALID')
        rid = row.get('request_id')
        if (type(rid) is str and sha256_hex(rid.encode()) == expected['request_sha256']
                and all(row.get(k) == expected[k] for k in ('environment', 'run_id', 'observation_session_id'))):
            rows.append((row, sha256_hex(line)))
    starts = [r for r in rows if r[0].get('phase') == 'started']
    finals = [r for r in rows if r[0].get('phase') == 'final']
    result = {'schema': 'guard-sglang-runtime-gateway-attempt/1', 'journal_sha256': sha256_hex(raw),
        'request_sha256': expected['request_sha256'], 'scope_sha256': sha256_hex(canonical_json(expected)),
        'same_gateway_attempt_correlated': False, 'upstream_request_sha256': None,
        'started_line_sha256': None, 'final_line_sha256': None, 'recorded_receipt_state': None,
        'response_id_classification_consistent': None, 'gaps': [],
        'producer_authenticated': False, 'handler_execution_verified': False, 'sender_authenticated': False,
        'whole_scope_complete': False}
    if len(starts) != 1 or len(finals) != 1:
        result['gaps'] = ['runtime_started_or_final_missing_or_ambiguous']
        return result
    (start, start_sha), (final, final_sha) = starts[0], finals[0]
    result.update(started_line_sha256=start_sha, final_line_sha256=final_sha)
    identities = [_identity(row) for row in (start, final)]
    if (any(v is None for v in identities) or identities[0] != identities[1]
            or any(identities[0][k] != expected[k] for k in _SCOPE)
            or identities[0]['auth_state'] != 'authenticated'):
        result['gaps'] = ['runtime_attempt_identity_changed_or_missing']
        return result
    for row in (start, final):
        if (row.get('backend_kind') != 'sglang' or row.get('data_origin') != 'external_backend'
                or row.get('route') != 'POST /v1/chat/completions' or row.get('stream') is not False
                or type(row.get('decision')) is not dict or row['decision'].get('result') != 'ALLOWED'
                or type(row['decision'].get('http_status')) is not int or row['decision']['http_status'] != 200
                or type(row.get('delivery')) is not dict):
            result['gaps'] = ['runtime_ordinary_buffered_success_not_observed']
            return result
    if (start['delivery'].get('attempted') is not False or start['delivery'].get('response') != 'none'
            or final['delivery'].get('attempted') is not True or final['delivery'].get('response') != 'completed'
            or final.get('final_outcome') != 'completed' or type(final.get('http_start_status')) is not int
            or final.get('http_start_status') != 200
            or final.get('response_started') is not True or _stamp(start.get('recorded_at')) > _stamp(final.get('recorded_at'))
            or rows.index(starts[0]) >= rows.index(finals[0])):
        result['gaps'] = ['runtime_attempt_phase_or_completion_not_observed']
        return result
    upstream = identities[0]['upstream_sha256']
    if upstream != expected['request_sha256']:
        result['gaps'] = ['runtime_sglang_upstream_id_rule_mismatch']
        return result
    state = final['delivery'].get('backend_receipt')
    result.update(same_gateway_attempt_correlated=True, upstream_request_sha256=upstream,
                  recorded_receipt_state=state if type(state) is str and state in _RECEIPTS else None)
    if response_id_captured:
        rid = final['request_id']
        classification = ('engine_response_id_absent' if type(response_id) is not str or not response_id else
            'engine_response_id_matched' if response_id in {rid, 'chatcmpl-'+rid, 'cmpl-'+rid} else
            'engine_response_id_mismatch')
        result['response_id_classification_consistent'] = state == classification
    result['gaps'] = ['native_handler_same_request_witness_missing', 'runtime_writer_process_binding_missing',
                      'recorded_wall_clock_integrity_unverified']
    if result['response_id_classification_consistent'] is not True:
        result['gaps'].append('runtime_receipt_response_id_relation_unverified')
    return result
