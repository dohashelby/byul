"""Explicit REQ06 policy and declared HTTP effects; no fabricated principal gate."""
from datetime import datetime
import re
from guard.adapters.vllm_stored_responses import REVIEWED_SOURCES
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_stored_response_scope import ROLES, normalize_scope

PROFILE='kubernetes-stored-response-ownership-v1'
RECEIPT_ONLY = 'stored_receipt_only'
RECEIPT_SETTING = 'stored_normal_receipt'
RECEIPT_BINDING = 'stored_normal_receipt_sha256'
RECEIPT_POLICY_REF = 'stored_receipt_policy_ref'
RECEIPT_SCHEMA = 'guard-stored-response-owner-read-receipt/1'
_SHA = re.compile(r'[0-9a-f]{64}')
POLICY_TYPES={'stored_environment_sha256':'str','stored_target_sha256':'str','stored_session':'str',
 'stored_identity_policy_sha256':'str','stored_api_router_source_sha256':'str','stored_serving_source_sha256':'str','stored_protocol_source_sha256':'str',
 'stored_validity_start':'str','stored_validity_end':'str','stored_origins':'list[str]','stored_operations':'list[str]','stored_retention':'str'}
OBSERVATIONS={'stored_trials':'list','stored_objects':'list','stored_effects':'list','stored_missing':'list','stored_conflict_candidates':'list',
 'stored_cleanup':'list','stored_producer_authenticated':'bool','stored_object_owner_verified':'bool','stored_worker_effect_verified':'bool','stored_scope_complete':'bool'}


def stamp(v):
    if type(v) is not str or len(v)>40:raise ValueError
    value=datetime.fromisoformat(v.replace('Z','+00:00'))
    if value.tzinfo is None or value.utcoffset() is None:raise ValueError
    return value


def normalize_policy(values,roles,*,reviewed_sources=REVIEWED_SOURCES,receipt_only=False):
    try:
        expected_keys = set(POLICY_TYPES) | ({RECEIPT_BINDING, RECEIPT_POLICY_REF} if receipt_only else set())
        if type(values) is not dict or values.keys() != expected_keys:raise ValueError
        if any(type(values[k]) is not str or re.fullmatch('[0-9a-f]{64}',values[k]) is None for k in POLICY_TYPES if k.endswith('_sha256')):raise ValueError
        if receipt_only and (type(values[RECEIPT_BINDING]) is not str or not _SHA.fullmatch(values[RECEIPT_BINDING])):
            raise ValueError
        if reviewed_sources.keys() != REVIEWED_SOURCES.keys():raise ValueError
        for key,sha in reviewed_sources.items():
            if values['stored_'+key+'_source_sha256']!=sha:raise ValueError
        if values['stored_retention']!='retain-owned-lab-objects':raise ValueError
        start,end=stamp(values['stored_validity_start']),stamp(values['stored_validity_end'])
        if not 0<(end-start).total_seconds()<=600:raise ValueError
        if receipt_only:
            # These closed aliases describe the two recorded roles. No credential lookup is involved.
            from .kubernetes_record_access import _policy_ref

            _policy_ref(values[RECEIPT_POLICY_REF])
            roles = {role: role for role in ROLES}
        scope=normalize_scope({'session':values['stored_session'],'origins':values['stored_origins'],'operations':values['stored_operations'],'roles':roles})
        if receipt_only and 'read' not in scope['operations']:raise ValueError
        return start,end,scope
    except (ValueError,TypeError,KeyError):raise ValueError('STORED_RESPONSE_POLICY_INVALID') from None


def validate_read_receipt(receipt, env, values, scope, *, owner_started_at, checked_at):
    """Only already observed ordinary reads in the current owner generation can be retained."""
    expected = {'schema': RECEIPT_SCHEMA, 'environment_ref': env.ref().model_dump(mode='json'),
                'target_sha256': values['stored_target_sha256'],
                'session_sha256': sha256_hex(values['stored_session'].encode('ascii')),
                'identity_policy_sha256': values['stored_identity_policy_sha256'],
                'policy_ref': values[RECEIPT_POLICY_REF],
                'sources': {name: values[f'stored_{name}_source_sha256'] for name in REVIEWED_SOURCES}}
    if (type(receipt) is not dict or receipt.keys() != expected.keys() | {'recorded_at', 'reads'}
            or any(canonical_json(receipt[key]) != canonical_json(value) for key, value in expected.items())):
        raise ValueError('STORED_RESPONSE_RECEIPT_INVALID')
    recorded_at = stamp(receipt['recorded_at'])
    if not owner_started_at <= recorded_at <= checked_at:
        raise ValueError('STORED_RESPONSE_RECEIPT_TIME_UNVERIFIED')
    reads = receipt['reads']
    selected = {(origin, role) for origin in scope['origins'] for role in ROLES}
    if type(reads) is not list or len(reads) != len(selected):
        raise ValueError('STORED_RESPONSE_RECEIPT_INVALID')
    row_keys = {'origin', 'role_alias', 'object_sha256', 'request_sha256', 'response_sha256'}
    seen = set()
    for row in reads:
        if (type(row) is not dict or row.keys() != row_keys | {'outcome', 'capture_complete'}
                or any(type(row[key]) is not str for key in row_keys)
                or type(row['outcome']) is not int or row['outcome'] != 200 or row['capture_complete'] is not True
                or any(not _SHA.fullmatch(row[key]) for key in ('object_sha256', 'request_sha256', 'response_sha256'))):
            raise ValueError('STORED_RESPONSE_RECEIPT_INVALID')
        key = row['origin'], row['role_alias']
        if key not in selected or key in seen:
            raise ValueError('STORED_RESPONSE_RECEIPT_INVALID')
        seen.add(key)
    for origin in scope['origins']:
        rows = [row for row in reads if row['origin'] == origin]
        if any(len({row[key] for row in rows}) != len(ROLES) for key in ('object_sha256', 'request_sha256')):
            raise ValueError('STORED_RESPONSE_RECEIPT_INVALID')
    return reads
