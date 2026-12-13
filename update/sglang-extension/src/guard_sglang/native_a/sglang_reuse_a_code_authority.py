"""SUP-08 approved immutable revision joined to actual worker code use/refusal.

This module consumes two separate caller-owned originals: an issuer-signed
approval of the immutable image/source/policy/revision set and a worker-signed
record of the exact Python call or refusal. It does not dispatch a request,
import an engine, or claim device/weight execution. A signature proves key
possession only; the field owner must provision the issuer and worker keys.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from .. import origin_authentication
from .sglang_reuse_a_field_review import SglangReuseAFieldCapture, case_binding
from .sglang_reuse_a_normal_code import SglangReuseAApprovedCodeCapture
from .sglang_reuse_a_recording_context import _context, _integer
from .sglang_reuse_a_send_wait import _hash

APPROVAL_SCHEMA = 'guard-sglang-code-revision-approval/1'
APPROVAL_AUTH_SCHEMA = 'guard-sglang-code-revision-approval-authentication/1'
RECORD_SCHEMA = 'guard-sglang-worker-code-record/1'
RECORD_AUTH_SCHEMA = 'guard-sglang-worker-code-record-authentication/1'
JOIN_SCHEMA = 'guard-sglang-code-authority-join/1'
KEY_ENV = {'issuer': 'BYUL_CODE_AUTHORITY_ISSUER_KEY', 'worker': 'BYUL_CODE_AUTHORITY_WORKER_KEY'}
REVISION = re.compile('[0-9a-f]{40}')
CASE_ID = re.compile('[0-9a-z][0-9a-z-]{0,31}')
MODULE = re.compile(r'sglang\.srt\.models(?:\.[A-Za-z_][A-Za-z_0-9]*)+')
DECISIONS = frozenset({'consumed', 'refused', 'not_observed'})
MAX_CASES = 32


def _uint(value, minimum=0, maximum=2**63 - 1):
    return type(value) is int and minimum <= value <= maximum


def _stamp(value):
    try:
        parsed = datetime.fromisoformat(value) if type(value) is str else None
    except ValueError:
        parsed = None
    if parsed is None or parsed.tzinfo is None:
        raise ValueError('SGLANG_CODE_AUTHORITY_TIME_INVALID')
    return parsed.astimezone(timezone.utc)


def _now(value=None):
    if value is None:
        return datetime.now(timezone.utc)
    if type(value) is not datetime or value.tzinfo is None:
        raise ValueError('SGLANG_CODE_AUTHORITY_TIME_INVALID')
    return value.astimezone(timezone.utc)


def _document(value, *, limit=262144):
    if type(value) is bytes:
        value = strict_json(value, limit=limit)
    if type(value) is not dict:
        raise ValueError('SGLANG_CODE_AUTHORITY_DOCUMENT_INVALID')
    return deepcopy(value)


def _approval_scope(approval, *, now=None):
    scope, authentication = origin_authentication.scoped(approval, schema=APPROVAL_SCHEMA)
    expected = {'schema', 'revision', 'version', 'image_sha256', 'target_sha256',
                'source_manifest_sha256', 'runtime_policy_sha256', 'principal_sha256',
                'issuer_sha256', 'approved_revisions', 'approved_sources', 'valid_from', 'valid_until'}
    if (set(scope) != expected or not _uint(scope['revision'], 1, 2**31 - 1)
            or scope['version'] not in {'0.5.22', '0.5.23'}
            or any(not _hash(scope[key]) for key in ('image_sha256', 'target_sha256',
                'source_manifest_sha256', 'runtime_policy_sha256', 'principal_sha256', 'issuer_sha256'))
            or type(scope['approved_revisions']) is not list or not 1 <= len(scope['approved_revisions']) <= 16
            or any(type(value) is not str or REVISION.fullmatch(value) is None for value in scope['approved_revisions'])
            or len(set(scope['approved_revisions'])) != len(scope['approved_revisions'])
            or type(scope['approved_sources']) is not dict or not 1 <= len(scope['approved_sources']) <= 16
            or any(not _hash(key) or type(value) is not str or value not in scope['approved_revisions']
                   for key, value in scope['approved_sources'].items())):
        raise ValueError('SGLANG_CODE_AUTHORITY_APPROVAL_INVALID')
    start, end = _stamp(scope['valid_from']), _stamp(scope['valid_until'])
    if not timedelta(0) < end - start <= timedelta(hours=24) or not start <= _now(now) <= end:
        raise ValueError('SGLANG_CODE_AUTHORITY_APPROVAL_INVALID')
    scope['authentication'] = deepcopy(authentication)
    return scope


def validate_approval(approval, *, key, now=None):
    scope = _approval_scope(approval, now=now)
    authentication = scope.pop('authentication')
    origin_authentication.verify_scope(scope, authentication, key, schema=APPROVAL_AUTH_SCHEMA)
    if scope['issuer_sha256'] != sha256_hex(key):
        raise ValueError('SGLANG_CODE_AUTHORITY_APPROVAL_INVALID')
    scope['authentication'] = authentication
    return scope


def prepare_approval(*, revision, version, image_sha256, target_sha256, source_manifest_sha256,
        runtime_policy_sha256, principal_sha256, issuer_sha256, approved_revisions,
        approved_sources, valid_from, valid_until, key):
    scope = {'schema': APPROVAL_SCHEMA, 'revision': revision, 'version': version,
             'image_sha256': image_sha256, 'target_sha256': target_sha256,
             'source_manifest_sha256': source_manifest_sha256,
             'runtime_policy_sha256': runtime_policy_sha256, 'principal_sha256': principal_sha256,
             'issuer_sha256': issuer_sha256, 'approved_revisions': list(approved_revisions),
             'approved_sources': dict(approved_sources), 'valid_from': valid_from,
             'valid_until': valid_until}
    scope['authentication'] = origin_authentication.sign_scope(scope, key, schema=APPROVAL_AUTH_SCHEMA)
    return scope


def _record_scope(record, *, approval):
    scope, authentication = origin_authentication.scoped(record, schema=RECORD_SCHEMA)
    expected = {'schema', 'version', 'approval_sha256', 'approval_revision', 'target_sha256',
                'image_sha256', 'source_manifest_sha256', 'runtime_policy_sha256', 'principal_sha256',
                'source_original_sha256', 'worker', 'memberships', 'cases'}
    if (set(scope) != expected or scope['version'] != approval['version']
            or scope['approval_sha256'] != sha256_hex(canonical_json(approval))
            or scope['approval_revision'] != approval['revision']
            or any(scope[key] != approval[key] for key in ('target_sha256', 'image_sha256',
                'source_manifest_sha256', 'runtime_policy_sha256', 'principal_sha256'))
            or not _hash(scope['source_original_sha256'])
            or not _context(scope['worker'])
            or type(scope['memberships']) is not dict or len(scope['memberships']) > MAX_CASES
            or type(scope['cases']) is not list or not 1 <= len(scope['cases']) <= MAX_CASES):
        raise ValueError('SGLANG_CODE_AUTHORITY_RECORD_INVALID')
    seen = set()
    for row in scope['cases']:
        if (type(row) is not dict or set(row) != {'case_id', 'case_binding_sha256', 'phase',
                'field_index', 'request_hmac_sha256', 'native_request_hmac_sha256', 'decision',
                'module', 'class_name', 'source_sha256', 'code_sha256', 'recording_name',
                'recording_sha256', 'call_seq', 'return_seq', 'entered_ns', 'return_event_ns',
                'refusal'}
                or type(row['case_id']) is not str or CASE_ID.fullmatch(row['case_id']) is None
                or row['case_id'] in seen or not _hash(row['case_binding_sha256'])
                or row['phase'] not in {'before', 'after', 'challenge'}
                or not _uint(row['field_index'], 0, 7)
                or any(not _hash(row[key]) for key in ('request_hmac_sha256', 'native_request_hmac_sha256'))
                or row['decision'] not in DECISIONS):
            raise ValueError('SGLANG_CODE_AUTHORITY_RECORD_INVALID')
        seen.add(row['case_id'])
        if row['decision'] == 'consumed':
            if (type(row['module']) is not str or MODULE.fullmatch(row['module']) is None
                    or type(row['class_name']) is not str or not row['class_name'].isidentifier()
                    or not _hash(row['source_sha256']) or not _hash(row['code_sha256'])
                    or type(row['recording_name']) is not str
                    or not re.fullmatch(r'pid-\d+-\d+\.jsonl', row['recording_name'])
                    or not _hash(row['recording_sha256'])
                    or not _integer(row['call_seq'], 1) or not _integer(row['return_seq'], 1)
                    or row['call_seq'] >= row['return_seq']
                    or not _integer(row['entered_ns'], 1) or not _integer(row['return_event_ns'], 1)
                    or row['entered_ns'] > row['return_event_ns'] or row['refusal'] is not None):
                raise ValueError('SGLANG_CODE_AUTHORITY_RECORD_INVALID')
        elif row['decision'] == 'refused':
            refusal = row['refusal']
            if (any(row[key] is not None for key in ('module', 'class_name', 'source_sha256',
                    'code_sha256', 'recording_name', 'recording_sha256', 'call_seq', 'return_seq',
                    'entered_ns', 'return_event_ns'))
                    or type(refusal) is not dict
                    or set(refusal) != {'policy_sha256', 'reason_code', 'rule_id', 'at_ns'}
                    or not _hash(refusal['policy_sha256'])
                    or type(refusal['reason_code']) is not str or not refusal['reason_code']
                    or len(refusal['reason_code']) > 128
                    or refusal['rule_id'] is not None
                    and (type(refusal['rule_id']) is not str or len(refusal['rule_id']) > 128)
                    or not _integer(refusal['at_ns'], 1)):
                raise ValueError('SGLANG_CODE_AUTHORITY_RECORD_INVALID')
        elif any(row[key] is not None for key in ('module', 'class_name', 'source_sha256',
                'code_sha256', 'recording_name', 'recording_sha256', 'call_seq', 'return_seq',
                'entered_ns', 'return_event_ns', 'refusal')):
            raise ValueError('SGLANG_CODE_AUTHORITY_RECORD_INVALID')
    if not set(scope['memberships']) <= seen:
        raise ValueError('SGLANG_CODE_AUTHORITY_RECORD_INVALID')
    for case_id, value in scope['memberships'].items():
        if (type(value) is not dict or set(value) != {'scope_sha256', 'record_sha256'}
                or any(not _hash(item) for item in value.values())):
            raise ValueError('SGLANG_CODE_AUTHORITY_RECORD_INVALID')
    scope['authentication'] = deepcopy(authentication)
    return scope


def validate_record(record, *, approval, key):
    scope = _record_scope(record, approval=approval)
    authentication = scope.pop('authentication')
    origin_authentication.verify_scope(scope, authentication, key, schema=RECORD_AUTH_SCHEMA)
    scope['authentication'] = authentication
    return scope


def prepare_worker_record(*, approval, source_original_sha256, worker, memberships, cases, key):
    scope = {'schema': RECORD_SCHEMA, 'version': approval['version'],
             'approval_sha256': sha256_hex(canonical_json(approval)),
             'approval_revision': approval['revision'],
             'target_sha256': approval['target_sha256'], 'image_sha256': approval['image_sha256'],
             'source_manifest_sha256': approval['source_manifest_sha256'],
             'runtime_policy_sha256': approval['runtime_policy_sha256'],
             'principal_sha256': approval['principal_sha256'],
             'source_original_sha256': source_original_sha256, 'worker': deepcopy(worker),
             'memberships': deepcopy(memberships), 'cases': deepcopy(cases)}
    scope['authentication'] = origin_authentication.sign_scope(scope, key, schema=RECORD_AUTH_SCHEMA)
    return scope


class SglangReuseACodeAuthority:
    """Typed issuer approval + worker record; never file-loads JSON authority."""

    def __init__(self, *, approval, worker_record, issuer_key, worker_key, now=None):
        if type(issuer_key) is not bytes or type(worker_key) is not bytes:
            raise ValueError('SGLANG_CODE_AUTHORITY_KEY_REQUIRED')
        self.approval = validate_approval(approval, key=issuer_key, now=now)
        self.worker_record = validate_record(worker_record, approval=self.approval, key=worker_key)
        self.approval_sha256 = sha256_hex(canonical_json(approval))
        self.worker_record_sha256 = sha256_hex(canonical_json(worker_record))
        self.cases = {row['case_id']: row for row in self.worker_record['cases']}
        self.consumed = {}
        self.unverified = {}
        self.plan = None
        self.expected = None

    def bind_plan(self, plan, *, expected):
        self.plan = plan
        self.expected = deepcopy(expected)

    def _case(self, case_id, *, case_binding_sha256):
        row = self.cases.get(case_id)
        if row is None or row['case_binding_sha256'] != case_binding_sha256:
            return None
        return row

    def verify_capture(self, *, candidates, original_reference, membership, field_capture,
                       case_id, case_binding_sha256, candidate_sha256, source_original_sha256):
        """Return the typed capture only for one exact worker-consumed call."""
        try:
            if (type(field_capture) is not SglangReuseAFieldCapture
                    or type(candidates) is not dict
                    or candidates.get('schema') != 'guard-sglang-normal-code-candidates/1'
                    or candidates.get('version') != self.approval['version']
                    or candidates.get('source_original_sha256') != source_original_sha256
                    or self.worker_record['source_original_sha256'] != source_original_sha256
                    or original_reference.get('input_packet_sha256') != source_original_sha256
                    or type(membership) is not dict or case_id not in self.worker_record['memberships']
                    or membership.get('capture', {}).get('scope_sha256')
                        != self.worker_record['memberships'][case_id]['scope_sha256']
                    or membership.get('capture', {}).get('record_sha256')
                        != self.worker_record['memberships'][case_id]['record_sha256']):
                raise ValueError('SGLANG_CODE_AUTHORITY_BINDING_INVALID')
            row = self._case(case_id, case_binding_sha256=case_binding_sha256)
            if row is None or row['decision'] != 'consumed':
                raise ValueError('SGLANG_CODE_AUTHORITY_CASE_NOT_CONSUMED')
            selected = [item for item in candidates['cases'] if item['case_id'] == case_id]
            if len(selected) != 1 or selected[0]['candidate_sha256'] != candidate_sha256:
                raise ValueError('SGLANG_CODE_AUTHORITY_CANDIDATE_CHANGED')
            calls = selected[0]['python_code_candidates']
            if len(calls) != 1:
                raise ValueError('SGLANG_CODE_AUTHORITY_SINGLE_CALL_REQUIRED')
            call = calls[0]
            if (row['module'], row['class_name'], row['source_sha256'], row['code_sha256'],
                    row['recording_name'], row['recording_sha256'], row['call_seq'],
                    row['return_seq'], row['entered_ns'], row['return_event_ns']) != (
                    call['module'], call['class_name'], call['source_sha256'], call['code_sha256'],
                    call['runner_source_reference']['recording_name'],
                    call['runner_source_reference']['recording_sha256'],
                    call['runner_source_reference']['call_seq'],
                    call['runner_source_reference']['return_seq'],
                    call['entered_ns'], call['return_event_ns']):
                raise ValueError('SGLANG_CODE_AUTHORITY_CALL_CHANGED')
            if call['process_context'] != self.worker_record['worker']:
                raise ValueError('SGLANG_CODE_AUTHORITY_WORKER_CHANGED')
            revision = self.approval['approved_sources'].get(row['source_sha256'])
            if revision is None:
                raise ValueError('SGLANG_CODE_AUTHORITY_SOURCE_NOT_APPROVED')
            receipt = {'approval_sha256': self.approval_sha256,
                       'approval_revision': self.approval['revision'],
                       'worker_record_sha256': self.worker_record_sha256,
                       'case_id': case_id, 'case_binding_sha256': case_binding_sha256,
                       'candidate_sha256': candidate_sha256,
                       'source_original_sha256': source_original_sha256,
                       'source_sha256': row['source_sha256'], 'code_sha256': row['code_sha256'],
                       'approved_revision': revision}
            capture = SglangReuseAApprovedCodeCapture(
                version=self.approval['version'], case_binding_sha256=case_binding_sha256,
                scope_sha256=candidates['scope_sha256'], candidate_sha256=candidate_sha256,
                source_original_sha256=source_original_sha256,
                image_sha256=self.approval['image_sha256'],
                runtime_policy_sha256=self.approval['runtime_policy_sha256'],
                principal_sha256=self.approval['principal_sha256'],
                approved_source_sha256=row['source_sha256'],
                verification_receipt_sha256=sha256_hex(canonical_json(receipt)))
            self.consumed[case_id] = receipt
            return capture
        except Exception:
            self.unverified[case_id] = 'code_authority_case_unqualified'
            return None

    def snapshot(self):
        plan_cases = {} if self.plan is None else {name: {'index': index, 'phase': phase}
            for name, (index, phase) in self.plan.cases.items()}
        cases = []
        missing = []
        unexpected = sorted(set(self.cases) - set(plan_cases)) if plan_cases else []
        for name, expected in plan_cases.items():
            row = self.cases.get(name)
            if row is None:
                missing.append(name)
                cases.append({'case_id': name, 'phase': expected['phase'], 'state': 'not_observed',
                    'reason': 'worker_code_record_case_missing'})
                continue
            try:
                wanted_binding = case_binding(self.plan, name, self.expected)
            except (AttributeError, KeyError, TypeError, ValueError):
                wanted_binding = None
            if (row['phase'] != expected['phase'] or row['field_index'] != expected['index']
                    or wanted_binding is not None and row['case_binding_sha256'] != wanted_binding):
                missing.append(name)
                cases.append({'case_id': name, 'phase': expected['phase'], 'state': 'not_observed',
                    'reason': 'worker_code_record_case_not_in_plan'})
                continue
            state = row['decision']
            cases.append({'case_id': name, 'phase': row['phase'], 'state': state,
                'source_sha256': row['source_sha256'], 'code_sha256': row['code_sha256'],
                'approved_revision': None if row['source_sha256'] is None else
                    self.approval['approved_sources'].get(row['source_sha256']),
                'refusal_policy_sha256': None if row['refusal'] is None else row['refusal']['policy_sha256'],
                'refusal_reason_code': None if row['refusal'] is None else row['refusal']['reason_code'],
                'normal_capture_verified': name in self.consumed})
        normal = [row for row in cases if row['phase'] != 'challenge']
        return {'schema': JOIN_SCHEMA,
                'approval_sha256': self.approval_sha256,
                'approval_revision': self.approval['revision'],
                'worker_record_sha256': self.worker_record_sha256,
                'approved_revisions': list(self.approval['approved_revisions']),
                'approved_sources': dict(self.approval['approved_sources']),
                'bound_plan_sha256': None if self.plan is None else self.plan.scope_sha,
                'cases': cases, 'missing_cases': missing, 'unexpected_cases': unexpected,
                'normal_cases': len(normal), 'normal_consumed': sum(row['state'] == 'consumed' for row in normal),
                'normal_refused': sum(row['state'] == 'refused' for row in normal),
                'normal_not_observed': sum(row['state'] == 'not_observed' for row in normal),
                'all_plan_cases_bound': bool(plan_cases) and not missing and not unexpected,
                'actual_worker_code_use_verified': bool(plan_cases and not missing and not unexpected
                    and all(row['state'] == 'consumed' and row['normal_capture_verified'] for row in normal)),
                'refusal_originals_observed': any(row['state'] == 'refused' for row in cases),
                'verification_limits': ['signature_possession_is_not_organizational_authority',
                    'worker_call_original_is_not_embedded_in_this_join',
                    'device_and_weight_execution_not_verified'],
                'producer_authenticated': False, 'device_execution_verified': False,
                'weight_revision_verified': False, 'whole_scope_complete': False}


def load_code_authority(*, approval_path, approval_sha256, record_path, record_sha256,
                        environ, now=None):
    """Read the two selected originals with their pins and both role keys."""
    from guard.adapters.vllm_file_read_sensor import dependency
    if type(environ) is not dict:
        raise ValueError('SGLANG_CODE_AUTHORITY_KEY_REQUIRED')
    keys = {}
    for role, name in KEY_ENV.items():
        value = environ.get(name)
        if type(value) is not str:
            raise ValueError('SGLANG_CODE_AUTHORITY_KEY_REQUIRED')
        keys[role] = value.encode()
    approval = strict_json(dependency(str(Path(approval_path)), approval_sha256), limit=262144)
    record = strict_json(dependency(str(Path(record_path)), record_sha256), limit=262144)
    return SglangReuseACodeAuthority(approval=approval, worker_record=record,
        issuer_key=keys['issuer'], worker_key=keys['worker'], now=now)


__all__ = ['APPROVAL_SCHEMA', 'KEY_ENV', 'RECORD_SCHEMA', 'JOIN_SCHEMA',
           'SglangReuseACodeAuthority', 'load_code_authority', 'prepare_approval',
           'prepare_worker_record', 'validate_approval', 'validate_record']
