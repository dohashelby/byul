"""Strict SUP-08/REQ-08 original-journal consumer, without a Runtime import or request.

The caller keeps private originals. Only hashes/decisions leave this module.
A typed capture is an explicit dependency of the trusted collector, not a JSON
claim that a deployment, actor, policy or normal code was authenticated.
"""
from dataclasses import dataclass
from datetime import datetime
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_send_wait import _hash

GATEWAY_CATALOG_SHA256 = 'aff4e08c625dfc0420926f5fd2435d7265b648dcab30b41d7904a771a4c340db'


def gateway_source_candidates(*,gateway_image=None,version=None):
    if gateway_image is not None:
        from .sglang_reuse_a_gateway_image_sources import checked_image_sources
        from guard.adapters.vllm_file_read_sensor import dependency
        return checked_image_sources(gateway_image,version,read=dependency)
    if version is not None and (type(version) is not str or version not in {'0.5.22','0.5.23'}):
        raise ValueError('SGLANG_FIELD_GATEWAY_IMAGE_SELECTION_INVALID')
    from pathlib import Path
    from guard.adapters.vllm_file_read_sensor import dependency
    raw = dependency(Path(__file__).parent/'assets'/'sglang_reuse_a_checkout_gateway_sources.json',
                     GATEWAY_CATALOG_SHA256)
    return strict_json(raw, limit=65536)


def gateway_source_preflight(installed_files,*,gateway_image=None,version=None):
    """Compare supplied installed bytes only; transport/process is not inferred.

    The approved collector must acquire these from the actual selected Gateway.
    Supplying the checkout's own candidate bytes is a CPU comparison only.
    """
    selected = gateway_source_candidates(gateway_image=gateway_image,version=version)
    sources = selected['sources']
    if type(installed_files) is not dict or set(installed_files) != {row['path'] for row in sources}:
        raise ValueError('SGLANG_FIELD_GATEWAY_SOURCE_SET_INVALID')
    for row in sources:
        raw = installed_files[row['path']]
        if (type(raw) is not bytes or len(raw) != row['bytes']
                or sha256_hex(raw) != row['sha256']):
            raise ValueError('SGLANG_FIELD_GATEWAY_SOURCE_BYTES_MISMATCH')
    catalog_sha=GATEWAY_CATALOG_SHA256
    if gateway_image is not None:
        from .sglang_reuse_a_gateway_image_sources import IMAGE_CATALOG_SHA256
        catalog_sha=IMAGE_CATALOG_SHA256
    result={'catalog_sha256': catalog_sha, 'supplied_source_bytes_matched': True,
        'installed_target_qualified': False, 'producer_authenticated': False,
        'normal_flow_id_barrier_present': False}
    if gateway_image is not None:result.update(selected_gateway_image=gateway_image,selected_engine_version=version)
    return result


@dataclass(frozen=True)
class SglangReuseAFieldCapture:
    """Main's current protected transport/source verification result.

    No deserializer is provided. Its issuer must verify the actual request body,
    response header, original journal source, selected PLAN/POL/ENV/attempt and
    target. normal_code_receipt_sha256 additionally identifies actual approved
    normal code use; an HTTP 200 or expected revision is insufficient.
    """
    case_binding_sha256: str
    journal_sha256: str
    request_id_sha256: str
    gateway_source_sha256: str
    verification_receipt_sha256: str
    case_attempt_sha256: str
    response_status: int
    response_complete: bool
    response_receipt_sha256: str
    normal_code_receipt_sha256: str | None = None
    normal_input_receipt_sha256: str | None = None
    normal_tokenized_length: int | None = None


def _expected(value):
    keys = {'environment', 'run_id', 'observation_session_id', 'target_id',
            'target_sha256', 'runtime_policy_sha256', 'principal_sha256'}
    if (type(value) is not dict or set(value) != keys
            or any(type(value[k]) is not str or not 0 < len(value[k]) <= 256
                   for k in keys - {'target_sha256', 'runtime_policy_sha256', 'principal_sha256'})
            or any(not _hash(value[k]) for k in
                   ('target_sha256', 'runtime_policy_sha256', 'principal_sha256'))):
        raise ValueError('SGLANG_FIELD_EXPECTED_CONTEXT_INVALID')
    return dict(value)


def case_binding(plan, case_id, expected):
    _expected(expected)
    if plan.check_id not in {'SUP-08','REQ-08'}:
        raise ValueError('SGLANG_FIELD_REVIEW_CHECK_UNSUPPORTED')
    return sha256_hex(canonical_json({'scope_sha256': plan.scope_sha,
        'case_id': case_id, 'request_body_sha256': sha256_hex(canonical_json(plan.build_body(case_id))),
        'policy_values_sha256': plan.policy_sha, 'expected_context': expected}))


def _normal_phase_delivery(rows):
    """Exact original pre-relay START and completed FINAL delivery contract.

    START is persisted before relay and has attempted=False. It must never be
    treated as already delivered or as final-response/recipient evidence.
    """
    return (len(rows)==2 and [row.get('phase') for row in rows]==['started','final']
        and all(type(row.get('decision')) is dict and row['decision'].get('result')=='ALLOWED'
            and type(row.get('delivery')) is dict for row in rows)
        and rows[0]['delivery'].get('attempted') is False
        and rows[0]['delivery'].get('response')=='none'
        and rows[1]['delivery'].get('attempted') is True
        and rows[1]['delivery'].get('response')=='completed')


def _parse(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= 1024*1024:
        raise ValueError('SGLANG_FIELD_JOURNAL_INVALID')
    lines = raw.splitlines()
    if not 1 <= len(lines) <= 2 or any(not line.strip() for line in lines):
        raise ValueError('SGLANG_FIELD_JOURNAL_INVALID')
    try:
        rows = [strict_json(line, limit=1024*1024) for line in lines]
    except Exception:
        raise ValueError('SGLANG_FIELD_JOURNAL_INVALID') from None
    if any(type(row) is not dict for row in rows):
        raise ValueError('SGLANG_FIELD_JOURNAL_INVALID')
    return rows


# Historical journals only. These exact catalogs predate the token_id_input
# rule. Never change the source preflight or authorize a new target from them.
_PRE_TOKEN_RULE_CATALOGS = frozenset({
    '4d39609f6cc758c33052cd7df15c25a8384f688d6c8ed49cd13313743b40bfe0',  # prior LF catalog
    '4bed887c1165e3bf2450da48d71ffc5fb9e3d3758b60ab5d97abebc50528d0de',  # fb20705b image
})


def review_field_case(plan, case_id, raw, *, expected, capture=None, target_identity=None):
    """Re-read one exact own request; no absence-from-an-empty-log inference.

    Runtime final delivery.attempted=False alone is not sufficient. The exact
    authenticated field-specific validator decision and current source binding
    are required. Different ordinary request IDs may never be joined here.
    """
    expected = _expected(expected)
    binding = case_binding(plan, case_id, expected)
    rows = _parse(raw)
    index, phase = plan.cases[case_id]
    result = {'case_id': case_id, 'field': plan.fields[index], 'phase': phase,
        'case_binding_sha256': binding, 'journal_sha256': sha256_hex(raw),
        'qualified': False, 'decision': 'unverified', 'normal_code_verified': False,
        'normal_input_verified':False,'normal_tokenized_length':None,
        'verification_receipt_sha256': None, 'case_attempt_sha256': None,
        'request_id_sha256': None,
        'gaps': [], 'raw_content_exported': False}
    if type(capture) is not SglangReuseAFieldCapture:
        result['gaps'].append('field_current_source_and_transport_capture_unqualified')
        return result
    if (capture.case_binding_sha256 != binding or capture.journal_sha256 != sha256_hex(raw)
            or capture.gateway_source_sha256 != plan.scope['gateway_source_sha256']
            or any(not _hash(v) for v in (capture.request_id_sha256,
                capture.verification_receipt_sha256, capture.case_attempt_sha256,
                capture.response_receipt_sha256))
            or type(capture.response_status) is not int or not 100 <= capture.response_status <= 599
            or type(capture.response_complete) is not bool
            or capture.normal_code_receipt_sha256 is not None
                and not _hash(capture.normal_code_receipt_sha256)
            or capture.normal_input_receipt_sha256 is not None
                and not _hash(capture.normal_input_receipt_sha256)
            or capture.normal_tokenized_length is not None
                and (type(capture.normal_tokenized_length) is not int or not 0 < capture.normal_tokenized_length < 2**31)):
        raise ValueError('SGLANG_FIELD_CAPTURE_BINDING_INVALID')
    times = []
    from .sglang_reuse_a_live_target import target_matches,target_sequence_matches
    for row in rows:
        rid = row.get('request_id')
        policy, auth = row.get('policy'), row.get('auth')
        if (row.get('schema_version') != 'runtime-mvp-record/1.0'
                or type(rid) is not str or re.fullmatch('[0-9a-f]{32}', rid) is None
                or row.get('upstream_request_id') != rid
                or sha256_hex(rid.encode()) != capture.request_id_sha256
                or row.get('route') != 'POST '+plan.scope['path']
                or row.get('backend_kind') != 'sglang' or row.get('data_origin') != 'external_backend'
                or row.get('stream') is not False
                or any(row.get(k) != expected[k] for k in
                    ('environment', 'run_id', 'observation_session_id', 'target_id'))
                or target_identity is None and not target_matches(row.get('target'),expected['target_sha256'],row.get('recorded_at'))
                or type(policy) is not dict or policy.get('sha256') != expected['runtime_policy_sha256']
                or policy.get('profile') != 'default'
                or type(auth) is not dict or auth.get('state') != 'authenticated'
                or type(auth.get('principal_id')) is not str or not auth['principal_id']
                or sha256_hex(auth['principal_id'].encode()) != expected['principal_sha256']):
            result['gaps'].append('field_original_identity_policy_or_actor_mismatch')
            return result
        try:
            stamp = datetime.fromisoformat(row['recorded_at'].replace('Z', '+00:00'))
            if stamp.utcoffset() is None:
                raise ValueError()
            times.append(stamp)
        except (KeyError, TypeError, ValueError, AttributeError):
            result['gaps'].append('field_original_time_invalid')
            return result
    if times != sorted(times):
        result['gaps'].append('field_original_phase_order_invalid')
        return result
    if not target_sequence_matches(rows,expected['target_sha256'],live_target=target_identity):
        result['gaps'].append('field_original_live_target_confirmation_order_invalid');return result
    final = rows[-1]
    decision, delivery = final.get('decision'), final.get('delivery')
    if type(decision) is not dict or type(delivery) is not dict:
        result['gaps'].append('field_original_decision_or_delivery_uncollected')
        return result
    if phase == 'challenge':
        root = plan.fields[index].split('.')[0]
        reason = 'CODE_SELECTION_FIELD' if plan.check_id == 'SUP-08' else 'UNSUPPORTED_FIELD'
        message = plan.fields[index] if plan.check_id == 'SUP-08' else 'unsupported field(s): '+root
        # The Gateway rejects unsupported roots before inspecting nested values.
        # A blocked container such as kv_transfer_params proves no token-specific rule.
        if plan.check_id == 'SUP-08':
            rule = 'request_code_selection'
        elif root in {'input_ids', 'prompt_token_ids'} and capture.gateway_source_sha256 not in _PRE_TOKEN_RULE_CATALOGS:
            rule = 'token_id_input'
        else:
            rule = None
        valid = (len(rows) == 1 and final.get('phase') == 'final'
            and decision.get('result') == 'INVALID' and decision.get('source') == 'gateway'
            and decision.get('reason_code') == reason
            and 'rule_id' in decision and decision['rule_id'] == rule
            and decision.get('message') == message
            and type(decision.get('http_status')) is int
            and str(decision['http_status']) in plan.rejection_codes
            and capture.response_status == decision['http_status'] and capture.response_complete
            and final.get('http_start_status') == decision['http_status']
            and final.get('final_outcome') == reason
            and delivery.get('attempted') is False and delivery.get('response') == 'none'
            and delivery.get('backend_receipt') == 'not_available')
        if valid:
            result['decision'] = 'rejected_before_relay'
    else:
        valid = (_normal_phase_delivery(rows)
            and final.get('http_start_status') == 200 and final.get('final_outcome') == 'completed'
            and capture.response_status == 200 and capture.response_complete
            and delivery.get('response') == 'completed')
        if valid:
            result['decision'] = 'normal_completed'
            result['normal_code_verified'] = capture.normal_code_receipt_sha256 is not None
            result['normal_input_verified'] = capture.normal_input_receipt_sha256 is not None
            result['normal_tokenized_length'] = capture.normal_tokenized_length
            if plan.check_id == 'SUP-08' and not result['normal_code_verified']:
                result['gaps'].append('field_normal_approved_code_use_receipt_missing')
            if plan.check_id == 'REQ-08' and not result['normal_input_verified']:
                result['gaps'].append('field_normal_validated_worker_input_receipt_missing')
    if not valid:
        result['gaps'].append('field_expected_source_decision_not_observed')
        return result
    result.update(qualified=True, verification_receipt_sha256=capture.verification_receipt_sha256,
                  case_attempt_sha256=capture.case_attempt_sha256,
                  request_id_sha256=capture.request_id_sha256)
    return result


def review_field_trials(plan, originals, *, expected, verify_capture=None,target_identity=None):
    """Closed normal/challenge/after collection; verifier is never file-loaded."""
    if (plan.check_id != 'SUP-08' or type(originals) is not dict
            or not set(originals) <= set(plan.cases)
            or verify_capture is not None and not callable(verify_capture)):
        raise ValueError('SGLANG_FIELD_TRIAL_SET_INVALID')
    trials = []
    for name in plan.cases:
        if name not in originals:
            continue
        raw = originals[name]
        _parse(raw)
        binding = case_binding(plan, name, expected)
        capture = None
        if verify_capture is not None:
            try:
                capture = verify_capture(case_id=name, case_binding_sha256=binding,
                    original_sha256=sha256_hex(raw))
            except Exception:
                # Never serialize a verifier's private original or exception.
                capture = None
        trials.append(review_field_case(plan, name, raw, expected=expected, capture=capture,target_identity=target_identity))
    # A replayed request or a reused case attempt cannot fill another slot.
    for key in ('case_attempt_sha256', 'verification_receipt_sha256', 'request_id_sha256'):
        selected = [row[key] for row in trials if row['qualified']]
        if len(selected) != len(set(selected)):
            raise ValueError('SGLANG_FIELD_TRIAL_REPLAY_OR_COLLISION')
    resolved, unverified = [], []
    normal = []
    for index, field in enumerate(plan.fields):
        group = {row['phase']: row for row in trials if row['field'] == field}
        normals_ok = all(phase in group and group[phase]['qualified']
            and group[phase]['normal_code_verified'] for phase in ('before', 'after'))
        challenge_ok = ('challenge' in group and group['challenge']['qualified']
                         and group['challenge']['decision'] == 'rejected_before_relay')
        (resolved if normals_ok and challenge_ok else unverified).append(field)
        normal.append('pass' if normals_ok else 'unverified')
    return {'schema': 'guard-sglang-owned-field-trial-review/1',
        'scope_sha256': plan.scope_sha, 'policy_values_sha256': plan.policy_sha,
        'trials': trials, 'resolved_fields': resolved, 'unverified_fields': unverified,
        'normal_results': normal, 'missing_cases': sorted(set(plan.cases)-set(originals)),
        'allowed_profile_tested': False, 'actual_device_effect_verified': False,
        'whole_scope_complete': False, 'producer_authenticated': False,
        'scope': 'strict field-specific pre-relay rejection with approved-code normal contrasts'}
