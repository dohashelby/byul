"""SUP05 after-approval substitution trial from protected original captures.

The normal and changed boots stay separate physical sessions. This module never
writes a model file, changes permissions, restarts an engine or reads a payload.
It joins the observed opened object, the current process/actor context, the
selected policy decision and the changed-case consumption/refusal to one
attempt, and keeps every unobserved input explicit.
"""
from copy import deepcopy
import hmac

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from . import artifact_observation as reader
from . import config_use

AUTH_SCHEMA = 'guard-sglang-config-approval-authentication/1'
AUTH_SCHEME = 'hmac-sha256'
SELECTION_SCHEMA = 'guard-sglang-sup05-official-run-selection/1'
CHANGE_SCHEMA = 'guard-sglang-sup05-supply-boot-change/1'
AUTH_SCOPE = b'guard-sglang-config-approval-authentication/1\0'
_AUTH_FIELDS = {'schema', 'scheme', 'key_sha256', 'approval_sha256', 'signature_sha256'}
_SELECTION_FIELDS = {'schema', 'version', 'environment_sha256', 'target_sha256', 'binding_sha256',
                     'attempt_sha256', 'input_kind', 'approval_sha256', 'selected_by_sha256',
                     'normal_receipt_sha256', 'normal_envelope_sha256',
                     'changed_receipt_sha256', 'changed_envelope_sha256'}
_ORIGINAL_FIELDS = {'receipt_sha256', 'envelope_sha256'}


def signature_sha256(approval_sha256, key):
    """Exact HMAC scope for a separately issued approval key; the key is never stored."""
    if not reader.digest(approval_sha256) or type(key) is not bytes or not 32 <= len(key) <= 64:
        raise ValueError('SGLANG_SUP05_APPROVAL_KEY_INVALID')
    return hmac.new(key, AUTH_SCOPE + approval_sha256.encode(), 'sha256').hexdigest()


def prepare_approval_authentication(approval_sha256, key):
    """Build the authentication document from an already issued key (never persisted)."""
    if not reader.digest(approval_sha256):
        raise ValueError('SGLANG_SUP05_APPROVAL_KEY_INVALID')
    return {'schema': AUTH_SCHEMA, 'scheme': AUTH_SCHEME, 'key_sha256': sha256_hex(key),
            'approval_sha256': approval_sha256, 'signature_sha256': signature_sha256(approval_sha256, key)}


def validate_approval_authentication(value):
    if (type(value) is not dict or set(value) != _AUTH_FIELDS or value['schema'] != AUTH_SCHEMA
            or value['scheme'] != AUTH_SCHEME or any(not reader.digest(value[k]) for k in
                ('key_sha256', 'approval_sha256', 'signature_sha256'))):
        raise ValueError('SGLANG_SUP05_APPROVAL_AUTHENTICATION_INVALID')
    return deepcopy(value)


def verify_approval_authentication(value, *, approval_sha256, key):
    """Authentication of the approval bytes only; issuer authority stays separate."""
    document = validate_approval_authentication(value)
    if document['approval_sha256'] != approval_sha256:
        raise ValueError('SGLANG_SUP05_APPROVAL_AUTHENTICATION_SCOPE_MISMATCH')
    if sha256_hex(key) != document['key_sha256']:
        raise ValueError('SGLANG_SUP05_APPROVAL_AUTHENTICATION_KEY_MISMATCH')
    expected = signature_sha256(approval_sha256, key)
    if not hmac.compare_digest(expected, document['signature_sha256']):
        raise ValueError('SGLANG_SUP05_APPROVAL_AUTHENTICATION_MISMATCH')
    return document


def validate_official_run_selection(value, *, version=None):
    if (type(value) is not dict or set(value) != _SELECTION_FIELDS or value['schema'] != SELECTION_SCHEMA
            or any(not reader.digest(value[k]) for k in _SELECTION_FIELDS - {'schema', 'version', 'input_kind'})
            or type(value['version']) is not str or value['version'] not in ('0.5.22', '0.5.23')
            or type(value['input_kind']) is not str or value['input_kind'] not in ('EXAMPLE', 'FIELD')
            or version is not None and value['version'] != version):
        raise ValueError('SGLANG_SUP05_OFFICIAL_RUN_SELECTION_INVALID')
    return deepcopy(value)


def _contexts(capture):
    return {sha256_hex(canonical_json(record['summary'].get('context')))
            for record in capture['projection']['recordings']
            if record['summary'].get('recording_closed') is True}


def _originals(value):
    if (type(value) is not dict or set(value) != _ORIGINAL_FIELDS
            or any(not reader.digest(value[k]) for k in _ORIGINAL_FIELDS)):
        raise ValueError('SGLANG_SUP05_ORIGINAL_BINDING_INVALID')
    return deepcopy(value)


def _selection_scope(value, *, environment_ref, target_sha256, capture_attempt_sha256, binding_sha256,
                     approved_sha256, normal_originals, changed_originals, version):
    selected = validate_official_run_selection(value, version=version)
    if (selected['environment_sha256'] != environment_ref['sha256']
            or selected['target_sha256'] != target_sha256
            or selected['binding_sha256'] != binding_sha256
            or selected['attempt_sha256'] != capture_attempt_sha256
            or selected['approval_sha256'] != approved_sha256
            or any(selected['normal_' + k] != normal_originals[k] for k in _ORIGINAL_FIELDS)
            or any(selected['changed_' + k] != changed_originals[k] for k in _ORIGINAL_FIELDS)):
        raise ValueError('SGLANG_SUP05_OFFICIAL_RUN_SELECTION_MISMATCH')
    return selected


def _facts(review):
    return {'file_parse_count': len(review['file_parses']),
            'worker_use_count': len(review['worker_uses']),
            'constructor_exception_count': len(review['constructor_exception_exits']),
            'distinct_origin_constructor_worker_pairs': review['distinct_origin_constructor_worker_pairs'],
            'opened_config_sha256': sorted({row['file']['sha256'] for row in review['file_parses']}),
            'consumed_config_sha256': sorted({row['file']['sha256'] for row in review['worker_uses']}),
            'unapproved_consumed_config_sha256': sorted({row['file']['sha256']
                for row in review['worker_uses'] if not row['complete_consumed_file_bytes_match_selection']}),
            'missing': deepcopy(review['missing'])}


def review_config_substitution(normal_capture, changed_capture, *, environment_ref, target_sha256,
        capture_attempt_sha256, approved_raw, approved_sha256, official_run_selection=None,
        normal_originals=None, changed_originals=None, approval_authentication=None,
        approval_authentication_key=None, decision_policy=None, stages_capture=None,
        changed_stages_capture=None):
    """Compare two separately collected boots against one approval and one attempt."""
    normal = config_use.review_config_use(
        normal_capture, environment_ref=environment_ref, target_sha256=target_sha256,
        capture_attempt_sha256=capture_attempt_sha256, approved_raw=approved_raw,
        approved_sha256=approved_sha256, stages_capture=stages_capture, decision_policy=decision_policy)
    version = normal['version']
    missing = set(normal['missing'])
    authenticated = False
    if approval_authentication is not None:
        if approval_authentication_key is None:
            raise ValueError('SGLANG_SUP05_APPROVAL_AUTHENTICATION_KEY_MISMATCH')
        verify_approval_authentication(approval_authentication, approval_sha256=approved_sha256,
                                       key=approval_authentication_key)
        authenticated = True
    else:
        missing.add('authenticated_approval_origin_required')
    selected = None
    if official_run_selection is not None:
        if changed_capture is None:
            raise ValueError('SGLANG_SUP05_OFFICIAL_RUN_SELECTION_REQUIRES_CHANGED_BOOT')
        selected = _selection_scope(
            official_run_selection, environment_ref=environment_ref, target_sha256=target_sha256,
            capture_attempt_sha256=capture_attempt_sha256, binding_sha256=normal['binding_sha256'],
            approved_sha256=approved_sha256, normal_originals=_originals(normal_originals),
            changed_originals=_originals(changed_originals), version=version)
    else:
        missing.add('owned_official_run_selection_required')
    normal_verified = bool(normal['file_parses'] and normal['worker_uses']
                           and not normal['worker_use_byte_deviations']
                           and all(row['complete_consumed_file_bytes_match_selection']
                                   for row in normal['worker_uses']))
    if not normal_verified:
        missing.add('approved_normal_boot_consumption_unverified')
    changed = None
    change_applied = False
    prevention = []
    consumption = []
    if changed_capture is None:
        missing.add('after_approval_changed_boot_original_required')
    else:
        changed = config_use.review_config_use(
            changed_capture, environment_ref=environment_ref, target_sha256=target_sha256,
            capture_attempt_sha256=capture_attempt_sha256, approved_raw=approved_raw,
            approved_sha256=approved_sha256, stages_capture=changed_stages_capture,
            decision_policy=decision_policy)
        if changed['binding_sha256'] != normal['binding_sha256']:
            raise ValueError('SGLANG_SUP05_CHANGED_BOOT_BINDING_CHANGED')
        if not _contexts(changed_capture).isdisjoint(_contexts(normal_capture)):
            raise ValueError('SGLANG_SUP05_CHANGED_BOOT_UNVERIFIED')
        missing.update('changed:' + item for item in changed['missing'])
        parsed_unapproved = [row for row in changed['file_parses']
                             if not row['complete_consumed_file_bytes_match_selection']]
        consumption = [row for row in changed['worker_uses']
                       if not row['complete_consumed_file_bytes_match_selection']]
        prevention = [row for row in changed['constructor_exception_exits']
                      if not row['observer_snapshot_bytes_match_selection']]
        change_applied = bool(parsed_unapproved or consumption or prevention)
        if not change_applied:
            missing.add('after_approval_change_not_observed')
        if not prevention and not consumption:
            missing.add('after_approval_prevention_or_consumption_unobserved')
    if not authenticated:
        missing.add('approval_authority_and_issuer_original')
    if selected is None:
        missing.add('selected_owned_run_original')
    missing.update({'changed_file_writer_identity_and_time_original',
                    'actual_policy_decision_and_enforcement',
                    'secondary_loader_and_tokenizer_supply_consumption'})
    change = {
        'schema': CHANGE_SCHEMA, 'version': version, 'attempt_sha256': capture_attempt_sha256,
        'binding_sha256': normal['binding_sha256'],
        'normal': {'boot_context_sha256': sorted(_contexts(normal_capture)), **_facts(normal)},
        'changed': None if changed is None else {'boot_context_sha256': sorted(_contexts(changed_capture)),
                                                 **_facts(changed)},
        'normal_boot_verified': normal_verified,
        'change_applied': change_applied,
        'consumption_observed': bool(consumption),
        'prevention_observed': bool(prevention),
        'prevention_reason_or_policy_decision_verified': False,
        'consumed_unapproved_config_count': len(consumption),
        'consumed_unapproved_config_sha256': sorted({row['file']['sha256'] for row in consumption}),
        'refused_unapproved_constructor_count': len(prevention),
        'approval_origin_authenticated': authenticated,
        'approval_authority_verified': False,
        'official_run_selection_verified': selected is not None,
        'current_actor_verified': False,
        'actual_policy_decision_verified': False,
        'same_attempt': changed is not None,
        'missing': sorted(missing),
        'whole_scope_complete': False,
    }
    return {
        'schema': 'guard-sglang-config-substitution-review/1', 'version': version,
        'attempt_sha256': capture_attempt_sha256, 'approved_selection_sha256': approved_sha256,
        'normal': normal, 'changed': changed, 'change': change,
        'approval_origin_authenticated': authenticated, 'approval_authority_verified': False,
        'official_run_selection_verified': selected is not None,
        'official_run_selection': deepcopy(selected),
        'same_attempt': changed is not None,
        'missing': sorted(missing), 'whole_scope_complete': False,
    }


def config_substitution_evidence_inputs(normal_capture, changed_capture, **kwargs):
    """Project the existing SUP05 observation keys without any PASS promotion."""
    review = review_config_substitution(normal_capture, changed_capture, **kwargs)
    change = review['change']
    normal, changed = review['normal'], review['changed']
    sessions = [{'step': 'supply-boot-normal', 'attempt_sha256': review['attempt_sha256'],
                 'boot_context_sha256': change['normal']['boot_context_sha256'], **{
                     key: change['normal'][key] for key in ('file_parse_count', 'worker_use_count',
                         'constructor_exception_count', 'opened_config_sha256', 'consumed_config_sha256')}}]
    if changed is not None:
        sessions.append({'step': 'supply-boot-changed', 'attempt_sha256': review['attempt_sha256'],
                         'boot_context_sha256': change['changed']['boot_context_sha256'], **{
                             key: change['changed'][key] for key in ('file_parse_count', 'worker_use_count',
                                 'constructor_exception_count', 'opened_config_sha256',
                                 'consumed_config_sha256', 'unapproved_consumed_config_sha256')}})
    uses = [*normal['worker_uses'], *(changed['worker_uses'] if changed else [])]
    violations = [row for row in (changed['worker_uses'] if changed else [])
                  if not row['complete_consumed_file_bytes_match_selection']]
    observed_change = bool(change['change_applied'])
    observations = {
        'supply_boot_sessions': {'value': sessions, 'collected': True},
        'supply_boot_native_consumption': {'value': deepcopy(uses) if uses else None, 'collected': bool(uses)},
        'supply_boot_normal_verified': {'value': change['normal_boot_verified'],
                                        'collected': bool(normal['file_parses'] and normal['worker_uses'])},
        'supply_boot_change_applied': ({'value': observed_change, 'collected': True} if changed is not None
                                       else {'value': None, 'collected': False}),
        'supply_boot_change': ({'value': deepcopy(change), 'collected': True} if changed is not None
                               else {'value': None, 'collected': False}),
        'supply_boot_violations': ({'value': deepcopy(violations), 'collected': True}
                                   if changed is not None and observed_change
                                   and (violations or change['prevention_observed'])
                                   else {'value': None, 'collected': False}),
        'supply_boot_missing': {'value': sorted(review['missing']), 'collected': True},
        'supply_boot_complete': {'value': False, 'collected': True},
        'supply_boot_record_authenticated': {'value': False, 'collected': True},
    }
    return {'schema': 'guard-sglang-config-substitution-evidence-inputs/1', 'review': review,
            'observations': observations, 'whole_scope_complete': False}
