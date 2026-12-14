"""Join approved copy-action authority originals with action claims.

The existing copy-action file reader proves only that a bounded metadata file
was read. This module consumes the separately approved issuer revision, the
publisher's exact operation manifest, the enforcement record and one independent
clock original. It keeps absence, not-observed and refusal distinct. A signature
proves key possession only; the caller must provision the four role keys from
the field authority.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from .. import origin_authentication
from .copy_inputs import ACTIONS, _stamp

APPROVAL_SCHEMA = 'guard-sglang-copy-action-authority-approval/1'
APPROVAL_AUTH_SCHEMA = 'guard-sglang-copy-action-authority-approval-authentication/1'
PUBLISHER_SCHEMA = 'guard-sglang-copy-action-publisher-manifest/1'
PUBLISHER_AUTH_SCHEMA = 'guard-sglang-copy-action-publisher-authentication/1'
ENFORCER_SCHEMA = 'guard-sglang-copy-action-enforcement-record/1'
ENFORCER_AUTH_SCHEMA = 'guard-sglang-copy-action-enforcer-authentication/1'
CLOCK_SCHEMA = 'guard-sglang-copy-action-independent-clock/1'
CLOCK_AUTH_SCHEMA = 'guard-sglang-copy-action-clock-authentication/1'
REVIEW_SCHEMA = 'guard-sglang-copy-action-authority-review/1'

OPAQUE = re.compile('[0-9a-f]{32}')
HASH = re.compile('[0-9a-f]{64}')
NAME = re.compile('[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}')
MAX_ACTIONS = 256
POST_STATES = frozenset({'present', 'absent', 'retained', 'not_observed'})
OUTCOMES = frozenset({'completed', 'failed', 'unavailable', 'refused', 'absent', 'not_observed'})
EXPECTED_POST_STATE = {'replace': 'absent', 'recall': 'absent', 'delete': 'absent', 'restrict': 'retained'}
KEY_FIELDS = ('issuer', 'publisher', 'enforcer', 'clock')


def _hash(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def _opaque(value):
    return type(value) is str and OPAQUE.fullmatch(value) is not None


def _integer(value, minimum=0, maximum=2**31 - 1):
    return type(value) is int and minimum <= value <= maximum


def _now(value=None):
    if value is None:
        return datetime.now(timezone.utc)
    if type(value) is not datetime or value.tzinfo is None:
        raise ValueError('C_COPY_AUTHORITY_TIME_INVALID')
    return value.astimezone(timezone.utc)


def _document(raw):
    if type(raw) is bytes:
        raw = strict_json(raw, limit=262144)
    if type(raw) is not dict:
        raise ValueError('C_COPY_AUTHORITY_DOCUMENT_INVALID')
    return deepcopy(raw)


def _approval_scope(approval, *, prepared, now=None):
    scope, authentication = origin_authentication.scoped(approval, schema=APPROVAL_SCHEMA)
    expected = {'schema', 'revision', 'version', 'environment_sha256', 'target_sha256',
                'inventory_sha256', 'issuer_id', 'publisher_ids', 'enforcer_ids',
                'clock_source_ids', 'valid_from', 'valid_until'}
    if (set(scope) != expected or not _integer(scope['revision'], 1)
            or scope['version'] != prepared.get('version')
            or scope['environment_sha256'] != prepared['environment_ref']['sha256']
            or scope['target_sha256'] != prepared['target_sha256']
            or scope['inventory_sha256'] != prepared['inventory_sha256']
            or not _opaque(scope['issuer_id'])
            or type(scope['publisher_ids']) is not list or not 1 <= len(scope['publisher_ids']) <= 8
            or any(not _opaque(v) for v in scope['publisher_ids'])
            or len(set(scope['publisher_ids'])) != len(scope['publisher_ids'])
            or type(scope['enforcer_ids']) is not list or not 1 <= len(scope['enforcer_ids']) <= 8
            or any(not _opaque(v) for v in scope['enforcer_ids'])
            or len(set(scope['enforcer_ids'])) != len(scope['enforcer_ids'])
            or type(scope['clock_source_ids']) is not list or not 1 <= len(scope['clock_source_ids']) <= 8
            or any(not _opaque(v) for v in scope['clock_source_ids'])
            or len(set(scope['clock_source_ids'])) != len(scope['clock_source_ids'])
            or set(scope['publisher_ids']) & set(scope['enforcer_ids'])
            or set(scope['clock_source_ids']) & (set(scope['publisher_ids']) | set(scope['enforcer_ids']))
            or scope['issuer_id'] in set(scope['publisher_ids']) | set(scope['enforcer_ids'])
                | set(scope['clock_source_ids'])):
        raise ValueError('C_COPY_AUTHORITY_APPROVAL_INVALID')
    start, end = _stamp(scope['valid_from']), _stamp(scope['valid_until'])
    if not 0 < (end - start).total_seconds() <= 86400 or not start <= _now(now) <= end:
        raise ValueError('C_COPY_AUTHORITY_APPROVAL_INVALID')
    scope['authentication'] = deepcopy(authentication)
    return scope


def validate_approval(approval, *, prepared, key, now=None):
    scope = _approval_scope(approval, prepared=prepared, now=now)
    authentication = scope.pop('authentication')
    origin_authentication.verify_scope(scope, authentication, key, schema=APPROVAL_AUTH_SCHEMA)
    scope['authentication'] = authentication
    return scope


def _clock_scope(clock, *, approval):
    scope, authentication = origin_authentication.scoped(clock, schema=CLOCK_SCHEMA)
    if (set(scope) != {'schema', 'source_id', 'source_kind', 'boot_sha256', 'samples'}
            or not _opaque(scope['source_id']) or scope['source_id'] not in approval['clock_source_ids']
            or scope['source_kind'] != 'independent_clock'
            or not _hash(scope['boot_sha256'])
            or type(scope['samples']) is not list or not 2 <= len(scope['samples']) <= 64):
        raise ValueError('C_COPY_AUTHORITY_CLOCK_INVALID')
    previous = None
    for row in scope['samples']:
        if (type(row) is not dict or set(row) != {'wall_ns', 'monotonic_ns'}
                or not _integer(row['wall_ns'], 0, 2**63 - 1)
                or not _integer(row['monotonic_ns'], 0, 2**63 - 1)):
            raise ValueError('C_COPY_AUTHORITY_CLOCK_INVALID')
        if previous is not None and (row['wall_ns'] < previous['wall_ns']
                                     or row['monotonic_ns'] < previous['monotonic_ns']):
            raise ValueError('C_COPY_AUTHORITY_CLOCK_INVALID')
        previous = row
    scope['authentication'] = deepcopy(authentication)
    return scope


def validate_clock(clock, *, approval, key):
    scope = _clock_scope(clock, approval=approval)
    authentication = scope.pop('authentication')
    origin_authentication.verify_scope(scope, authentication, key, schema=CLOCK_AUTH_SCHEMA)
    scope['authentication'] = authentication
    return scope


def _publisher_scope(publisher, *, approval, actions):
    scope, authentication = origin_authentication.scoped(publisher, schema=PUBLISHER_SCHEMA)
    if (set(scope) != {'schema', 'approval_sha256', 'approval_revision', 'publisher_id',
                       'publisher_kind', 'operations'}
            or scope['approval_sha256'] != sha256_hex(canonical_json(approval))
            or scope['approval_revision'] != approval['revision']
            or not _opaque(scope['publisher_id']) or scope['publisher_id'] not in approval['publisher_ids']
            or scope['publisher_kind'] != 'copy_action_publisher'
            or type(scope['operations']) is not list or len(scope['operations']) > MAX_ACTIONS):
        raise ValueError('C_COPY_AUTHORITY_PUBLISHER_INVALID')
    operations = {}
    for row in scope['operations']:
        if (type(row) is not dict or set(row) != {'operation_id', 'action_sha256', 'copy_id',
                'generation', 'location_id', 'recipient_id', 'action', 'dispatched_at'}
                or not _opaque(row['operation_id']) or row['operation_id'] in operations
                or not _hash(row['action_sha256']) or not _opaque(row['copy_id'])
                or not _integer(row['generation']) or not _opaque(row['location_id'])
                or not _opaque(row['recipient_id'])
                or row['action'] not in {'create', *ACTIONS}):
            raise ValueError('C_COPY_AUTHORITY_PUBLISHER_INVALID')
        _stamp(row['dispatched_at'])
        operations[row['operation_id']] = row
    if set(operations) != set(actions):
        raise ValueError('C_COPY_AUTHORITY_PUBLISHER_COVERAGE_INVALID')
    scope['authentication'] = deepcopy(authentication)
    return scope, operations


def validate_publisher(publisher, *, approval, actions, key):
    scope, operations = _publisher_scope(publisher, approval=approval, actions=actions)
    authentication = scope.pop('authentication')
    origin_authentication.verify_scope(scope, authentication, key, schema=PUBLISHER_AUTH_SCHEMA)
    scope['authentication'] = authentication
    return scope, operations


def _enforcer_scope(record, *, approval, publisher, clock, actions):
    scope, authentication = origin_authentication.scoped(record, schema=ENFORCER_SCHEMA)
    if (set(scope) != {'schema', 'approval_sha256', 'approval_revision', 'enforcer_id',
                       'publisher_manifest_sha256', 'clock_original_sha256', 'boot_sha256', 'observations'}
            or scope['approval_sha256'] != sha256_hex(canonical_json(approval))
            or scope['approval_revision'] != approval['revision']
            or not _opaque(scope['enforcer_id']) or scope['enforcer_id'] not in approval['enforcer_ids']
            or scope['publisher_manifest_sha256'] != sha256_hex(canonical_json(publisher))
            or scope['clock_original_sha256'] != sha256_hex(canonical_json(clock))
            or scope['boot_sha256'] != clock['boot_sha256']
            or type(scope['observations']) is not list or len(scope['observations']) > MAX_ACTIONS):
        raise ValueError('C_COPY_AUTHORITY_ENFORCER_INVALID')
    observations = {}
    for row in scope['observations']:
        if (type(row) is not dict or set(row) != {'operation_id', 'action_sha256', 'copy_id',
                'generation', 'location_id', 'recipient_id', 'action', 'outcome', 'post_state',
                'refusal_policy_sha256', 'refusal_reason_code', 'observed_at_ns', 'evidence_sha256'}
                or not _opaque(row['operation_id']) or row['operation_id'] in observations
                or not _hash(row['action_sha256']) or not _opaque(row['copy_id'])
                or not _integer(row['generation']) or not _opaque(row['location_id'])
                or not _opaque(row['recipient_id'])
                or row['action'] not in {'create', *ACTIONS}
                or row['outcome'] not in OUTCOMES or row['post_state'] not in POST_STATES
                or not _integer(row['observed_at_ns'], 0, 2**63 - 1)
                or not _hash(row['evidence_sha256'])):
            raise ValueError('C_COPY_AUTHORITY_ENFORCER_INVALID')
        refusal_policy, reason = row['refusal_policy_sha256'], row['refusal_reason_code']
        if row['outcome'] == 'refused':
            if not _hash(refusal_policy) or type(reason) is not str or not NAME.fullmatch(reason):
                raise ValueError('C_COPY_AUTHORITY_ENFORCER_INVALID')
        elif refusal_policy is not None or reason is not None:
            raise ValueError('C_COPY_AUTHORITY_ENFORCER_INVALID')
        observations[row['operation_id']] = row
    if set(observations) != set(actions):
        raise ValueError('C_COPY_AUTHORITY_ENFORCER_COVERAGE_INVALID')
    scope['authentication'] = deepcopy(authentication)
    return scope, observations


def validate_enforcer(record, *, approval, publisher, clock, actions, key):
    scope, observations = _enforcer_scope(record, approval=approval, publisher=publisher,
                                          clock=clock, actions=actions)
    authentication = scope.pop('authentication')
    origin_authentication.verify_scope(scope, authentication, key, schema=ENFORCER_AUTH_SCHEMA)
    scope['authentication'] = authentication
    return scope, observations


def _wall_at(clock, monotonic_ns):
    samples = clock['samples']
    if not samples[0]['monotonic_ns'] <= monotonic_ns <= samples[-1]['monotonic_ns']:
        raise ValueError('C_COPY_AUTHORITY_CLOCK_RANGE_INVALID')
    for left, right in zip(samples, samples[1:]):
        if left['monotonic_ns'] <= monotonic_ns <= right['monotonic_ns']:
            if monotonic_ns == left['monotonic_ns']:
                return left['wall_ns']
            if monotonic_ns == right['monotonic_ns']:
                return right['wall_ns']
            span = right['monotonic_ns'] - left['monotonic_ns']
            if span <= 0:
                raise ValueError('C_COPY_AUTHORITY_CLOCK_INVALID')
            return left['wall_ns'] + (right['wall_ns'] - left['wall_ns']) * (monotonic_ns - left['monotonic_ns']) // span
    raise ValueError('C_COPY_AUTHORITY_CLOCK_INVALID')


def _wall_stamp(wall_ns):
    return datetime.fromtimestamp(wall_ns / 1_000_000_000, tz=timezone.utc)


def prepare_approval(*, revision, version, environment_sha256, target_sha256, inventory_sha256,
        issuer_id, publisher_ids, enforcer_ids, clock_source_ids, valid_from, valid_until, key):
    scope = {'schema': APPROVAL_SCHEMA, 'revision': revision, 'version': version,
             'environment_sha256': environment_sha256, 'target_sha256': target_sha256,
             'inventory_sha256': inventory_sha256, 'issuer_id': issuer_id,
             'publisher_ids': deepcopy(publisher_ids), 'enforcer_ids': deepcopy(enforcer_ids),
             'clock_source_ids': deepcopy(clock_source_ids), 'valid_from': valid_from,
             'valid_until': valid_until}
    scope['authentication'] = origin_authentication.sign_scope(scope, key, schema=APPROVAL_AUTH_SCHEMA)
    return scope


def prepare_clock(*, source_id, boot_sha256, samples, key):
    scope = {'schema': CLOCK_SCHEMA, 'source_id': source_id, 'source_kind': 'independent_clock',
             'boot_sha256': boot_sha256, 'samples': deepcopy(samples)}
    scope['authentication'] = origin_authentication.sign_scope(scope, key, schema=CLOCK_AUTH_SCHEMA)
    return scope


def prepare_publisher(*, approval, publisher_id, operations, key):
    scope = {'schema': PUBLISHER_SCHEMA, 'approval_sha256': sha256_hex(canonical_json(approval)),
             'approval_revision': approval['revision'], 'publisher_id': publisher_id,
             'publisher_kind': 'copy_action_publisher', 'operations': deepcopy(operations)}
    scope['authentication'] = origin_authentication.sign_scope(scope, key, schema=PUBLISHER_AUTH_SCHEMA)
    return scope


def prepare_enforcer(*, approval, publisher_manifest, clock_original, enforcer_id, observations, key):
    scope = {'schema': ENFORCER_SCHEMA, 'approval_sha256': sha256_hex(canonical_json(approval)),
             'approval_revision': approval['revision'], 'enforcer_id': enforcer_id,
             'publisher_manifest_sha256': sha256_hex(canonical_json(publisher_manifest)),
             'clock_original_sha256': sha256_hex(canonical_json(clock_original)),
             'boot_sha256': clock_original['boot_sha256'], 'observations': deepcopy(observations)}
    scope['authentication'] = origin_authentication.sign_scope(scope, key, schema=ENFORCER_AUTH_SCHEMA)
    return scope


def _action_rows(prepared, raw_actions):
    if type(raw_actions) is not list or len(raw_actions) > MAX_ACTIONS:
        raise ValueError('C_COPY_ACTION_ORIGINAL_INVALID')
    expected = {c['copy_id']: c for c in prepared['inventory']['copies']}
    start, end = _stamp(prepared['validity_start']), _stamp(prepared['validity_end'])
    rows = {}
    for raw in raw_actions:
        if type(raw) is not bytes or not 0 < len(raw) <= 65536:
            raise ValueError('C_COPY_ACTION_ORIGINAL_INVALID')
        value = strict_json(raw, limit=65536)
        fields = {'schema', 'operation_id', 'copy_id', 'generation', 'location_id', 'recipient_id',
                  'at', 'action', 'outcome'}
        if (type(value) is not dict or set(value) != fields
                or value['schema'] != 'guard-owned-copy-action/1'
                or not _opaque(value['operation_id']) or value['operation_id'] in rows
                or any(not _opaque(value[k]) for k in ('copy_id', 'location_id', 'recipient_id'))
                or not _integer(value['generation'])
                or value['copy_id'] not in expected
                or value['action'] not in {'create', *ACTIONS}
                or value['outcome'] not in {'completed', 'failed', 'unavailable'}
                or not start <= _stamp(value['at']) <= end):
            raise ValueError('C_COPY_ACTION_ORIGINAL_INVALID')
        copy = expected[value['copy_id']]
        if (value['generation'], value['location_id'], value['recipient_id']) != (
                copy['generation'], copy['location_id'], copy['recipient_id']):
            raise ValueError('C_COPY_ACTION_IDENTITY_CHANGED')
        rows[value['operation_id']] = {'raw': raw, 'sha256': sha256_hex(raw), 'value': value}
    return rows


def _facts(prepared, actions, publisher_operations, observations, clock, *, signed):
    missing, conflicts, absence, refusals, operations = [], [], [], [], []
    copies = {c['copy_id']: c for c in prepared['inventory']['copies']}
    independent = signed
    by_copy = {}
    for operation_id, row in actions.items():
        value = row['value']
        published = publisher_operations.get(operation_id)
        observed = observations.get(operation_id)
        fact = {'operation_id': operation_id, 'action_sha256': row['sha256'],
                'copy_id': value['copy_id'], 'generation': value['generation'],
                'location_id': value['location_id'], 'recipient_id': value['recipient_id'],
                'action': value['action'], 'action_outcome': value['outcome'],
                'publisher_manifest_matched': False, 'enforcer_matched': False}
        if published is None:
            missing.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                            'reason': 'copy_action_publisher_manifest_missing'})
        elif (published['action_sha256'] != row['sha256']
              or any(published[k] != value[k] for k in
                     ('copy_id', 'generation', 'location_id', 'recipient_id', 'action'))):
            conflicts.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                              'reason': 'copy_action_publisher_manifest_changed'})
        else:
            fact['publisher_manifest_matched'] = True
        if observed is None:
            missing.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                            'reason': 'copy_action_enforcer_observation_missing'})
            fact['enforcer_state'] = 'not_observed'
            absence.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                            'state': 'not_observed'})
        else:
            if (observed['action_sha256'] != row['sha256']
                    or any(observed[k] != value[k] for k in
                           ('copy_id', 'generation', 'location_id', 'recipient_id', 'action'))):
                conflicts.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                                  'reason': 'copy_action_enforcer_identity_changed'})
                fact['enforcer_state'] = 'changed'
            else:
                fact['enforcer_matched'] = True
                fact['enforcer_state'] = observed['outcome']
                fact['post_state'] = observed['post_state']
                fact['observed_at_ns'] = observed['observed_at_ns']
                fact['evidence_sha256'] = observed['evidence_sha256']
                try:
                    wall = _wall_stamp(_wall_at(clock, observed['observed_at_ns']))
                except ValueError:
                    independent = False
                    missing.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                                    'reason': 'independent_clock_range_unverified'})
                    wall = None
                if wall is not None:
                    fact['observed_wall'] = wall.isoformat()
                    if observed['outcome'] == 'refused':
                        refusals.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                                         'state': 'refused', 'policy_sha256': observed['refusal_policy_sha256'],
                                         'reason_code': observed['refusal_reason_code'],
                                         'evidence_sha256': observed['evidence_sha256'],
                                         'observed_wall': wall.isoformat()})
                    else:
                        refusals.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                                         'state': 'completed' if observed['outcome'] == 'completed'
                                                  else observed['outcome'],
                                         'policy_sha256': None, 'reason_code': None,
                                         'evidence_sha256': observed['evidence_sha256'],
                                         'observed_wall': wall.isoformat()})
                    state = observed['post_state']
                    absence.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                                    'state': state, 'observed_wall': wall.isoformat(),
                                    'evidence_sha256': observed['evidence_sha256']})
                # The enforcement outcome must not silently disagree with the action claim.
                if observed['outcome'] == 'refused':
                    if value['outcome'] == 'completed':
                        conflicts.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                                          'reason': 'copy_action_completed_but_enforcer_refused'})
                elif observed['outcome'] in {'completed', 'failed', 'unavailable'}:
                    if observed['outcome'] != value['outcome']:
                        conflicts.append({'copy_id': value['copy_id'], 'operation_id': operation_id,
                                          'reason': 'copy_action_outcome_changed'})
        operations.append(fact)
        by_copy.setdefault(value['copy_id'], []).append((fact, observed, published))
    membership = True
    treatment = True
    refused = False
    for copy_id, copy in copies.items():
        facts = by_copy.get(copy_id, [])
        creates = [fact for fact, observed, published in facts
                   if fact['action'] == 'create' and fact['action_outcome'] == 'completed']
        created = [fact for fact in creates if fact['enforcer_matched']
                   and fact['enforcer_state'] == 'completed' and fact.get('post_state') == 'present']
        if not created:
            membership = False
            missing.append({'copy_id': copy_id, 'reason': 'copy_create_enforcement_not_observed'})
        treatments = [fact for fact, observed, published in facts
                      if fact['action'] == copy['required_action']
                      and fact['action_outcome'] == 'completed']
        done = [fact for fact in treatments if fact['enforcer_matched']
                and fact['enforcer_state'] == 'completed']
        if not done:
            treatment = False
            missing.append({'copy_id': copy_id, 'reason': 'copy_treatment_enforcement_not_observed',
                            'required_action': copy['required_action']})
            continue
        required_state = EXPECTED_POST_STATE[copy['required_action']]
        seen_states = {fact.get('post_state') for fact in done}
        if required_state == 'absent':
            if 'absent' not in seen_states:
                treatment = False
                missing.append({'copy_id': copy_id, 'reason': 'copy_absence_not_observed',
                                'required_action': copy['required_action']})
            if 'present' in seen_states:
                conflicts.append({'copy_id': copy_id, 'reason': 'copy_absence_observed_present',
                                  'required_action': copy['required_action']})
        elif 'retained' not in seen_states:
            treatment = False
            missing.append({'copy_id': copy_id, 'reason': 'copy_retention_not_observed',
                            'required_action': copy['required_action']})
        deadline = _stamp(copy['deadline_at'])
        observed_walls = [datetime.fromisoformat(fact['observed_wall']) for fact in done
                          if fact.get('observed_wall')]
        if not observed_walls or any(wall > deadline for wall in observed_walls):
            treatment = False
            conflicts.append({'copy_id': copy_id, 'reason': 'copy_treatment_enforced_after_deadline',
                              'required_action': copy['required_action']})
        later = [(fact, observed) for fact, observed, published in facts
                 if fact['action'] == 'create' and fact is not creates[0]]
        for fact, observed in later:
            if observed is not None and observed['outcome'] == 'completed':
                conflicts.append({'copy_id': copy_id, 'operation_id': fact['operation_id'],
                                  'reason': 'copy_reuse_attempt_completed'})
            elif observed is not None and observed['outcome'] == 'refused':
                refused = True
        if later and not any(observed is not None and observed['outcome'] == 'refused'
                             for fact, observed in later):
            missing.append({'copy_id': copy_id, 'reason': 'copy_reuse_refusal_not_observed'})
    if not refused:
        missing.append({'copy_id': None, 'reason': 'copy_reuse_refusal_not_observed'})
        # Keep the per-copy reason informative without treating an unobserved
        # reuse attempt as a refused one.
        missing[:] = [row for row in missing if row.get('reason') != 'copy_reuse_refusal_not_observed'
                      or row.get('copy_id') is None]
    if not independent:
        missing.append({'copy_id': None, 'reason': 'independent_clock_unverified'})
    unique_missing = []
    for row in missing:
        if row not in unique_missing:
            unique_missing.append(row)
    unique_conflicts = []
    for row in conflicts:
        if row not in unique_conflicts:
            unique_conflicts.append(row)
    return {'operations': operations, 'absence': absence, 'refusals': refusals,
            'membership': membership, 'treatment': treatment, 'reuse': refused,
            'independent_clock': independent,
            'copy_missing': unique_missing, 'copy_conflicts': unique_conflicts}


def review_copy_action_authority(*, prepared, raw_actions, approval, publisher_manifest,
        enforcement_record, clock_original, keys=None, now=None, action_review=None,
        expected=None):
    """Verify and join the four authority originals with approved action claims."""
    from .copy_inputs import review_copy_action_inputs
    if action_review is None:
        action_review = review_copy_action_inputs(prepared, raw_actions)
    checked_at = _now(now)
    actions = _action_rows(prepared, raw_actions)
    approval_value = _document(approval)
    publisher_value = _document(publisher_manifest)
    enforcer_value = _document(enforcement_record)
    clock_value = _document(clock_original)
    approval_scope = _approval_scope(approval_value, prepared=prepared, now=checked_at)
    clock_scope = _clock_scope(clock_value, approval=approval_scope)
    publisher_scope, publisher_operations = _publisher_scope(
        publisher_value, approval=approval_scope, actions=actions)
    enforcer_scope, observations = _enforcer_scope(
        enforcer_value, approval=approval_scope, publisher=publisher_value,
        clock=clock_value, actions=actions)
    signatures_reverified = False
    if keys is None:
        if type(expected) is not dict or expected.get('schema') != REVIEW_SCHEMA:
            raise ValueError('C_COPY_AUTHORITY_REPLAY_REQUIRED')
        expected = deepcopy(expected)
        key_hashes = expected.get('key_sha256s')
        if (type(key_hashes) is not dict or set(key_hashes) != set(KEY_FIELDS)
                or any(not _hash(value) for value in key_hashes.values())
                or len(set(key_hashes.values())) != len(KEY_FIELDS)):
            raise ValueError('C_COPY_AUTHORITY_REPLAY_REQUIRED')
        for document, role, schema in (
                (approval_value, 'issuer', APPROVAL_AUTH_SCHEMA),
                (publisher_value, 'publisher', PUBLISHER_AUTH_SCHEMA),
                (enforcer_value, 'enforcer', ENFORCER_AUTH_SCHEMA),
                (clock_value, 'clock', CLOCK_AUTH_SCHEMA)):
            authentication = document.get('authentication')
            if (type(authentication) is not dict
                    or set(authentication) != {'schema', 'scheme', 'key_sha256',
                                               'scope_sha256', 'signature_sha256'}
                    or authentication.get('schema') != schema
                    or authentication.get('scheme') != origin_authentication.SCHEME
                    or authentication.get('key_sha256') != key_hashes[role]):
                raise ValueError('C_COPY_AUTHORITY_REPLAY_CHANGED')
    else:
        if (type(keys) is not dict or set(keys) != set(KEY_FIELDS)
                or any(type(keys[role]) is not bytes for role in KEY_FIELDS)):
            raise ValueError('C_COPY_AUTHORITY_KEY_REQUIRED')
        key_hashes = {role: sha256_hex(keys[role]) for role in KEY_FIELDS}
        if len(set(key_hashes.values())) != len(KEY_FIELDS):
            raise ValueError('C_COPY_AUTHORITY_KEY_ROLES_NOT_DISTINCT')
        approval_scope = validate_approval(approval_value, prepared=prepared, key=keys['issuer'], now=checked_at)
        clock_scope = validate_clock(clock_value, approval=approval_scope, key=keys['clock'])
        publisher_scope, publisher_operations = validate_publisher(
            publisher_value, approval=approval_scope, actions=actions, key=keys['publisher'])
        enforcer_scope, observations = validate_enforcer(
            enforcer_value, approval=approval_scope, publisher=publisher_value, clock=clock_value,
            actions=actions, key=keys['enforcer'])
        signatures_reverified = True
    if (clock_scope['source_id'] == enforcer_scope['enforcer_id']
            or clock_scope['source_id'] == publisher_scope['publisher_id']):
        raise ValueError('C_COPY_AUTHORITY_CLOCK_NOT_INDEPENDENT')
    facts = _facts(prepared, actions, publisher_operations, observations, clock_scope, signed=True)
    gates = {**action_review['gates']}
    records = bool(action_review['gates']['copy_records_collected'])
    covered = bool(facts['operations']) and all(
        fact['publisher_manifest_matched'] and fact['enforcer_matched'] for fact in facts['operations'])
    gates['copy_records_collected'] = records
    gates['copy_producer_authenticated'] = covered
    gates['copy_membership_verified'] = bool(action_review['gates']['copy_membership_verified']
                                             and facts['membership'])
    gates['copy_treatment_verified'] = bool(action_review['gates']['copy_treatment_verified']
                                            and facts['treatment'])
    gates['copy_reuse_enforcer_verified'] = bool(action_review['gates']['copy_reuse_enforcer_verified']
                                                 and facts['reuse'])
    gates['copy_issuer_verified'] = True
    missing = [*action_review['copy_missing'], *facts['copy_missing']]
    conflicts = [*action_review['copy_conflicts'], *facts['copy_conflicts']]
    gates['copy_scope_complete'] = bool(all(gates[key] for key in (
        'copy_records_collected', 'copy_producer_authenticated', 'copy_membership_verified',
        'copy_treatment_verified', 'copy_reuse_enforcer_verified', 'copy_issuer_verified'))
        and facts['independent_clock'] and not missing and not conflicts)
    review = {'schema': REVIEW_SCHEMA, 'checked_at': checked_at.isoformat(),
              'approval_revision': approval_scope['revision'],
              'approval_sha256': sha256_hex(canonical_json(approval_value)),
              'publisher_manifest_sha256': sha256_hex(canonical_json(publisher_value)),
              'enforcement_record_sha256': sha256_hex(canonical_json(enforcer_value)),
              'clock_original_sha256': sha256_hex(canonical_json(clock_value)),
              'key_sha256s': key_hashes, 'signed_at_run': True,
              'signature_reverified': signatures_reverified,
              'gates': gates, 'copy_missing': missing, 'copy_conflicts': conflicts,
              'operations': facts['operations'], 'absence_facts': facts['absence'],
              'refusal_facts': facts['refusals'], 'independent_clock_verified': facts['independent_clock'],
              'actual_issuer_verified': gates['copy_issuer_verified'],
              'actual_treatment_or_reuse_enforcement_verified': bool(
                  facts['treatment'] and facts['reuse']),
              'producer_authenticated': gates['copy_producer_authenticated'],
              'verification_limits': ['signature_possession_is_not_organizational_authority',
                                      'independent_clock_is_a_separate_signed_original',
                                      'credential_values_and_hashes_not_read'],
              'whole_check_verified': False}
    if expected is not None:
        for key, value in expected.items():
            if key in {'signature_reverified'}:
                continue
            if review.get(key) != value:
                raise ValueError('C_COPY_AUTHORITY_REPLAY_CHANGED')
        review['signature_reverified'] = False
    return review


__all__ = ['APPROVAL_SCHEMA', 'CLOCK_SCHEMA', 'ENFORCER_SCHEMA',
           'PUBLISHER_SCHEMA', 'REVIEW_SCHEMA', 'prepare_approval', 'prepare_clock',
           'prepare_enforcer', 'prepare_publisher', 'review_copy_action_authority',
           'validate_approval', 'validate_clock', 'validate_enforcer', 'validate_publisher']
