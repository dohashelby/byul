"""Typed C required-event set and per-event match/missing projection.

This consumer only classifies original records supplied by an approved
collector. It creates no event, publisher, actor, clock capability or record.
A record-level MATCH never authenticates the producer or proves that the
required event occurred independently.
"""
import re

from guard.models import canonical_json, sha256_hex

SET_SCHEMA = 'guard-sglang-required-event-set/1'
ORIGINAL_SCHEMA = 'guard-sglang-required-event-original/1'
PROJECTION_SCHEMA = 'guard-sglang-required-event-projection/1'
HASH = re.compile('[0-9a-f]{64}')
OPAQUE = re.compile('[0-9a-f]{32}')
EVENT = re.compile('[A-Z][A-Z0-9_]{0,63}')
FIELD = re.compile('[a-z][a-z0-9_]{0,63}')
REQUIRED_INPUTS = (
    'actual_c_required_event_original_set',
    'actual_publisher_process_source_and_authority_original',
    'actual_actor_issuance_original',
    'independent_receiver_clock_capability_original',
    'independent_required_event_occurrence_original',
)
_POLICY = {'observation_required_events', 'observation_required_fields', 'observation_max_delay_ms'}
_ORIGINAL = {'schema', 'event', 'event_key', 'record_id', 'occurred_at_ms', 'recorded_at_ms',
    'environment_sha256', 'target_sha256', 'policy_sha256', 'publisher', 'actor',
    'receiver_clock', 'fields', 'collection'}
_PUBLISHER = {'process_sha256', 'source_sha256', 'authority_sha256', 'verified'}
_ACTOR = {'principal_sha256', 'issuance_sha256', 'verified'}
_CLOCK = {'boot_sha256', 'epoch_ns', 'monotonic_ns', 'capability_sha256', 'verified'}
_COLLECTION = {'collector_sha256', 'delay_ms'}


def _hash(value): return type(value) is str and HASH.fullmatch(value) is not None
def _int(value): return type(value) is int and value >= 0


def _fail(code): raise ValueError(code)


def required_event_set(values):
    """Type the policy-selected required events and fields, preserving order."""
    if (type(values) is not dict or set(values) != _POLICY
            or type(values['observation_required_events']) is not list
            or not 1 <= len(values['observation_required_events']) <= 64
            or type(values['observation_required_fields']) is not list
            or not 1 <= len(values['observation_required_fields']) <= 64
            or not _int(values['observation_max_delay_ms'])
            or values['observation_max_delay_ms'] > 600000):
        _fail('C_REQUIRED_EVENT_POLICY_INVALID')
    events, fields = values['observation_required_events'], values['observation_required_fields']
    if (any(type(event) is not str or EVENT.fullmatch(event) is None for event in events)
            or len(set(events)) != len(events)
            or any(type(field) is not str or FIELD.fullmatch(field) is None for field in fields)
            or len(set(fields)) != len(fields)):
        _fail('C_REQUIRED_EVENT_POLICY_INVALID')
    body = {'schema': SET_SCHEMA, 'required_fields': list(fields),
        'max_delay_ms': values['observation_max_delay_ms'],
        'events': [{'event': event, 'event_key': sha256_hex(canonical_json({
            'event': event, 'required_fields': list(fields),
            'max_delay_ms': values['observation_max_delay_ms']}))} for event in events]}
    return {**body, 'set_sha256': sha256_hex(canonical_json(body))}


def _publisher(value):
    if (type(value) is not dict or set(value) != _PUBLISHER
            or not all(_hash(value[k]) for k in ('process_sha256', 'source_sha256', 'authority_sha256'))
            or type(value['verified']) is not bool):
        _fail('C_REQUIRED_EVENT_ORIGINAL_INVALID')
    return value


def _actor(value):
    if (type(value) is not dict or set(value) != _ACTOR
            or not all(_hash(value[k]) for k in ('principal_sha256', 'issuance_sha256'))
            or type(value['verified']) is not bool):
        _fail('C_REQUIRED_EVENT_ORIGINAL_INVALID')
    return value


def _clock(value):
    if (type(value) is not dict or set(value) != _CLOCK
            or not all(_hash(value[k]) for k in ('boot_sha256', 'capability_sha256'))
            or type(value['verified']) is not bool):
        _fail('C_REQUIRED_EVENT_ORIGINAL_INVALID')
    for key in ('epoch_ns', 'monotonic_ns'):
        bounds = value[key]
        if type(bounds) is not list or len(bounds) != 2 or not all(_int(n) for n in bounds) or bounds[0] > bounds[1]:
            _fail('C_REQUIRED_EVENT_ORIGINAL_INVALID')
    return value


def original_record(value, event_set, *, environment_sha256, target_sha256, policy_sha256):
    """Validate one closed original; it is data, never issuer authority."""
    if (type(environment_sha256) is not str or not _hash(environment_sha256)
            or type(target_sha256) is not str or not _hash(target_sha256)
            or type(policy_sha256) is not str or not _hash(policy_sha256)
            or type(value) is not dict or set(value) != _ORIGINAL):
        _fail('C_REQUIRED_EVENT_ORIGINAL_INVALID')
    keys = {row['event']: row['event_key'] for row in event_set['events']}
    event = value['event']
    if (type(event) is not str or event not in keys or value['schema'] != ORIGINAL_SCHEMA
            or value['event_key'] != keys[event]
            or type(value['record_id']) is not str or OPAQUE.fullmatch(value['record_id']) is None
            or not _int(value['occurred_at_ms']) or not _int(value['recorded_at_ms'])
            or value['recorded_at_ms'] < value['occurred_at_ms']
            or any(value[k] != expected for k, expected in (
                ('environment_sha256', environment_sha256), ('target_sha256', target_sha256),
                ('policy_sha256', policy_sha256)))):
        _fail('C_REQUIRED_EVENT_ORIGINAL_SCOPE_CHANGED')
    publisher, actor, clock = _publisher(value['publisher']), _actor(value['actor']), _clock(value['receiver_clock'])
    fields = value['fields']
    if (type(fields) is not dict or not 1 <= len(fields) <= 64
            or any(type(name) is not str or FIELD.fullmatch(name) is None or not _hash(digest)
                   for name, digest in fields.items())):
        _fail('C_REQUIRED_EVENT_ORIGINAL_FIELDS_INVALID')
    collection = value['collection']
    if (type(collection) is not dict or set(collection) != _COLLECTION
            or not _hash(collection['collector_sha256']) or not _int(collection['delay_ms'])
            or collection['delay_ms'] != value['recorded_at_ms'] - value['occurred_at_ms']):
        _fail('C_REQUIRED_EVENT_COLLECTION_INVALID')
    return {'schema': ORIGINAL_SCHEMA, 'event': event, 'event_key': value['event_key'],
        'record_id': value['record_id'], 'occurred_at_ms': value['occurred_at_ms'],
        'recorded_at_ms': value['recorded_at_ms'], 'environment_sha256': environment_sha256,
        'target_sha256': target_sha256, 'policy_sha256': policy_sha256,
        'publisher': dict(publisher), 'actor': dict(actor), 'receiver_clock': {**clock,
            'epoch_ns': list(clock['epoch_ns']), 'monotonic_ns': list(clock['monotonic_ns'])},
        'fields': dict(fields), 'collection': dict(collection),
        'original_sha256': sha256_hex(canonical_json(value))}


def original_set(originals, event_set, *, environment_sha256, target_sha256, policy_sha256):
    """Validate the complete caller-supplied set; reject duplicates and extras."""
    if type(originals) not in (list, tuple) or len(originals) > 256:
        _fail('C_REQUIRED_EVENT_ORIGINALS_INVALID')
    rows, record_ids = [], set()
    for value in originals:
        row = original_record(value, event_set, environment_sha256=environment_sha256,
            target_sha256=target_sha256, policy_sha256=policy_sha256)
        if row['record_id'] in record_ids:
            _fail('C_REQUIRED_EVENT_RECORD_ID_REUSED')
        record_ids.add(row['record_id'])
        rows.append(row)
    return rows


def _join(rows, key):
    values = [row['receiver_clock']['capability_sha256'] for row in rows] if key == 'receiver_clock' else [
        row[key]['verified'] for row in rows]
    if key == 'receiver_clock':
        return {'verified': bool(rows) and all(row['receiver_clock']['verified'] for row in rows)
                and len(set(values)) == 1,
            'capability_sha256': values[0] if len(set(values)) == 1 else None,
            'distinct_capability_count': len(set(values))}
    return {'verified': bool(rows) and all(values),
        'claim_count': len(rows), 'verified_claim_count': sum(values)}


def project_required_events(event_set, originals=(), *, environment_sha256, target_sha256,
                            policy_sha256, witness=None):
    """Project each required event to MATCH/LATE/UNVERIFIED/MISSING/CONFLICT.

    Capability booleans are claims inside the original. The overall joins keep
    authority/occurrence false, so a MATCH is record correspondence only.
    """
    rows = original_set(originals, event_set, environment_sha256=environment_sha256,
        target_sha256=target_sha256, policy_sha256=policy_sha256)
    by_event = {}
    for row in rows:
        by_event.setdefault(row['event'], []).append(row)
    required_fields = event_set['required_fields']
    coverage, matches, missing, conflicts, collection, records = [], [], [], [], [], []
    for descriptor in event_set['events']:
        event = descriptor['event']
        candidates = by_event.get(event, [])
        missing_fields = sorted(set(required_fields) - set(candidates[0]['fields'])) if candidates else list(required_fields)
        item = {'event': event, 'event_key': descriptor['event_key'], 'state': 'MISSING',
            'record_ids': [row['record_id'] for row in candidates], 'missing': [], 'conflicts': [],
            'missing_fields': missing_fields,
            'publisher_join': _join(candidates, 'publisher'),
            'actor_join': _join(candidates, 'actor'),
            'receiver_clock_join': _join(candidates, 'receiver_clock')}
        if not candidates:
            entry = {'event': event, 'reason': 'required_event_original_unavailable',
                'required_input': REQUIRED_INPUTS[0]}
            item['missing'].append(entry); missing.append(entry)
        elif len(candidates) > 1:
            entry = {'event': event, 'reason': 'multiple_original_records',
                'record_ids': sorted(item['record_ids'])}
            item['conflicts'].append(entry); conflicts.append(entry)
            item['state'] = 'CONFLICT'
        else:
            row = candidates[0]
            reasons = []
            if missing_fields:
                reasons.append('required_fields_absent')
            if not row['publisher']['verified']:
                reasons.append('publisher_not_verified')
            if not row['actor']['verified']:
                reasons.append('actor_not_verified')
            if not row['receiver_clock']['verified']:
                reasons.append('receiver_clock_not_verified')
            if reasons:
                item['state'] = 'UNVERIFIED'
                item['missing'].extend({'event': event, 'reason': reason,
                    'required_input': REQUIRED_INPUTS[1 if 'publisher' in reason else
                        2 if 'actor' in reason else 3 if 'receiver_clock' in reason else 0]}
                    for reason in reasons)
                missing.extend({**entry, 'record_id': row['record_id']} for entry in item['missing'])
            elif row['collection']['delay_ms'] > event_set['max_delay_ms']:
                item['state'] = 'LATE'
                collection.append({'event': event, 'record_id': row['record_id'],
                    'delay_ms': row['collection']['delay_ms'], 'within_deadline': False})
            else:
                item['state'] = 'MATCH'
                matches.append({'event': event, 'record_id': row['record_id'],
                    'original_sha256': row['original_sha256']})
                collection.append({'event': event, 'record_id': row['record_id'],
                    'delay_ms': row['collection']['delay_ms'], 'within_deadline': True})
            records.append({'event': event, 'record_id': row['record_id'],
                'original_sha256': row['original_sha256'], 'delay_ms': row['collection']['delay_ms'],
                'state': item['state']})
        coverage.append(item)
    matched_rows = [row for row in rows if any(m['record_id'] == row['record_id'] for m in matches)]
    joined = {'publisher': _join(matched_rows, 'publisher'), 'actor': _join(matched_rows, 'actor'),
        'receiver_clock': _join(matched_rows, 'receiver_clock')}
    witness_binding = witness.get('physical_process_binding_verified') if type(witness) is dict else None
    witness_process = witness.get('process_sha256') if type(witness) is dict else None
    publisher_processes = {row['publisher']['process_sha256'] for row in matched_rows}
    same_process = bool(matched_rows) and type(witness_process) is str and publisher_processes == {witness_process}
    join = {'publisher': joined['publisher'], 'actor': joined['actor'],
        'receiver_clock': joined['receiver_clock'],
        'same_receiver_clock_capability': joined['receiver_clock']['verified'],
        'existing_auth_witness_process_sha256': witness_process,
        'publisher_process_matches_existing_witness': same_process,
        'existing_auth_witness_process_binding_verified': witness_binding is True,
        'existing_auth_witness_joined': bool(witness_binding is True and same_process),
        'producer_authenticated': False, 'authority_authenticated': False,
        'independent_occurrence_verified': False, 'required_inputs': list(REQUIRED_INPUTS)}
    return {'schema': PROJECTION_SCHEMA, 'set_sha256': event_set['set_sha256'],
        'events': coverage, 'records': records, 'matches': matches,
        'missing': missing, 'conflicts': conflicts, 'collection': collection,
        'publisher_actor_clock_join': join,
        'all_required_events_matched': len(matches) == len(event_set['events']) and not missing and not conflicts,
        'all_required_events_present': all(bool(by_event.get(row['event'])) for row in event_set['events']),
        'producer_authenticated': False, 'independent_trigger_verified': False,
        'whole_scope_complete': False}
