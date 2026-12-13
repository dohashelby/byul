"""Closed OBS-11 five-record producer/arrival/gap/ACK/restore input review.

The caller supplies the actual typed producer originals and the actual status,
notice and dependency originals.  This module only re-hashes and joins them.
It never creates a record, a receiver clock, a marker, an acknowledgement, a
restore event or a synthetic sender.  A status packet claiming that an event
was absent is not the same as a verified journal absence.
"""
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from .native_c.collection_capture import VerifiedCapture
from .obs11_notice_contract import review_bound_notice_set, scope_digest
from .obs11_originals import (
    NOTICE_SCHEMA, validate_policy_shape, validate_record,
)

RECORDS = ('access', 'request', 'policy', 'execution', 'result')
CASES = ('normal', 'outage')
MEMBER_SCHEMA = 'guard-obs11-five-record-member/1'
ARRIVAL_SCHEMA = 'guard-obs11-typed-arrival/1'
STATUS_LIMIT = 512 * 1024
MEMBER_LIMIT = 8 * 1024 * 1024
ARRIVAL_LIMIT = 64 * 1024
HASH = re.compile('[0-9a-f]{64}')
ROLE = re.compile('[a-z][a-z0-9_]{1,63}')
SOURCE_KIND = re.compile('[a-z][a-z0-9_-]{1,63}')
FIELDS = {'schema', 'scope_sha256', 'record', 'case', 'event_key', 'event_at_ms',
          'source_kind', 'source_reference_sha256', 'producer_role',
          'producer_identity_sha256', 'originals'}
ARRIVAL_FIELDS = {'schema', 'scope_sha256', 'record', 'case', 'event_key', 'arrived_at_ms',
                  'receiver_role', 'receiver_process_sha256', 'receiver_clock', 'original_name',
                  'original_sha256', 'producer_source_sha256'}
DEPENDENCY_FIELDS = {'schema', 'scope_sha256', 'record', 'event_key', 'observation',
                     'source_read_state'}
DEPENDENCY_SCHEMA = 'guard-collection-event-dependency/1'
ABSENT = 'EVENT_ABSENT_IN_VERIFIED_JOURNAL'
REQUIRED_INPUTS = (
    'actual access/request/policy/execution/result producers with a code-issued role capability',
    'independent arrival receipt and clock for each actual producer',
    'incident-specific journal absence proof from the sealed dependent EVD/RES/RPT',
    'actual marker, acknowledgement and restore originals for the same event keys',
    'same PLAN/version/attempt sealed dependency EVD/RES/RPT references',
)


def _hash(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def _integer(value):
    return type(value) is int and value >= 0


def _fail():
    raise ValueError('C_OBS11_FIVE_RECORD_INPUT_INVALID')


def _member(value, *, scope_sha, originals):
    if (type(value) is not dict or set(value) != FIELDS or value['schema'] != MEMBER_SCHEMA
            or value['scope_sha256'] != scope_sha or value['record'] not in RECORDS
            or value['case'] not in CASES or not _hash(value['event_key'])
            or not _integer(value['event_at_ms'])
            or type(value['source_kind']) is not str or not SOURCE_KIND.fullmatch(value['source_kind'])
            or not _hash(value['source_reference_sha256'])
            or type(value['producer_role']) is not str or not ROLE.fullmatch(value['producer_role'])
            or not _hash(value['producer_identity_sha256'])
            or type(value['originals']) is not list or not 1 <= len(value['originals']) <= 16):
        _fail()
    names = set()
    for ref in value['originals']:
        if (type(ref) is not dict or set(ref) != {'name', 'sha256', 'bytes'}
                or type(ref['name']) is not str or not re.fullmatch('[A-Za-z0-9_.-]{1,128}', ref['name'])
                or ref['name'] in names or not _hash(ref['sha256'])
                or type(ref['bytes']) is not int or not 0 < ref['bytes'] <= MEMBER_LIMIT
                or type(originals.get(ref['name'])) is not bytes
                or len(originals[ref['name']]) != ref['bytes']
                or sha256_hex(originals[ref['name']]) != ref['sha256']):
            _fail()
        names.add(ref['name'])
    return value


def _clock(value):
    if (type(value) is not dict or set(value) != {'boot_sha256', 'epoch_ns', 'monotonic_ns'}
            or not _hash(value['boot_sha256'])):
        _fail()
    for key in ('epoch_ns', 'monotonic_ns'):
        row = value[key]
        if (type(row) is not list or len(row) != 2
                or not all(_integer(item) for item in row) or row[0] > row[1]):
            _fail()
    return value


def _arrival_receipt(value, *, scope_sha, members, originals):
    member = members.get((value.get('record'), value.get('case'), value.get('event_key'))
                         ) if type(value) is dict else None
    if (type(value) is not dict or set(value) != ARRIVAL_FIELDS
            or value['schema'] != ARRIVAL_SCHEMA or value['scope_sha256'] != scope_sha
            or member is None or type(value['receiver_role']) is not str
            or not ROLE.fullmatch(value['receiver_role'])
            or value['receiver_role'] == member['producer_role']
            or not _integer(value['arrived_at_ms']) or not _hash(value['receiver_process_sha256'])
            or not _hash(value['producer_source_sha256'])):
        _fail()
    _clock(value['receiver_clock'])
    ref = {'name': value['original_name'], 'sha256': value['original_sha256']}
    if (type(ref['name']) is not str or not re.fullmatch('[A-Za-z0-9_.-]{1,128}', ref['name'])
            or not _hash(ref['sha256']) or type(originals.get(ref['name'])) is not bytes
            or not 0 < len(originals[ref['name']]) <= ARRIVAL_LIMIT
            or sha256_hex(originals[ref['name']]) != ref['sha256']):
        _fail()
    clock = value['receiver_clock']
    if not (clock['epoch_ns'][0] // 1_000_000 <= value['arrived_at_ms']
            <= (clock['epoch_ns'][1] + 999_999) // 1_000_000):
        _fail()
    return value


def _dependency(value, *, scope_sha):
    if value is None:
        return None
    if type(value) is bytes:
        value = strict_json(value, limit=16384)
    if (type(value) is not dict or set(value) != DEPENDENCY_FIELDS
            or value['schema'] != DEPENDENCY_SCHEMA or value['scope_sha256'] != scope_sha
            or value['record'] not in RECORDS or not _hash(value['event_key'])
            or type(value['observation']) is not str
            or not re.fullmatch('[a-z][a-z0-9_]{0,159}', value['observation'])
            or value['source_read_state'] != ABSENT):
        _fail()
    return value


def _status(raw, *, scope):
    if type(raw) is not bytes or not 0 < len(raw) <= STATUS_LIMIT:
        _fail()
    packet = strict_json(raw, limit=STATUS_LIMIT)
    if type(packet) is not dict or packet.get('schema') != NOTICE_SCHEMA:
        raise ValueError('C_OBS11_FIVE_RECORD_GAP_STATUS_REQUIRED')
    validate_record(packet, environment_ref=scope['environment_ref'], session=scope['session'])
    return packet


def _row(rows, record, case):
    if case == 'normal':
        selected = [row for row in rows if row['record'] == record and row['arrived_at_ms'] is not None
                    and row['gap_marked_at_ms'] is None and row['alert_at_ms'] is None
                    and row['absence_confirmed_through_ms'] is None]
    else:
        selected = [row for row in rows if row['record'] == record
                    and (row['absence_confirmed_through_ms'] is not None
                         or row['gap_marked_at_ms'] is not None)]
    if len(selected) != 1:
        return None
    return selected[0]


def _arrival(member, receipt, row, values):
    if receipt is None:
        return 'ARRIVAL_RECEIPT_NOT_OBSERVED', False
    if receipt['receiver_process_sha256'] == member['producer_identity_sha256']:
        return 'ARRIVAL_RECEIVER_NOT_INDEPENDENT', False
    if row is None or row['arrived_at_ms'] != receipt['arrived_at_ms']:
        return 'ARRIVAL_STATUS_MISMATCH', False
    if (row['clock_uncertainty_ms'] <= values['max_clock_uncertainty_ms'][member['record']]
            and receipt['arrived_at_ms'] >= member['event_at_ms']
            and receipt['arrived_at_ms'] - member['event_at_ms']
                <= values['collection_deadline_ms'][member['record']]):
        return 'ARRIVED_BY_DEADLINE', True
    return 'ARRIVED_LATE', False


def _gap(row, record, values):
    if row is None or row['gap_marked_at_ms'] is None:
        return 'GAP_NOT_OBSERVED', False
    ok = (row['gap_marked_at_ms'] >= row['event_at_ms']
          and row['gap_marked_at_ms'] - row['event_at_ms'] <= values['detection_deadline_ms'][record])
    return ('GAP_MARKED', True) if ok else ('GAP_MARKED_LATE', False)


def _ack(row, record, values):
    if row is None or row['alert_at_ms'] is None:
        return 'ACK_NOT_OBSERVED', False
    ok = (row['alert_at_ms'] >= row['event_at_ms']
          and row['alert_at_ms'] - row['event_at_ms'] <= values['alert_deadline_ms'][record])
    return ('ACK_RECEIVED', True) if ok else ('ACK_RECEIVED_LATE', False)


def _restore(row):
    if (row is None or row['collector_recovered_at_ms'] is None
            or row['arrived_at_ms'] != row['collector_recovered_at_ms']):
        return 'RESTORE_NOT_OBSERVED', False
    return 'RESTORED', True


def _notice_review(*, scope, values, outage_members, rows, notice_originals,
                   reference_clocks, base_error_ms):
    if notice_originals is None:
        return None, 'NOTICE_INPUT_NOT_SUPPLIED'
    selections = []
    bindings = {}
    for record in RECORDS:
        member = outage_members.get(record)
        row = _row(rows, record, 'outage')
        if member is None or row is None:
            return None, 'OUTAGE_SELECTION_NOT_OBSERVED'
        selections.append({'record': record, 'event_key': member['event_key'],
                           'event_at_ms': row['event_at_ms'],
                           'absence_confirmed_through_ms': row['absence_confirmed_through_ms'],
                           'recovery_started_ms': row['collector_recovered_at_ms'],
                           'detection_deadline_ms': values['detection_deadline_ms'][record],
                           'alert_deadline_ms': values['alert_deadline_ms'][record],
                           'max_clock_uncertainty_ms': values['max_clock_uncertainty_ms'][record]})
        bindings[record] = [member['event_key']]
    if (type(notice_originals) is not list or len(notice_originals) != len(selections)
            or type(reference_clocks) is not list or not reference_clocks):
        return None, 'NOTICE_SET_INCOMPLETE'
    try:
        return review_bound_notice_set(scope=scope, selections=selections,
            notice_originals=notice_originals, reference_clocks=reference_clocks,
            base_error_ms=base_error_ms, record_bindings=bindings), None
    except (TypeError, ValueError, KeyError):
        return None, 'NOTICE_RELATION_UNVERIFIED'


def _role_captures(*, members, status_raw, dependency_raws, arrivals, arrival_originals,
                   scope_sha, reference_clocks, capture_boot_sha256, verify_live_capture,
                   trusted_source_pins, capture_receipts):
    if not callable(verify_live_capture):
        return {}, [], None
    boot = capture_boot_sha256
    if boot is None and type(reference_clocks) is list and reference_clocks:
        boot = reference_clocks[0].get('boot_sha256')
    if not _hash(boot) or type(trusted_source_pins) is not dict or type(capture_receipts) is not dict:
        return {}, ['CAPTURE_AUTHORITY_INPUT_REQUIRED'], None
    captures, diagnostics, originals_by_role = {}, [], {}

    def add(role, originals):
        originals_by_role[role] = sorted(originals)
        capability = verify_live_capture(role, scope_sha, originals)
        authority = capture_receipts.get(role)
        if (type(capability) is not VerifiedCapture or capability.role != role
                or capability.scope_sha256 != scope_sha
                or capability.originals_sha256 != originals
                or capability.boot_sha256 != boot
                or capability.source_sha256 != trusted_source_pins.get(role)
                or not _hash(capability.source_sha256)
                or not _hash(capability.process_identity_sha256)
                or not _hash(capability.verification_receipt_sha256)
                or type(authority) is not bytes or not 0 < len(authority) <= 65536
                or sha256_hex(authority) != capability.verification_receipt_sha256):
            diagnostics.append(role + '_capability_unverified')
            return
        captures[role] = capability

    for record in RECORDS:
        selected = [member for member in members if member['record'] == record]
        if len(selected) != len(CASES):
            return {}, ['PRODUCER_ROLE_NOT_OBSERVED'], None
        roles = {member['producer_role'] for member in selected}
        if len(roles) != 1:
            return {}, ['PRODUCER_ROLE_AMBIGUOUS'], None
        producer_role, = roles
        record_arrivals = [value for value in arrivals if value['record'] == record]
        if len(record_arrivals) != len(CASES):
            diagnostics.append('ARRIVAL_ROLE_NOT_OBSERVED')
            continue
        receiver_roles = {value['receiver_role'] for value in record_arrivals}
        if len(receiver_roles) != 1:
            return {}, ['ARRIVAL_ROLE_AMBIGUOUS'], None
        receiver_role, = receiver_roles
        dependency_hashes = tuple(sha256_hex(raw) if type(raw) is bytes else sha256_hex(canonical_json(raw))
                                  for raw in dependency_raws
                                  if (strict_json(raw, limit=16384) if type(raw) is bytes else raw)['record'] == record)
        add(producer_role, frozenset({sha256_hex(status_raw),
            *(ref['sha256'] for member in selected for ref in member['originals']),
            *dependency_hashes}))
        add(receiver_role, frozenset({sha256_hex(status_raw),
            *(sha256_hex(arrival_originals[value['original_name']]) for value in record_arrivals),
            *dependency_hashes}))
    return captures, diagnostics, originals_by_role


def review_five_record_closure(*, scope, values, members, originals, status_raw,
        arrival_receipts=None, arrival_originals=None,
        notice_originals=None, reference_clocks=None, base_error_ms=0,
        dependency_events=None, verify_live_capture=None, trusted_source_pins=None,
        capture_receipts=None, capture_boot_sha256=None):
    """Re-hash and join existing originals; never synthesise a producer or gap."""
    scope_sha = scope_digest(scope)
    validate_policy_shape(values)
    if set(values['required_records']) != set(RECORDS):
        raise ValueError('C_OBS11_FIVE_RECORD_POLICY_REQUIRED')
    if type(members) is not list or not 1 <= len(members) <= 10 or type(originals) is not dict:
        _fail()
    parsed = [_member(member, scope_sha=scope_sha, originals=originals) for member in members]
    keys = [member['event_key'] for member in parsed]
    if len(set(keys)) != len(keys) or len({(member['record'], member['case']) for member in parsed}) != len(parsed):
        _fail()
    if arrival_receipts is None:
        arrival_receipts = []
    if arrival_originals is None:
        arrival_originals = {}
    if (type(arrival_receipts) is not list or len(arrival_receipts) > len(RECORDS) * len(CASES)
            or type(arrival_originals) is not dict):
        _fail()
    member_index = {(member['record'], member['case'], member['event_key']): member for member in parsed}
    arrivals = [_arrival_receipt(value, scope_sha=scope_sha, members=member_index,
                                 originals=arrival_originals) for value in arrival_receipts]
    if (len({(value['record'], value['case']) for value in arrivals}) != len(arrivals)
            or len({value['original_name'] for value in arrivals}) != len(arrivals)):
        _fail()
    if set(arrival_originals) != {value['original_name'] for value in arrivals}:
        _fail()
    by_arrival = {(value['record'], value['case']): value for value in arrivals}
    packet = _status(status_raw, scope=scope)
    rows = packet['events']
    for member in parsed:
        row = _row(rows, member['record'], member['case'])
        if row is not None and row['event_at_ms'] != member['event_at_ms']:
            _fail()
    if dependency_events is None:
        dependency_events = []
    if type(dependency_events) is not list or len(dependency_events) > len(RECORDS):
        _fail()
    dependencies = [_dependency(value, scope_sha=scope_sha) for value in dependency_events]
    if len({(value['record'], value['event_key']) for value in dependencies}) != len(dependencies):
        _fail()
    by_case = {(member['record'], member['case']): member for member in parsed}
    outage_members = {record: by_case.get((record, 'outage')) for record in RECORDS}
    notice_review, notice_error = _notice_review(scope=scope, values=values,
        outage_members=outage_members, rows=rows, notice_originals=notice_originals,
        reference_clocks=reference_clocks, base_error_ms=base_error_ms)
    captures, capture_errors, originals_by_role = _role_captures(members=parsed,
        status_raw=status_raw, dependency_raws=dependencies, arrivals=arrivals,
        arrival_originals=arrival_originals, scope_sha=scope_sha, reference_clocks=reference_clocks,
        capture_boot_sha256=capture_boot_sha256, verify_live_capture=verify_live_capture,
        trusted_source_pins=trusted_source_pins, capture_receipts=capture_receipts)
    producer_roles = {member['producer_role'] for member in parsed}
    receiver_roles = {value['receiver_role'] for value in arrivals}
    if len(producer_roles) == len(RECORDS) and len(receiver_roles) == len(RECORDS) and producer_roles & receiver_roles:
        raise ValueError('C_OBS11_FIVE_RECORD_ROLE_NOT_DISTINCT')
    producer_authenticated = len(producer_roles) == len(RECORDS) and producer_roles <= captures.keys()
    receiver_authenticated = len(receiver_roles) == len(RECORDS) and receiver_roles <= captures.keys()
    independent = False
    if producer_authenticated and receiver_authenticated:
        pairs = []
        for record in RECORDS:
            producer, = {member['producer_role'] for member in parsed if member['record'] == record}
            receiver, = {value['receiver_role'] for value in arrivals if value['record'] == record}
            pairs.append((producer, receiver))
        independent = (len({capture.process_identity_sha256 for capture in captures.values()})
            == len(producer_roles | receiver_roles)
            and all(captures[producer].process_identity_sha256 != captures[receiver].process_identity_sha256
                    for producer, receiver in pairs))
    relations = {}
    if notice_review is not None:
        relations = {row['record']: row for row in notice_review['relations']}
    def dependency_matches(member):
        return bool(member is not None and any(value['record'] == member['record']
            and value['event_key'] == member['event_key'] for value in dependencies))
    result_rows, missing = [], []
    for record in RECORDS:
        for case in CASES:
            member = by_case.get((record, case))
            row = _row(rows, record, case)
            producer_state = 'PRODUCER_RECORDED_UNVERIFIED' if member is not None else 'PRODUCER_NOT_OBSERVED'
            if member is None:
                missing.append({'record': record, 'case': case, 'producer': True})
            if case == 'normal':
                arrival, arrived = _arrival(member, by_arrival.get((record, case)), row, values)
                closed = bool(member is not None and arrived and producer_authenticated and independent)
                result_rows.append({'record': record, 'case': case, 'producer_state': producer_state,
                    'arrival_state': arrival, 'gap_state': 'NOT_APPLICABLE', 'ack_state': 'NOT_APPLICABLE',
                    'restore_state': 'NOT_APPLICABLE', 'absence_state': 'NOT_APPLICABLE',
                    'closure_state': 'CLOSED' if closed else 'OPEN'})
                continue
            arrival, arrived = _arrival(member, by_arrival.get((record, case)), row, values)
            gap, gap_ok = _gap(row, record, values)
            ack, ack_ok = _ack(row, record, values)
            restore, restore_ok = _restore(row)
            relation = relations.get(record)
            if relation is not None:
                if row is None or relation['marker_sha256'] != row['notice_marker_sha256'] or relation['ack_sha256'] != row['notice_ack_sha256']:
                    ack, ack_ok = 'ACK_ORIGINAL_MISMATCH', False
            if dependencies and not dependency_matches(member):
                absence = 'ABSENCE_NOT_PROVEN'
            elif dependency_matches(member) and producer_authenticated and independent:
                absence = 'ABSENCE_PROVEN'
            elif row is not None and row['absence_confirmed_through_ms'] is not None:
                absence = 'ABSENCE_CLAIMED_BY_STATUS'
            else:
                absence = 'ARRIVAL_NOT_OBSERVED'
            closed = bool(member is not None and (arrived or absence == 'ABSENCE_PROVEN')
                          and gap_ok and ack_ok and restore_ok and producer_authenticated and independent)
            if not closed:
                missing.append({'record': record, 'case': case,
                    'arrival': not arrived, 'gap': not gap_ok, 'ack': not ack_ok,
                    'restore': not restore_ok, 'absence': absence != 'ABSENCE_PROVEN'})
            result_rows.append({'record': record, 'case': case, 'producer_state': producer_state,
                'arrival_state': arrival, 'gap_state': gap, 'ack_state': ack,
                'restore_state': restore, 'absence_state': absence,
                'closure_state': 'CLOSED' if closed else 'OPEN'})
    return {'schema': 'guard-obs11-five-record-closure/1', 'scope_sha256': scope_sha,
        'required_records': list(RECORDS), 'records': result_rows,
        'arrival_receipt_count': len(arrivals),
        'all_five_records_observed': not any(item.get('producer', False) for item in missing),
        'all_five_records_closed': all(row['closure_state'] == 'CLOSED' for row in result_rows),
        'producer_authenticated': producer_authenticated,
        'receiver_authenticated': receiver_authenticated,
        'independent_event_verified': bool(independent),
        'notice_review': notice_review, 'notice_error': notice_error,
        'dependency_events': dependencies,
        'dependency_absence_proves_status_absence': bool(dependencies) and producer_authenticated
            and independent and all(dependency_matches(outage_members[record]) for record in RECORDS),
        'verified_capture_roles': sorted(captures),
        'capture_originals_sha256': originals_by_role,
        'capture_diagnostics': sorted(capture_errors),
        'missing': missing, 'required_inputs': list(REQUIRED_INPUTS),
        'whole_scope_complete': False, 'data_origin': 'EXAMPLE'}
