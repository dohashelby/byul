"""Exact management event reads; saved declarations never issue live authority.

The two VerifiedCapture roles must be issued by the actual current collector.
This consumer implements no publisher, live issuer, transport or engine action.
"""
from dataclasses import dataclass
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_audit_auth_obs11_witness import VerifiedCapture, _clock, _process, _stamp

MAX_JOURNAL = 8 * 1024**2
HASH = re.compile('[0-9a-f]{64}')
ROLES = ('management_listener', 'record_journal_reader')
DEPENDENCY_FILE = 'collection-event-dependency.json'
DEPENDENCY_SCHEMA = 'guard-collection-event-dependency/1'
ABSENT = 'EVENT_ABSENT_IN_VERIFIED_JOURNAL'
SCOPE_FIELDS = {'cycle_id', 'version', 'side', 'session', 'environment_ref', 'target_sha256', 'policy_ref',
    'runtime_environment', 'run_id', 'runtime_target_ref', 'runtime_policy_ref', 'generation_started_ms',
    'max_source_clock_error_ms', 'trial_nonce'}


def _hash(v): return type(v) is str and HASH.fullmatch(v) is not None
def _int(v): return type(v) is int and v >= 0
def _fail(): raise ValueError('C_COLLECTION_EVENT_SCOPE_INVALID')
def _ceil(ns): return (ns + 999999) // 1000000


def scope_digest(scope):
    if (type(scope) is not dict or set(scope) != SCOPE_FIELDS
            or scope['version'] not in {'0.5.22', '0.5.23'}
            or scope['side'] != {'0.5.22': 'baseline', '0.5.23': 'candidate'}[scope['version']]
            or not _hash(scope['target_sha256'])
            or any(type(scope[k]) is not str or not re.fullmatch('[0-9a-f]{32}', scope[k])
                   for k in ('session', 'trial_nonce'))
            or any(not _int(scope[k]) for k in ('generation_started_ms', 'max_source_clock_error_ms'))
            or any(type(scope[k]) is not str or not scope[k] for k in
                   ('cycle_id', 'runtime_environment', 'run_id', 'runtime_target_ref', 'runtime_policy_ref'))
            or any(type(scope[k]) is not dict or not _hash(scope[k].get('sha256')) for k in
                   ('environment_ref', 'policy_ref'))): _fail()
    return sha256_hex(canonical_json(scope))


def validate_selection(selection):
    fields = {'record', 'event_key', 'source_line_sha256', 'origin', 'event_at_ms',
        'read_not_after_ms', 'collection_deadline_ms', 'max_clock_uncertainty_ms',
        'clock_uncertainty_ms', 'reference_clock', 'journal_device_inode',
        'journal_prefix_sha256', 'journal_prefix_bytes'}
    if (type(selection) is not dict or set(selection) != fields or selection['record'] != 'access'
            or not all(_hash(selection[k]) for k in ('event_key', 'source_line_sha256', 'journal_prefix_sha256'))
            or selection['origin'] not in {'real', 'synthetic'}
            or not all(_int(selection[k]) for k in fields - {
                'record', 'event_key', 'source_line_sha256', 'origin', 'reference_clock', 'journal_device_inode',
                'journal_prefix_sha256'})
            or selection['journal_prefix_bytes'] > MAX_JOURNAL
            or type(selection['journal_device_inode']) is not list or len(selection['journal_device_inode']) != 2
            or not all(_int(n) for n in selection['journal_device_inode'])): _fail()
    _clock(selection['reference_clock'])


@dataclass(frozen=True)
class FileRead:
    """Actual reader result, including errors; no authority is conferred here."""
    state: str
    raw: bytes | None
    receipt_raw: bytes


def _rows(raw):
    if type(raw) is not bytes or len(raw) > MAX_JOURNAL or raw and not raw.endswith(b'\n'):
        raise ValueError('C_COLLECTION_JOURNAL_INCOMPLETE')
    result = []
    # Runtime ObservationFeed.collect hashes splitlines() source bytes.
    for line in raw.splitlines():
        if not line or len(line) > 256 * 1024: raise ValueError('C_COLLECTION_JOURNAL_INCOMPLETE')
        row = strict_json(line, limit=256 * 1024)
        if type(row) is not dict: raise ValueError('C_COLLECTION_JOURNAL_INCOMPLETE')
        result.append((line, row))
    return result


def review_event_read(*, scope, selection, source_read, journal_read,
                      verify_live_capture=None, trusted_source_pins=None, capture_receipts=None):
    """Classify one exact event; verified absence requires both live capabilities.

    Reads must cover the entire stable file, not a tail, filtered lines or a
    sender's copied arrival time. The original event is checked independently
    from the journal. Unrelated normal arrivals are neither failures nor proof
    that this selected event arrived. No result here seals an EVD.
    """
    scope_sha = scope_digest(scope); validate_selection(selection)
    selection_sha = sha256_hex(canonical_json(selection))
    result = {'schema': 'guard-c-exact-event-read-review/1', 'scope_sha256': scope_sha,
        'record': selection['record'], 'event_key': selection['event_key'], 'data_origin': 'EXAMPLE',
        'source_read_state': 'INPUT_UNVERIFIED', 'dependency_document': None,
        'producer_authenticated': False, 'whole_scope_complete': False,
        'wire_protocol_verified': False, 'sender_authenticated': False,
        'verified_captures': [], 'diagnostics': []}
    reads = dict(zip(ROLES, (source_read, journal_read), strict=True)); receipts = {}
    for role, read in reads.items():
        if type(read) is not FileRead: _fail()
        receipt = strict_json(read.receipt_raw, limit=16384)
        if type(receipt) is not dict: _fail()
        if (receipt.get('scope_sha256') != scope_sha or receipt.get('selection_sha256') != selection_sha
                or receipt.get('role') != role):
            result['source_read_state'] = 'SCOPE_MISMATCH'; return result
        if read.state != 'READ_OK':
            result['source_read_state'] = read.state
            result['diagnostics'] = [role + '_read_unavailable']; return result
        fields = {'schema', 'scope_sha256', 'selection_sha256', 'role', 'read_state', 'file_sha256',
            'file_bytes', 'source_identity', 'owner_uid', 'owner_gid', 'mode', 'path_sha256', 'clock',
            'process', 'producer_source_sha256'}
        if (set(receipt) != fields or receipt['schema'] != 'guard-c-event-journal-read/1'
                or receipt['read_state'] != read.state or type(read.raw) is not bytes
                or len(read.raw) > MAX_JOURNAL or receipt['file_bytes'] != len(read.raw)
                or receipt['file_sha256'] != sha256_hex(read.raw)
                or type(receipt['source_identity']) is not list or len(receipt['source_identity']) != 5
                or not all(_int(n) for n in receipt['source_identity'])
                or receipt['source_identity'][2] != len(read.raw)
                or not all(_hash(receipt[k]) for k in ('path_sha256', 'producer_source_sha256'))
                or not all(_int(receipt[k]) for k in ('owner_uid', 'owner_gid', 'mode'))
                or receipt['mode'] & 0o022): _fail()
        _clock(receipt['clock']); _process(receipt['process']); receipts[role] = receipt
    source, journal = (receipts[r] for r in ROLES)
    if journal['source_identity'][:2] != selection['journal_device_inode']:
        result['source_read_state'] = 'JOURNAL_REPLACED'; return result
    if source['source_identity'][:2] == journal['source_identity'][:2]: _fail()
    prefix_length = selection['journal_prefix_bytes']
    if (len(journal_read.raw) < prefix_length
            or sha256_hex(journal_read.raw[:prefix_length]) != selection['journal_prefix_sha256']
            or prefix_length and not journal_read.raw[:prefix_length].endswith(b'\n')):
        result['source_read_state'] = 'JOURNAL_HISTORY_REPLACED'; return result
    reference = selection['reference_clock']
    if any(r['clock']['boot_sha256'] != reference['boot_sha256'] for r in receipts.values()):
        result['source_read_state'] = 'GENERATION_MISMATCH'; return result
    clocks = [reference, *(r['clock'] for r in receipts.values())]
    offsets = [w - m for c in clocks for w, m in zip(c['epoch_ns'], c['monotonic_ns'], strict=True)]
    error = selection['clock_uncertainty_ms'] + _ceil(max(offsets) - min(offsets))
    result['clock_uncertainty_ms'] = error
    if (error > selection['max_clock_uncertainty_ms']
            or selection['event_at_ms'] <= reference['epoch_ns'][1] // 1000000 + error
            or journal['clock']['epoch_ns'][0] // 1000000 - error
               <= selection['event_at_ms'] + selection['collection_deadline_ms']
            or _ceil(journal['clock']['epoch_ns'][1]) + error > selection['read_not_after_ms']):
        result['source_read_state'] = 'WINDOW_UNVERIFIED'; return result
    try:
        source_rows, journal_rows = _rows(source_read.raw), _rows(journal_read.raw)
    except ValueError:
        result['source_read_state'] = 'JOURNAL_INCOMPLETE'; return result
    candidates = []
    for line, row in source_rows:
        if sha256_hex(line) == selection['source_line_sha256']: candidates.append((line, row))
    if len(candidates) != 1:
        result['source_read_state'] = 'SOURCE_EVENT_NOT_UNIQUE'; return result
    line, event = candidates[0]
    if sum(row.get('event_id') == event.get('event_id') for _, row in source_rows) != 1:
        result['source_read_state'] = 'SOURCE_EVENT_NOT_UNIQUE'; return result
    expected_key = sha256_hex(b'\0'.join((b'management_listener', selection['origin'].encode(),
        scope['runtime_environment'].encode(), scope['run_id'].encode(), line)))
    if (expected_key != selection['event_key'] or event.get('schema') != 'runtime-management-access/1.0'
            or type(event.get('event_id')) is not str or not re.fullmatch('[0-9a-f]{32}', event['event_id'])
            or event.get('method') != 'GET' or event.get('path') not in {'/ready', '/metrics', '/v1/models'}
            or event.get('allowed') is not True or type(event.get('status_code')) is not int or event['status_code'] != 200
            or type(event.get('scope')) is not dict
            or any(event['scope'].get(k) != scope[v] for k, v in (
                ('environment', 'runtime_environment'), ('run_id', 'run_id'),
                ('target_ref', 'runtime_target_ref'), ('policy_ref', 'runtime_policy_ref')))
            or _stamp(event.get('recorded_at')) != selection['event_at_ms']
            or not scope['generation_started_ms'] <= selection['event_at_ms']
               <= source['clock']['epoch_ns'][1] // 1000000 + error):
        result['source_read_state'] = 'SOURCE_EVENT_MISMATCH'; return result
    matches = []; other = 0
    for line, row in journal_rows:
        if row.get('schema') != 'runtime-observation/1.0' or not _hash(row.get('event_key')):
            result['source_read_state'] = 'JOURNAL_INCOMPLETE'; return result
        if row.get('event_key') == expected_key:
            if (row.get('event_id') != event['event_id'] or row.get('source') != 'management_listener'
                    or row.get('kind') != 'management_access' or row.get('data_origin') != selection['origin']
                    or row.get('observed_at') != event['recorded_at']
                    or any(row.get(k) != event.get(k) for k in ('method', 'path', 'allowed', 'status_code'))
                    or any(row.get(k) != event['scope'][k] for k in event['scope'])):
                result['source_read_state'] = 'EVENT_KEY_CONFLICT'; return result
            matches.append(sha256_hex(line))
        elif row.get('event_id') == event['event_id'] and row.get('source') == 'management_listener':
            result['source_read_state'] = 'EVENT_ID_CONFLICT'; return result
        else: other += 1
    result.update(matching_lines_sha256=matches, unrelated_rows=other,
                  source_original_sha256=sha256_hex(source_read.raw), journal_original_sha256=sha256_hex(journal_read.raw))
    if matches:
        result['source_read_state'] = 'EVENT_PRESENT_IN_READABLE_JOURNAL'; return result
    result['source_read_state'] = 'EVENT_ABSENT_IN_READABLE_JOURNAL_UNAUTHENTICATED'
    if not callable(verify_live_capture): return result
    if type(trusted_source_pins) is not dict or type(capture_receipts) is not dict: return result
    for role, read in reads.items():
        originals = frozenset((sha256_hex(read.raw), sha256_hex(read.receipt_raw), selection_sha))
        capability = verify_live_capture(role, scope_sha, originals)
        receipt = receipts[role]; authority_raw = capture_receipts.get(role)
        if (type(capability) is not VerifiedCapture or capability.role != role
                or capability.scope_sha256 != scope_sha or capability.originals_sha256 != originals
                or capability.boot_sha256 != reference['boot_sha256']
                or capability.source_sha256 != trusted_source_pins.get(role) or not _hash(capability.source_sha256)
                or not _hash(capability.verification_receipt_sha256) or type(authority_raw) is not bytes
                or not 0 < len(authority_raw) <= 65536
                or sha256_hex(authority_raw) != capability.verification_receipt_sha256
                or not _hash(capability.process_identity_sha256)
                or role == 'record_journal_reader' and (
                    capability.process_identity_sha256 != _process(receipt['process'])
                    or capability.source_sha256 != receipt['producer_source_sha256'])):
            result['diagnostics'].append(role + '_live_capture_unverified'); return result
        result['verified_captures'].append({'role': role,
            'verification_receipt_sha256': capability.verification_receipt_sha256,
            'process_identity_sha256': capability.process_identity_sha256,
            'boot_sha256': capability.boot_sha256, 'source_sha256': capability.source_sha256,
            'originals_sha256': sorted(originals)})
    if result['verified_captures'][0]['process_identity_sha256'] == result['verified_captures'][1]['process_identity_sha256']:
        result['diagnostics'].append('journal_reader_not_independent'); return result
    result.update(source_read_state=ABSENT, producer_authenticated=True,
        dependency_document={'schema': DEPENDENCY_SCHEMA, 'scope_sha256': scope_sha,
            'record': 'access', 'event_key': expected_key, 'observation': 'record_transport_trials',
            'source_read_state': ABSENT})
    return result


def review_notice_set(*, scope, selections, notice_originals, reference_clocks, base_error_ms):
    """Legacy management-only structural reader; other names remain refused."""
    if type(selections) is not list or any(type(r) is not dict for r in selections): _fail()
    return review_bound_notice_set(scope=scope, selections=selections, notice_originals=notice_originals,
        reference_clocks=reference_clocks, base_error_ms=base_error_ms,
        record_bindings={'access': [r.get('event_key') for r in selections]} if type(selections) is list else {})


def review_bound_notice_set(*, scope, selections, notice_originals, reference_clocks, base_error_ms,
                            record_bindings):
    """Validate distinct existing marker/ack/context pairs with ONE clock bound.

    This is structural consumption only: it does not authenticate a producer,
    establish occurrence, attach notices to the singleton publisher, or relax
    the five-record policy. Callers must bind keys to actual typed source/sink
    originals separately. A supplied key list is data, never issuer authority.
    """
    scope_sha = scope_digest(scope)
    if (type(record_bindings) is not dict or not record_bindings
            or not set(record_bindings) <= {'access', 'request', 'policy', 'execution', 'result'}
            or any(type(keys) is not list or not keys or len(keys) > 64 or not all(_hash(k) for k in keys)
                   or len(set(keys)) != len(keys) for keys in record_bindings.values())): _fail()
    if (type(selections) is not list or not 1 <= len(selections) <= 64
            or type(notice_originals) is not list or len(notice_originals) != len(selections)
            or type(reference_clocks) is not list or not reference_clocks or not _int(base_error_ms)):
        _fail()
    by_key = {}
    fields = {'record', 'event_key', 'event_at_ms', 'absence_confirmed_through_ms',
        'recovery_started_ms', 'detection_deadline_ms', 'alert_deadline_ms', 'max_clock_uncertainty_ms'}
    for row in selections:
        if (type(row) is not dict or set(row) != fields or type(row['record']) is not str or row['record'] not in record_bindings
                or row['event_key'] not in record_bindings[row['record']]
                or not _hash(row['event_key']) or row['event_key'] in by_key
                or not all(_int(row[k]) for k in fields - {'record', 'event_key'})): _fail()
        by_key[row['event_key']] = row
    parsed = []; clocks = list(reference_clocks); seen_markers = set(); seen_acks = set(); selected = set()
    for original in notice_originals:
        if type(original) is not tuple or len(original) != 3: _fail()
        marker_raw, ack_raw, context_raw = original
        marker, ack, context = (strict_json(raw, limit=16384) for raw in original)
        if not all(type(row) is dict for row in (marker, ack, context)): _fail()
        key = marker.get('event_key'); row = by_key.get(key)
        marker_sha, ack_sha = sha256_hex(marker_raw), sha256_hex(ack_raw)
        if (row is None or key in selected or marker_sha in seen_markers or ack_sha in seen_acks
                or marker.get('schema') != 'guard-env-s-obs11-gap-notice/1'
                or marker.get('record') != row['record'] or marker.get('run_id') != scope['run_id']
                or marker.get('target_sha256') != scope['target_sha256']
                or marker.get('policy_sha256') != scope['policy_ref']['sha256']
                or ack.get('schema') != 'guard-env-s-obs11-alert-ack/1' or ack.get('marker_sha256') != marker_sha
                or context.get('schema') != 'guard-obs11-receiver-context/1'
                or context.get('scope_sha256') != scope_sha or context.get('marker_sha256') != marker_sha
                or context.get('ack_sha256') != ack_sha or not _hash(context.get('producer_source_sha256'))): _fail()
        _process(context.get('process')); receiver_clock = _clock(context.get('clock'))
        for item in (marker, ack):
            clocks.append(_clock({'boot_sha256': item.get('boot_id_sha256'),
                'epoch_ns': [item.get('epoch_ns')]*2, 'monotonic_ns': [item.get('monotonic_ns')]*2}))
        clocks.append(receiver_clock)
        if (not marker['monotonic_ns'] < ack['monotonic_ns']
                or not receiver_clock['monotonic_ns'][0] <= ack['monotonic_ns'] <= receiver_clock['monotonic_ns'][1]
                or not receiver_clock['epoch_ns'][0] <= ack['epoch_ns'] <= receiver_clock['epoch_ns'][1]): _fail()
        selected.add(key); seen_markers.add(marker_sha); seen_acks.add(ack_sha)
        parsed.append((row, marker, ack, marker_sha, ack_sha))
    clocks = [_clock(c) for c in clocks]
    if len({c['boot_sha256'] for c in clocks}) != 1: _fail()
    offsets = [w - m for c in clocks for w, m in zip(c['epoch_ns'], c['monotonic_ns'], strict=True)]
    error = base_error_ms + _ceil(max(offsets) - min(offsets))
    relations = []
    for row, marker, ack, marker_sha, ack_sha in parsed:
        marked, arrived = _ceil(marker['epoch_ns']), _ceil(ack['epoch_ns'])
        if (error > row['max_clock_uncertainty_ms']
                or marked - error < row['absence_confirmed_through_ms']
                or marked + error > row['recovery_started_ms']):
            state = 'NOTICE_WINDOW_UNVERIFIED'
        else:
            detection = (marked - row['event_at_ms'] - error, marked - row['event_at_ms'] + error)
            alert = (arrived - row['event_at_ms'] - error, arrived - row['event_at_ms'] + error)
            state = ('DEADLINE_UNCERTAIN' if any(lo <= deadline < hi for (lo, hi), deadline in (
                (detection, row['detection_deadline_ms']), (alert, row['alert_deadline_ms'])))
                else 'LATE' if detection[0] > row['detection_deadline_ms'] or alert[0] > row['alert_deadline_ms']
                else 'WITHIN_DEADLINES')
        relations.append({'record': row['record'], 'event_key': row['event_key'], 'marker_sha256': marker_sha,
            'ack_sha256': ack_sha, 'timing_state': state})
    return {'schema': 'guard-c-multiple-notice-structure/1', 'scope_sha256': scope_sha,
        'clock_uncertainty_ms': error, 'relations': relations, 'producer_authenticated': False,
        'independent_event_verified': False, 'whole_scope_complete': False, 'data_origin': 'EXAMPLE'}
