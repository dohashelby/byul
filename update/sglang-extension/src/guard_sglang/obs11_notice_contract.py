"""Scoped notice and arrival relationships from retained metadata."""

import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json


HASH = re.compile('[0-9a-f]{64}')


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
    all_keys = [key for keys in record_bindings.values() for key in keys]
    if len(all_keys) != len(set(all_keys)):
        _fail()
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


def _clock(value):
    if (type(value) is not dict or set(value)!={'boot_sha256','epoch_ns','monotonic_ns'}
            or not _hash(value['boot_sha256'])):_fail()
    for k in ('epoch_ns','monotonic_ns'):
        v=value[k]
        if type(v) is not list or len(v)!=2 or not all(_int(n) for n in v) or v[0]>v[1]:_fail()
    return value


def _process(value):
    if (type(value) is not dict or set(value)!={'pid','uid','start_ticks'}
            or not all(_int(v) for v in value.values()) or not value['pid']):_fail()
    return sha256_hex(canonical_json(value))
