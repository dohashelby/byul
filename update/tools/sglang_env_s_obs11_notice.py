"""Mark a verified management-record gap and record local alert acknowledgement."""

from pathlib import Path
import time

from guard.executors.log_collection_gap import validate_policy_shape
from guard.models import DataOrigin, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import _validate as validate_target
from tools import sglang_env_s_obs11 as journal, sglang_env_s_obs11_outage as outage
from tools.sglang_env_s_targets import _write_documents


MARKER = 'guard-env-s-obs11-gap-notice/1'
ACK = 'guard-env-s-obs11-alert-ack/1'
MARKER_FILE = 'gap-notice.json'
ACK_FILE = 'alert-acknowledgement.json'
PINS = {'target_sha256', 'policy_sha256', 'event_key', 'source_line_sha256', 'boot_id_sha256',
        'during_snapshot_sha256', 'failed_snapshot_sha256'}
FIELDS = PINS | {'schema', 'record', 'run_id', 'data_origin', 'event_at_ms', 'gap_marked_at_ms',
                 'monotonic_ns', 'epoch_ns'}


def _now():
    boot = Path('/proc/sys/kernel/random/boot_id').read_bytes()
    return {'boot_id_sha256': sha256_hex(boot), 'monotonic_ns': time.monotonic_ns(), 'epoch_ns': time.time_ns()}


def _digest(value):
    return sha256_hex(canonical_json(value))


def _read(path, schema, fields):
    raw, _ = journal._read_regular(path, 16384)
    row = strict_json(raw, limit=16384)
    pins = PINS if schema == MARKER else {'marker_sha256', 'boot_id_sha256'}
    if (type(row) is not dict or row.keys() != fields or row['schema'] != schema or raw != canonical_json(row)
            or any(type(row[key]) is not str or not journal.HEX64.fullmatch(row[key]) for key in pins)
            or any(type(row[key]) is not int or row[key] < 0 for key in ('monotonic_ns', 'epoch_ns'))):
        raise ValueError('SGLANG_OBS11_NOTICE_INVALID')
    return row, sha256_hex(raw)


def mark(*, source, normal_after, during, failed, env, target, policy, environment, record, event_id, clock_error_ms, out):
    """Publish a notice from a native outage snapshot before collecting recovery evidence."""
    values = policy.values.get('OBS-11')
    validate_policy_shape(values)
    if (env.engine.name != 'sglang' or not env.hash_ok() or not policy.hash_ok() or target.get('lab') is not False
            or target.get('synthetic') is True or target.get('environment_ref') != env.ref().model_dump(mode='json')
            or type(clock_error_ms) is not int or clock_error_ms < 0
            or not journal._valid_selection({record: event_id}, values)):
        raise ValueError('SGLANG_OBS11_NOTICE_SCOPE_INVALID')
    binding, _ = validate_target(target, env)
    source, initial, during, failed = (journal._load_snapshot(path, kind) for path, kind in (
        (source, 'management-source'), (normal_after, 'observations'), (during, 'observations'), (failed, 'collector-status')))
    initial_raw, a = initial
    during_raw, b = during
    clk = _now()
    uncertainty = journal._clock_bound([source[1], a, failed[1], b,
        {**clk, 'monotonic_ns': [clk['monotonic_ns']], 'epoch_ns': [clk['epoch_ns']]}], clock_error_ms)
    run_id = binding['run_id']
    collector, status, generated, _, _, origin = outage._collector(failed, environment=environment,
                                                                   run_id=run_id, clock_error=uncertainty)
    source_line, _, occurred = journal._source_events(source[0], {event_id}, environment, run_id).get(
        event_id, (None, None, None))
    storage_error = journal._event_ms(status.get('last_storage_error_at'))
    generation = max(journal._event_ms(binding[role]['started_at']) for role in ('engine', 'probe'))
    if (source_line is None or collector.get('state') not in {'error', 'stale'}
            or collector.get('last_error_kind') != 'ObservationFeedFailure' or status.get('mode') != 'save_failed'
            or status.get('last_storage_operation') not in {'event_record', 'checkpoint'}
            or not generation <= occurred <= storage_error + uncertainty or storage_error > generated
            or not a['monotonic_ns'][1] <= failed[1]['monotonic_ns'][0] <= failed[1]['monotonic_ns'][1]
                <= b['monotonic_ns'][0] <= b['monotonic_ns'][1] <= clk['monotonic_ns']
            or source[1]['monotonic_ns'][1] > clk['monotonic_ns']
            or a['source_identity'][:2] != b['source_identity'][:2]
            or source[1]['source_identity'][:2] == a['source_identity'][:2] or not during_raw.startswith(initial_raw)
            or event_id in journal._arrival_rows(during_raw, {event_id})
            or uncertainty > values['max_clock_uncertainty_ms'][record]
            or b['epoch_ns'][0] // 1000000 - occurred - uncertainty - 1 <= values['collection_deadline_ms'][record]):
        raise ValueError('SGLANG_OBS11_NOTICE_EVENT_UNVERIFIED')
    event_key = sha256_hex(b'\0'.join((b'management_listener', origin.encode(), environment.encode(),
                                      run_id.encode(), source_line)))
    clk = _now()
    result = {'schema': MARKER, **clk, 'record': record, 'run_id': run_id, 'event_key': event_key,
              'target_sha256': _digest(target), 'policy_sha256': policy.ref().sha256, 'event_at_ms': occurred,
              'gap_marked_at_ms': journal._ceil_ms(clk['epoch_ns']), 'source_line_sha256': sha256_hex(source_line),
              'during_snapshot_sha256': _digest(b), 'failed_snapshot_sha256': _digest(failed[1]),
              'data_origin': 'EXAMPLE' if origin == 'synthetic' or env.data_origin == DataOrigin.EXAMPLE else 'DECLARED'}
    _write_documents(out, {MARKER_FILE: canonical_json(result)})
    return result


def acknowledge(marker, out):
    """Record when the local inbox consumer actually read one published notice."""
    notice, digest = _read(marker, MARKER, FIELDS)
    clk = _now()
    if (clk['boot_id_sha256'] != notice['boot_id_sha256'] or clk['monotonic_ns'] <= notice['monotonic_ns']
            or clk['epoch_ns'] < notice['epoch_ns']):
        raise ValueError('SGLANG_OBS11_ALERT_CLOCK_UNVERIFIED')
    result = {'schema': ACK, 'marker_sha256': digest, **clk}
    _write_documents(out, {ACK_FILE: canonical_json(result)})
    return result


def attach(marker, acknowledgement, *, rows, notes, snapshots, env, target, policy, run_id, clock_error_ms, synthetic):
    """Join the two projected files to the same source event and clocks as the outage."""
    notice, marker_digest = _read(marker, MARKER, FIELDS)
    ack, ack_digest = _read(acknowledgement, ACK, {'schema', 'marker_sha256', 'boot_id_sha256', 'monotonic_ns', 'epoch_ns'})
    matching = [item for item in rows if item['record'] == notice['record']]
    sources = [item for item in notes if item['record'] == notice['record'] and item.get('event_key') == notice['event_key']]
    if len(matching) != 1 or len(sources) != 1:
        raise ValueError('SGLANG_OBS11_NOTICE_BINDING_UNVERIFIED')
    row, = matching
    note, = sources
    receipts = [pair[1] for pair in snapshots.values()]
    for item in (notice, ack):
        receipts.append({**item, 'monotonic_ns': [item['monotonic_ns']], 'epoch_ns': [item['epoch_ns']]})
    uncertainty = journal._clock_bound(receipts, clock_error_ms)
    during = snapshots['during'][1]
    onset = {'run_id': run_id, 'target_sha256': _digest(target), 'policy_sha256': policy.ref().sha256,
             'event_at_ms': row['event_at_ms'], 'source_line_sha256': note['source_line_sha256'],
             'during_snapshot_sha256': _digest(during), 'failed_snapshot_sha256': _digest(snapshots['collector-failed'][1]),
             'data_origin': 'EXAMPLE' if synthetic or env.data_origin == DataOrigin.EXAMPLE else 'DECLARED'}
    mark_at, arrived = (journal._ceil_ms(item['epoch_ns']) for item in (notice, ack))
    values = policy.values['OBS-11']
    record = row['record']
    if (any(notice[key] != value for key, value in onset.items()) or ack['marker_sha256'] != marker_digest
            or type(notice['gap_marked_at_ms']) is not int or notice['gap_marked_at_ms'] != mark_at
            or not during['monotonic_ns'][1] <= notice['monotonic_ns'] < ack['monotonic_ns']
            or notice['monotonic_ns'] > snapshots['recovered-journal'][1]['monotonic_ns'][0]
            or not row['absence_confirmed_through_ms'] <= mark_at <= arrived
            or uncertainty > values['max_clock_uncertainty_ms'][record]
            or row['absence_confirmed_through_ms'] - row['event_at_ms'] - uncertainty - 1
               <= values['collection_deadline_ms'][record]):
        raise ValueError('SGLANG_OBS11_NOTICE_BINDING_UNVERIFIED')
    row.update(gap_marked_at_ms=mark_at, alert_at_ms=arrived, clock_uncertainty_ms=uncertainty,
               notice_marker_sha256=marker_digest, notice_ack_sha256=ack_digest)
    return marker_digest, ack_digest
