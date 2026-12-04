"""Correlate a controlled OBS-11 record with native collector and journal evidence."""
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from tools import sglang_env_s_obs11 as journal


SOURCES = {'collector-before': 'collector-status', 'collector-failed': 'collector-status',
           'during': 'observations', 'recovered-journal': 'observations', 'collector-recovered': 'collector-status'}


def _collector(snapshot, *, environment, run_id, clock_error):
    raw, receipt = snapshot
    document = strict_json(raw, limit=journal.MAX_JOURNAL)
    generated = journal._event_ms(document.get('generated_at'))
    rows = [row for row in document['collectors'] if row.get('source') == 'observation_feed_management_listener']
    if len(rows) != 1 or generated > journal._ceil_ms(receipt['epoch_ns'][1]) + clock_error:
        raise ValueError('SGLANG_OBS11_COLLECTOR_WINDOW_UNVERIFIED')
    row, = rows
    value = row['last_value']
    origin = row.get('data_origin')
    errors = value.get('storage_errors_total')
    success = journal._event_ms(row.get('last_success_at'))
    if (origin not in {'real', 'synthetic'} or value.get('data_origin') != origin
            or value.get('kind') != 'management_listener' or value.get('environment') != environment
            or value.get('run_id') != run_id or type(errors) is not int or errors < 0
            or success > generated):
        raise ValueError('SGLANG_OBS11_COLLECTOR_SCOPE_UNVERIFIED')
    return row, value, generated, success, errors, origin


def project(source, normal_after, snapshots, *, selection, values, environment, run_id, generation_started_ms,
            max_source_clock_error_ms):
    initial_raw, initial = normal_after
    during_raw, during = snapshots['during']
    recovered_raw, recovered = snapshots['recovered-journal']
    sequence = [initial, *(snapshots[key][1] for key in SOURCES)]
    if (any(a['monotonic_ns'][1] > b['monotonic_ns'][0] for a, b in zip(sequence, sequence[1:]))
            or not initial['source_identity'][:2] == during['source_identity'][:2] == recovered['source_identity'][:2]
            or source[1]['source_identity'][:2] == initial['source_identity'][:2]
            or not during_raw.startswith(initial_raw) or not recovered_raw.startswith(during_raw)):
        raise ValueError('SGLANG_OBS11_OUTAGE_JOURNAL_UNVERIFIED')
    clock_error = journal._clock_bound([source[1], *sequence], max_source_clock_error_ms)
    before, failed, after = (_collector(snapshots[key], environment=environment, run_id=run_id, clock_error=clock_error)
                             for key in ('collector-before', 'collector-failed', 'collector-recovered'))
    failed_at = journal._event_ms(failed[1].get('last_storage_error_at'))
    if (before[0].get('state') != 'ok' or failed[0].get('state') not in {'error', 'stale'}
            or failed[0].get('last_error_kind') != 'ObservationFeedFailure' or failed[1].get('mode') != 'save_failed'
            or failed[1].get('last_storage_operation') not in {'event_record', 'checkpoint'}
            or after[0].get('state') != 'ok' or after[1].get('mode') == 'save_failed'
            or not before[4] < failed[4] <= after[4] or len({before[5], failed[5], after[5]}) != 1
            or before[2] + clock_error < initial['epoch_ns'][0] // 1000000
            or after[2] + clock_error < recovered['epoch_ns'][0] // 1000000
            or not generation_started_ms <= before[3] <= before[2] < failed_at <= failed[2] < after[3] <= after[2]):
        raise ValueError('SGLANG_OBS11_STORAGE_OUTAGE_UNVERIFIED')

    chosen = set(selection.values())
    events = journal._source_events(source[0], chosen, environment, run_id)
    seen_during = journal._arrival_rows(during_raw, chosen)
    arrivals = journal._arrival_rows(recovered_raw[len(during_raw):], chosen)
    absence_through = during['epoch_ns'][0] // 1000000
    recovered_by = max(journal._ceil_ms(recovered['epoch_ns'][1]), after[2] + 1)
    rows, notes = [], []
    for record, identifier in sorted(selection.items()):
        if identifier not in events or identifier in seen_during or identifier not in arrivals:
            notes.append({'record': record, 'diagnostic': 'OUTAGE_EVENT_OR_RECOVERY_UNAVAILABLE'})
            continue
        source_line, event, occurred = events[identifier]
        arrival_line, arrival = arrivals[identifier]
        event_key, origin = journal._match_arrival(source_line, event, arrival, environment, run_id)
        if (origin != failed[5] or not before[2] + clock_error < occurred <= failed_at + clock_error
                or occurred > journal._ceil_ms(source[1]['epoch_ns'][1]) + clock_error
                or failed_at > absence_through + clock_error
                or after[3] < absence_through - clock_error
                or clock_error > values['max_clock_uncertainty_ms'][record]
                or absence_through - occurred - clock_error - 1 <= values['collection_deadline_ms'][record]):
            notes.append({'record': record, 'diagnostic': 'OUTAGE_EVENT_DEADLINE_BINDING_UNVERIFIED'})
            continue
        rows.append({'record': record, 'event_at_ms': occurred, 'arrived_at_ms': recovered_by,
                     'gap_marked_at_ms': None, 'alert_at_ms': None, 'dependent_result': None,
                     'clock_uncertainty_ms': clock_error, 'absence_confirmed_through_ms': absence_through,
                     'collector_storage_error_at_ms': failed_at, 'collector_recovered_at_ms': recovered_by})
        notes.append({'record': record, 'diagnostic': 'OUTAGE_AND_RECOVERED_ARRIVAL_OBSERVED',
                      'event_key': event_key, 'source_line_sha256': sha256_hex(source_line),
                      'arrival_line_sha256': sha256_hex(arrival_line),
                      'collector_storage_error_delta': failed[4] - before[4]})
    return rows, notes, failed[5] == 'synthetic'
