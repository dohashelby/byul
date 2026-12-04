"""Produce OBS-11 records from owned Runtime journals and collector snapshots."""
from datetime import datetime, timezone
import os
from pathlib import Path
import re
from secrets import token_hex
import stat
import time

from guard.collectors.file import load_bounded_json
from guard.executors import log_collection_gap
from guard.models import DataOrigin, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import _validate as validate_target
from tools import sglang_env_s_sessions as sessions


SNAPSHOT_SCHEMA = 'guard-env-s-obs11-journal-snapshot/1'
MAX_JOURNAL = 8 * 1024 * 1024
MAX_LINE = 256 * 1024
KINDS = {'management-source', 'observations', 'collector-status'}
HEX32 = re.compile(r'[0-9a-f]{32}')
HEX64 = re.compile(r'[0-9a-f]{64}')
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _identity(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _read_regular(path, limit):
    if os.name != 'posix':
        raise ValueError('SGLANG_OBS11_LINUX_REQUIRED')
    path = path.absolute()
    if any(item.is_symlink() for item in (path, *path.parents)):
        raise ValueError('SGLANG_OBS11_JOURNAL_SYMLINK')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError('SGLANG_OBS11_JOURNAL_INVALID')
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        current = path.lstat()
    if len(raw) != before.st_size or not _identity(before) == _identity(after) == _identity(current):
        raise ValueError('SGLANG_OBS11_JOURNAL_CHANGED_DURING_READ')
    return raw, _identity(before)


def _private_bytes(path, raw):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)


def snapshot(source, out, *, kind):
    """Copy a bounded stable prefix and timestamp the host read on two clocks."""
    if os.name != 'posix' or kind not in KINDS:
        raise ValueError('SGLANG_OBS11_SNAPSHOT_SCOPE_INVALID')
    boot = Path('/proc/sys/kernel/random/boot_id').read_bytes()
    if re.fullmatch(rb'[0-9a-f-]{36}\n', boot) is None:
        raise ValueError('SGLANG_OBS11_HOST_BOOT_UNAVAILABLE')
    monotonic_start, wall_start = time.monotonic_ns(), time.time_ns()
    raw, identity = _read_regular(source, MAX_JOURNAL)
    wall_end, monotonic_end = time.time_ns(), time.monotonic_ns()
    if wall_end < wall_start or kind != 'collector-status' and raw and not raw.endswith(b'\n'):
        raise ValueError('SGLANG_OBS11_SNAPSHOT_WINDOW_INCOMPLETE')
    if kind == 'collector-status' and type(strict_json(raw, limit=MAX_JOURNAL)) is not dict:
        raise ValueError('SGLANG_OBS11_COLLECTOR_STATUS_INVALID')
    receipt = {'schema': SNAPSHOT_SCHEMA, 'kind': kind, 'boot_id_sha256': sha256_hex(boot),
               'source_identity': identity, 'journal_sha256': sha256_hex(raw),
               'monotonic_ns': [monotonic_start, monotonic_end], 'epoch_ns': [wall_start, wall_end]}
    out.mkdir(mode=0o700)
    sessions._check_private(out, directory=True)
    _private_bytes(out / 'journal.jsonl', raw)
    _private_bytes(out / 'snapshot.json', canonical_json(receipt))
    return receipt


def _load_snapshot(path, kind):
    sessions._check_private(path, directory=True)
    for file in ('snapshot.json', 'journal.jsonl'):
        sessions._check_private(path / file)
    receipt_raw, _ = _read_regular(path / 'snapshot.json', 4096)
    row = strict_json(receipt_raw, limit=4096)
    raw, _ = _read_regular(path / 'journal.jsonl', MAX_JOURNAL)
    if (type(row) is not dict or set(row) != {'schema', 'kind', 'boot_id_sha256', 'source_identity',
            'journal_sha256', 'monotonic_ns', 'epoch_ns'} or row['schema'] != SNAPSHOT_SCHEMA or row['kind'] != kind
            or type(row['boot_id_sha256']) is not str or not HEX64.fullmatch(row['boot_id_sha256'])
            or row['journal_sha256'] != sha256_hex(raw) or kind != 'collector-status' and raw and not raw.endswith(b'\n')
            or type(row['source_identity']) is not list or len(row['source_identity']) != 5
            or any(type(v) is not int or v < 0 for v in row['source_identity']) or row['source_identity'][2] != len(raw)):
        raise ValueError('SGLANG_OBS11_SNAPSHOT_BINDING_INVALID')
    for field in ('monotonic_ns', 'epoch_ns'):
        values = row[field]
        if (type(values) is not list or len(values) != 2 or any(type(v) is not int or v <= 0 for v in values)
                or values[1] < values[0]):
            raise ValueError('SGLANG_OBS11_SNAPSHOT_BINDING_INVALID')
    return raw, row


def _jsonl(raw):
    for line in raw.splitlines():
        row = strict_json(line, limit=MAX_LINE)
        if type(row) is not dict:
            raise ValueError('SGLANG_OBS11_JOURNAL_ROW_INVALID')
        yield line, row


def _event_ms(stamp):
    if type(stamp) is not str:
        raise ValueError('SGLANG_OBS11_EVENT_CLOCK_INVALID')
    parsed = datetime.fromisoformat(stamp)
    if parsed.tzinfo is None or parsed < EPOCH:
        raise ValueError('SGLANG_OBS11_EVENT_CLOCK_INVALID')
    elapsed = parsed - EPOCH
    return elapsed.days * 86400000 + elapsed.seconds * 1000 + elapsed.microseconds // 1000


def _ceil_ms(ns):
    return (ns + 999999) // 1000000


def _clock_bound(receipts, max_source_clock_error_ms):
    if len({row['boot_id_sha256'] for row in receipts}) != 1:
        raise ValueError('SGLANG_OBS11_CAPTURE_SEQUENCE_UNVERIFIED')
    offsets = [wall - mono for row in receipts for wall, mono in zip(row['epoch_ns'], row['monotonic_ns'], strict=True)]
    return max_source_clock_error_ms + _ceil_ms(max(offsets) - min(offsets))


def _source_events(source_raw, chosen, environment, run_id):
    events = {}
    for line, row in _jsonl(source_raw):
        identifier = row.get('event_id')
        if type(identifier) is not str or identifier not in chosen:
            continue
        scope = row.get('scope')
        if (identifier in events or row.get('schema') != 'runtime-management-access/1.0'
                or row.get('method') != 'GET' or row.get('path') not in {'/ready', '/metrics', '/v1/models'}
                or row.get('allowed') is not True or row.get('status_code') != 200 or type(scope) is not dict
                or scope.get('environment') != environment or scope.get('run_id') != run_id
                or any(type(scope.get(key)) is not str or not scope[key] for key in ('target_ref', 'policy_ref'))):
            raise ValueError('SGLANG_OBS11_SOURCE_EVENT_UNVERIFIED')
        events[identifier] = (line, row, _event_ms(row.get('recorded_at')))
    return events


def _arrival_rows(raw, chosen):
    arrivals = {}
    for line, row in _jsonl(raw):
        identifier = row.get('event_id')
        if (type(identifier) is not str or identifier not in chosen or row.get('source') != 'management_listener'
                or row.get('kind') != 'management_access'):
            continue
        if identifier in arrivals or row.get('schema') != 'runtime-observation/1.0':
            raise ValueError('SGLANG_OBS11_AMBIGUOUS_ARRIVAL')
        arrivals[identifier] = line, row
    return arrivals


def _match_arrival(source_line, event, arrived, environment, run_id):
    origin = arrived.get('data_origin')
    if origin not in {'real', 'synthetic'}:
        raise ValueError('SGLANG_OBS11_ARRIVAL_ORIGIN_INVALID')
    # Runtime hashes the exact source line without the line terminator.
    expected_key = sha256_hex(b'\0'.join((b'management_listener', origin.encode('ascii'),
                                          environment.encode(), run_id.encode(), source_line)))
    if (arrived.get('event_key') != expected_key or arrived.get('observed_at') != event['recorded_at']
            or any(arrived.get(k) != event[k] for k in ('method', 'path', 'allowed', 'status_code'))
            or any(arrived.get(k) != event['scope'].get(k) for k in ('environment', 'run_id', 'target_ref', 'policy_ref'))):
        raise ValueError('SGLANG_OBS11_ARRIVAL_BINDING_UNVERIFIED')
    return expected_key, origin


def _project(source, before, after, *, selection, values, environment, run_id, generation_started_ms,
             max_source_clock_error_ms):
    source_raw, source_receipt = source
    before_raw, before_receipt = before
    after_raw, after_receipt = after
    receipts = (source_receipt, before_receipt, after_receipt)
    if (before_receipt['source_identity'][:2] != after_receipt['source_identity'][:2]
            or source_receipt['source_identity'][:2] == before_receipt['source_identity'][:2]
            or not after_raw.startswith(before_raw)
            or before_receipt['monotonic_ns'][1] > min(source_receipt['monotonic_ns'][0], after_receipt['monotonic_ns'][0])):
        raise ValueError('SGLANG_OBS11_CAPTURE_SEQUENCE_UNVERIFIED')
    clock_error = _clock_bound(receipts, max_source_clock_error_ms)
    chosen = set(selection.values())
    events = _source_events(source_raw, chosen, environment, run_id)
    previous_ids = {row['event_id'] for _, row in _jsonl(before_raw)
                    if type(row.get('event_id')) is str and row.get('source') == 'management_listener'}
    arrivals = _arrival_rows(after_raw[len(before_raw):], chosen)
    normal, notes, synthetic = [], [], False
    for record, identifier in sorted(selection.items()):
        if identifier not in events or identifier not in arrivals:
            notes.append({'record': record, 'diagnostic': 'SOURCE_OR_ARRIVAL_UNAVAILABLE'})
            continue
        source_line, event, event_ms = events[identifier]
        arrived_line, arrived = arrivals[identifier]
        expected_key, origin = _match_arrival(source_line, event, arrived, environment, run_id)
        synthetic |= origin == 'synthetic'
        if identifier in previous_ids:
            raise ValueError('SGLANG_OBS11_ARRIVAL_BINDING_UNVERIFIED')
        latest_ms = _ceil_ms(after_receipt['epoch_ns'][1])
        if (event_ms < generation_started_ms or event_ms <= _ceil_ms(before_receipt['epoch_ns'][1]) + clock_error
                or event_ms > latest_ms
                or event_ms > _ceil_ms(source_receipt['epoch_ns'][1]) + clock_error
                or clock_error > values['max_clock_uncertainty_ms'][record]
                or latest_ms - event_ms + clock_error > values['collection_deadline_ms'][record]):
            notes.append({'record': record, 'diagnostic': 'TIMELY_ARRIVAL_UNVERIFIED', 'event_key': expected_key})
            continue
        normal.append({'record': record, 'event_at_ms': event_ms, 'arrived_at_ms': latest_ms,
                       'gap_marked_at_ms': None, 'alert_at_ms': None, 'dependent_result': None,
                       'clock_uncertainty_ms': clock_error})
        notes.append({'record': record, 'event_key': expected_key, 'source_line_sha256': sha256_hex(source_line),
                      'arrival_line_sha256': sha256_hex(arrived_line), 'arrived_by_epoch_ms': latest_ms})
    return normal, notes, synthetic


def _valid_selection(selection, values):
    return (type(selection) is dict and 1 <= len(selection) <= 64 and selection.keys() <= set(values['required_records'])
            and all(type(value) is str and HEX32.fullmatch(value) for value in selection.values())
            and len(set(selection.values())) == len(selection))


def package(*, rounds, side, env, target, policy, runtime_environment, selection, max_source_clock_error_ms,
            source, before, after, out, outage=None, outage_selection=None, notice=None):
    _, receipt, index = sessions.verified_round(rounds)[side]
    values = policy.values.get('OBS-11')
    log_collection_gap.validate_policy_shape(values)
    if (env.engine.name != 'sglang' or env.engine.version != receipt['version'] or not env.hash_ok()
            or not policy.hash_ok() or target.get('environment_ref') != env.ref().model_dump(mode='json')
            or 'OBS-11' in policy.scope.exclude or (policy.scope.include and 'OBS-11' not in policy.scope.include)
            or target.get('lab') is not False or target.get('synthetic') is True
            or type(runtime_environment) is not str or not re.fullmatch(r'[\w.:-]{1,128}', runtime_environment)
            or type(max_source_clock_error_ms) is not int or max_source_clock_error_ms < 0
            or not _valid_selection(selection, values)):
        raise ValueError('SGLANG_OBS11_SELECTION_SCOPE_INVALID')
    if outage is not None:
        from tools import sglang_env_s_obs11_outage

    if (outage is None) != (outage_selection is None) or outage is not None and (
            outage.keys() != sglang_env_s_obs11_outage.SOURCES.keys() or not _valid_selection(outage_selection, values)
            or set(selection.values()).intersection(outage_selection.values()) or len(selection) + len(outage_selection) > 64):
        raise ValueError('SGLANG_OBS11_OUTAGE_SELECTION_SCOPE_INVALID')
    if notice is not None and (outage is None or type(notice) is not dict or notice.keys() != {'marker', 'acknowledgement'}):
        raise ValueError('SGLANG_OBS11_NOTICE_SCOPE_INVALID')
    binding, _ = validate_target(target, env)
    a, b, c = (_load_snapshot(path, kind) for path, kind in (
        (source, 'management-source'), (before, 'observations'), (after, 'observations')))
    context = {'values': values, 'environment': runtime_environment, 'run_id': binding['run_id'],
               'generation_started_ms': max(_event_ms(binding[role]['started_at']) for role in ('engine', 'probe')),
               'max_source_clock_error_ms': max_source_clock_error_ms}
    normal_rows, notes, synthetic = _project(a, b, c, selection=selection, **context)
    snapshots = {'source': a, 'before': b, 'after': c}
    outage_rows = []
    if outage is not None:
        additional = {name: _load_snapshot(outage[name], kind)
                      for name, kind in sglang_env_s_obs11_outage.SOURCES.items()}
        outage_rows, outage_notes, synthetic_outage = sglang_env_s_obs11_outage.project(
            a, c, additional, selection=outage_selection, **context)
        snapshots.update(additional)
        notes.extend(outage_notes)
        synthetic |= synthetic_outage
    schema = log_collection_gap.OUTAGE_SCHEMA if outage_rows else log_collection_gap.SCHEMA
    rows = normal_rows
    if outage_rows:
        rows = [{**row, **dict.fromkeys(log_collection_gap.OUTAGE_FIELDS)} for row in normal_rows] + outage_rows
    notice_pins = None
    if notice is not None:
        from tools import sglang_env_s_obs11_notice

        schema = log_collection_gap.NOTICE_SCHEMA
        for row in rows:
            row.update(dict.fromkeys(log_collection_gap.NOTICE_FIELDS))
        marker, ack = sglang_env_s_obs11_notice.attach(**notice, rows=outage_rows, notes=notes, snapshots=snapshots,
            env=env, target=target, policy=policy, run_id=binding['run_id'], clock_error_ms=max_source_clock_error_ms,
            synthetic=synthetic_outage)
        notice_pins = {'marker': marker, 'acknowledgement': ack}
    session = index['obs11_record_session']
    environment_ref = env.ref().model_dump(mode='json')
    status = {'schema': schema, 'session': session, 'environment_ref': environment_ref, 'events': rows}
    status_raw = canonical_json(log_collection_gap.validate_record(status, environment_ref=environment_ref, session=session)) if rows else None
    report = {'schema': 'guard-env-s-obs11-status-preparation/1', 'environment_ref': environment_ref,
              'target_sha256': sha256_hex(canonical_json(target)), 'policy_ref': policy.ref().model_dump(mode='json'),
              'side': side, 'session': session, 'probe_path': index['obs11_probe_path'],
              'data_origin': 'EXAMPLE' if synthetic or env.data_origin == DataOrigin.EXAMPLE else 'DECLARED',
              'normal_arrival_count': len(normal_rows), 'recovered_outage_count': len(outage_rows),
              'record_sha256': sha256_hex(status_raw) if status_raw is not None else None,
              'input_snapshot_sha256': {name: sha256_hex(canonical_json(item[1])) for name, item in snapshots.items()},
              'rows': notes, 'producer_authenticated': False, 'independent_event_verified': False,
              'outage_and_alert_assessed': False, 'gpu_execution': False}
    if notice_pins is not None:
        report['notice_inputs_sha256'] = notice_pins
        report['notice_timing'] = log_collection_gap.notice_timing(status, values)
    out.mkdir(mode=0o700)
    sessions._check_private(out, directory=True)
    if status_raw is not None:
        _private_bytes(out / 'collection-status.json', status_raw)
    _private_bytes(out / 'preparation.json', canonical_json(report))
    return report


def publish(*, bundle, workloads_path, env, target, side):
    """Atomically expose one prepared status file through the staged read-only probe mount."""
    from tools import sglang_env_s_workloads as workloads

    if os.name != 'posix' or os.geteuid() != 0:
        raise ValueError('SGLANG_OBS11_PUBLISH_REQUIRES_LOCAL_ROOT')
    sessions._check_private(bundle, directory=True)
    sessions._check_private(bundle / 'preparation.json')
    report_raw, _ = _read_regular(bundle / 'preparation.json', 65536)
    report = strict_json(report_raw, limit=65536)
    environment_ref = env.ref().model_dump(mode='json')
    target_sha256 = sha256_hex(canonical_json(target))
    if (type(report) is not dict or report.get('schema') != 'guard-env-s-obs11-status-preparation/1'
            or report.get('data_origin') != 'DECLARED' or env.data_origin == DataOrigin.EXAMPLE
            or report.get('environment_ref') != environment_ref or target.get('environment_ref') != environment_ref
            or report.get('side') != side or report.get('target_sha256') != target_sha256
            or target.get('lab') is not False or target.get('synthetic') is True):
        raise ValueError('SGLANG_OBS11_PUBLISH_SCOPE_UNVERIFIED')
    binding, _ = validate_target(target, env)
    rendered = load_bounded_json(workloads_path)
    entry = rendered['sides'][side]
    run_id = binding['run_id']
    round_id = run_id.removesuffix('-' + side)
    node = workloads.NODE_ROOT / round_id / side
    session = report.get('session')
    if (rendered.get('schema') != 'guard-sglang-env-s-workloads/1' or not workloads.RUN_ID.fullmatch(round_id)
            or run_id != round_id + '-' + side or run_id != entry.get('run_id') or str(node) != entry.get('node_root')
            or type(session) is not str or not HEX32.fullmatch(session) or session != entry.get('obs11_record_session')
            or binding['probe']['pod'] != entry.get('probe_name') or env.engine.version != entry.get('version')
            or any(binding[role]['image'] != entry.get('image') for role in ('engine', 'probe'))
            or binding['probe']['node'] != binding['engine']['node']):
        raise ValueError('SGLANG_OBS11_PUBLISH_PROBE_UNVERIFIED')
    stage_raw, _ = _read_regular(Path(str(node)) / 'stage.json', 4096)
    stage = strict_json(stage_raw, limit=4096)
    if (stage.get('workloads_sha256') != sha256_hex(canonical_json(rendered))
            or stage.get('obs11_record_session') != session):
        raise ValueError('SGLANG_OBS11_PUBLISH_STAGE_UNVERIFIED')
    sessions._check_private(bundle / 'collection-status.json')
    status_raw, _ = _read_regular(bundle / 'collection-status.json', 512 * 1024)
    status = log_collection_gap.validate_record(strict_json(status_raw, limit=512 * 1024),
        environment_ref=environment_ref, session=session)
    outage_count = sum(row.get('absence_confirmed_through_ms') is not None for row in status['events'])
    noticed = [row for row in status['events'] if row.get('notice_marker_sha256') is not None]
    if status['schema'] == log_collection_gap.NOTICE_SCHEMA and len(noticed) != 1:
        raise ValueError('SGLANG_OBS11_PUBLISH_RECORD_UNVERIFIED')
    published_notice, = noticed or [None]
    if published_notice is not None and report.get('notice_inputs_sha256') != {
            'marker': published_notice['notice_marker_sha256'], 'acknowledgement': published_notice['notice_ack_sha256']}:
        raise ValueError('SGLANG_OBS11_PUBLISH_RECORD_UNVERIFIED')
    if (sha256_hex(status_raw) != report.get('record_sha256')
            or len(status['events']) - outage_count != report.get('normal_arrival_count')
            or outage_count != report.get('recovered_outage_count', 0)
            or any((row['dependent_result'] is not None or row is not published_notice
                    and any(row[key] is not None for key in ('gap_marked_at_ms', 'alert_at_ms')))
                   for row in status['events'])):
        raise ValueError('SGLANG_OBS11_PUBLISH_RECORD_UNVERIFIED')
    from guard.executors.kubernetes_record_delivery import SCHEMA as DELIVERY_SCHEMA, SOURCE as DELIVERY_SOURCE
    from guard.executors.kubernetes_record_delivery import matching_arrivals

    delivery = {'schema': DELIVERY_SCHEMA, 'source': DELIVERY_SOURCE, 'environment_ref': environment_ref,
                'target_sha256': target_sha256, 'session': session, 'status_sha256': report['record_sha256'],
                'source_snapshot_sha256': report['input_snapshot_sha256']['source'],
                'journal_snapshot_sha256': report['input_snapshot_sha256']['after'],
                'arrivals': [row for row in report['rows'] if 'arrived_by_epoch_ms' in row]}
    matching_arrivals(delivery, status, environment_ref=environment_ref, target_sha256=target_sha256,
                      session=session, status_sha256=report['record_sha256'])
    delivery_raw = canonical_json(delivery)
    _install_status(node / 'collection' / 'data' / session, status_raw, delivery_raw=delivery_raw)
    return {'record_sha256': report['record_sha256'], 'side': side, 'session': session,
            'probe_path': entry['obs11_probe_path'], 'delivery_receipt_sha256': sha256_hex(delivery_raw),
            'gpu_execution': False}


def _install_status(destination, status_raw, *, delivery_raw=None):
    from tools import sglang_env_s_workloads as workloads

    directory = workloads.open_node_directory(destination)
    try:
        owner = os.fstat(directory)
        if (owner.st_uid, owner.st_gid, stat.S_IMODE(owner.st_mode)) != (workloads.ENGINE_UID, workloads.ENGINE_GID, 0o700):
            raise ValueError('SGLANG_OBS11_PUBLISH_DIRECTORY_UNVERIFIED')
        def install(name, raw):
            temporary = '.' + token_hex(16)
            workloads._write_node_file(directory, temporary, raw, uid=workloads.ENGINE_UID, gid=workloads.ENGINE_GID)
            try:
                os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            finally:
                os.unlink(temporary, dir_fd=directory)

        if delivery_raw is not None:
            try:
                install('record-delivery.json', delivery_raw)
            except FileExistsError:
                # A prior interrupted publication can resume only with the very same receipt.
                fd = os.open('record-delivery.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                with os.fdopen(fd, 'rb') as stream:
                    existing = os.fstat(stream.fileno())
                    if (not stat.S_ISREG(existing.st_mode) or existing.st_size != len(delivery_raw)
                            or (existing.st_uid, existing.st_gid, stat.S_IMODE(existing.st_mode))
                            != (workloads.ENGINE_UID, workloads.ENGINE_GID, 0o600)
                            or stream.read(len(delivery_raw) + 1) != delivery_raw
                            or _identity(os.fstat(stream.fileno())) != _identity(existing)):
                        raise ValueError('SGLANG_RECORD_DELIVERY_PUBLICATION_CONFLICT') from None
        install('collection-status.json', status_raw)
    finally:
        os.close(directory)
