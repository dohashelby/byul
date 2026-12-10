"""Pinned, already retained log copies -> existing protected OBS-03 projection.

No container/engine request or log writer is started. A stable local copy is
not an authenticated producing process or an independent arrival clock.
"""
from copy import deepcopy
import math
import os
from pathlib import Path
import re
import stat
import time

from guard.executors.base import DraftArtifact
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .field_originals import _original, _report_graph, _reader_for_report
from .log_collection import (prepare_log_collection, collect_log_originals, prepare_log_outputs,
    publish_log_original, ARTIFACT as READS)
from .log_collection_report import review_collected_log_report

ARTIFACT = 'sglang-existing-log-file-read-receipts.json'
MAX_BYTES = 65536


def _identity(value):
    return {k: getattr(value, 'st_' + k) for k in ('dev', 'ino', 'mode', 'size', 'mtime_ns', 'ctime_ns')}


def _same_file(path_identity, descriptor_identity):
    # CPython 3.12 Windows path stat and descriptor fstat can expose distinct
    # ctime meanings. Compare each API's complete identity before/after; only
    # the cross-API comparison omits ctime. Content SHA is independently pinned.
    return all(path_identity[k] == descriptor_identity[k] for k in path_identity if k != 'ctime_ns')


def _path(path):
    if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('C_LOG_FILE_REGULAR_ORIGINAL_REQUIRED')
    value = path.lstat()
    if not stat.S_ISREG(value.st_mode):
        raise ValueError('C_LOG_FILE_REGULAR_ORIGINAL_REQUIRED')
    return _identity(value)


class ExistingLogFileReader:
    def __init__(self, env, target, prepared, source, original):
        if (prepared.get('schema') != 'guard-sglang-log-collection-preparation/1'
                or prepared.get('environment_ref') != env.ref().model_dump(mode='json')
                or prepared.get('target_sha256') != sha256_hex(canonical_json(target))
                or source not in prepared.get('source_inventory', [])
                or source.get('kind') != 'container_file' or source.get('role') != 'copy'
                or type(source.get('path')) is not str or not Path(source['path']).is_absolute()
                or type(original) is not dict or set(original) != {'source_id', 'raw_sha256'}
                or original['source_id'] != source['id'] or type(original['raw_sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}', original['raw_sha256']) is None):
            raise ValueError('C_LOG_FILE_SELECTED_COPY_REQUIRED')
        self.source = deepcopy(source)
        self.prepared = deepcopy(prepared)
        self.expected = original['raw_sha256']
        self.used = False
        self.records = []

    def __call__(self, source, window, *, timeout):
        if (self.used or source != self.source or type(window) is not dict or set(window) != {'since', 'until'}
                or type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 300):
            raise ValueError('C_LOG_FILE_READ_SCOPE_CHANGED_OR_ALREADY_USED')
        self.used = True
        started = time.monotonic_ns()
        row = {'source_id': source['id'], 'source_sha256': sha256_hex(canonical_json(source)),
            'preparation_sha256': sha256_hex(canonical_json(self.prepared)),
            'expected_original_sha256': self.expected, 'window': deepcopy(window),
            'started_ns': started, 'finished_ns': None, 'read_state': 'SOURCE_FILE_UNAVAILABLE',
            'file_identity': None, 'raw_sha256': None, 'raw_bytes': None,
            'producer_authenticated': False, 'independent_clock_verified': False}
        try:
            path = Path(source['path'])
            before = _path(path)
            if not 0 <= before['size'] <= MAX_BYTES:
                raise ValueError('C_LOG_FILE_BOUNDED_ORIGINAL_REQUIRED')
            flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
            fd = os.open(path, flags)
            with os.fdopen(fd, 'rb') as stream:
                opened = _identity(os.fstat(stream.fileno()))
                if not _same_file(before, opened) or not stat.S_ISREG(opened['mode']):
                    raise ValueError('C_LOG_FILE_ORIGINAL_CHANGED')
                raw = stream.read(MAX_BYTES + 1)
                after = _identity(os.fstat(stream.fileno()))
            if opened != after or before != _path(path) or len(raw) != before['size'] or sha256_hex(raw) != self.expected:
                raise ValueError('C_LOG_FILE_ORIGINAL_CHANGED')
            text = raw.decode('utf-8', 'strict')
            if time.monotonic_ns() - started > timeout * 10**9:
                raise ValueError('C_LOG_FILE_READ_BUDGET_EXHAUSTED')
            row.update(read_state='SOURCE_FILE_RETURNED', file_identity=opened, raw_sha256=self.expected, raw_bytes=len(raw))
            return {'source': deepcopy(source), 'window': deepcopy(window), 'text': text, 'returncode': 0,
                'identity_stable': True, 'file_identity_stable': True,
                # A finite pinned copy can contain a complete JSON final line
                # without a trailing newline. The unchanged strict analyzer,
                # not live container-stream framing, checks JSON completeness.
                'source_complete': True, 'truncated': False, 'timed_out': False,
                'raw_retained_sha256': self.expected, 'raw_retained_bytes': len(raw),
                'unredacted_source_capture_sha256': self.expected}
        finally:
            row['finished_ns'] = time.monotonic_ns()
            self.records.append(row)


def collect_existing_file_log_originals(*, check, env, policy, plan, attempt_id, sources, trial, target,
        workdir, originals, additional_readers=None, runner=None, binary='kubectl', max_duration_seconds=30):
    args = dict(check=check, env=env, policy=policy, plan=plan, attempt_id=attempt_id,
        sources=sources, trial=trial, target=target)
    prepared = prepare_log_collection(**args)
    prepare_log_outputs(workdir, ['log_samples.json', READS, ARTIFACT])
    copies = [s for s in sources if s['kind'] == 'container_file' and s['role'] == 'copy']
    if (type(originals) is not list or not copies or len(originals) != len(copies)
            or any(type(o) is not dict or type(o.get('source_id')) is not str for o in originals)
            or {o['source_id'] for o in originals} != {s['id'] for s in copies}):
        raise ValueError('C_LOG_FILE_EXACT_ORIGINAL_INVENTORY_REQUIRED')
    readers = {} if additional_readers is None else dict(additional_readers)
    owned = []
    for source in copies:
        if source['id'] in readers:
            raise ValueError('C_LOG_FILE_READER_NOT_UNIQUE')
        original = next(o for o in originals if o['source_id'] == source['id'])
        reader = ExistingLogFileReader(env, target, prepared, source, original)
        readers[source['id']] = reader
        owned.append(reader)
    kubernetes = any(s['kind'] == 'kubernetes_pod_logs' and s['role'] == 'engine' for s in sources)
    if kubernetes:
        from .log_kubernetes_reader import collect_kubernetes_log_originals
        draft = collect_kubernetes_log_originals(**args, workdir=workdir, additional_readers=readers,
            runner=runner, binary=binary, max_duration_seconds=max_duration_seconds)
    else:
        if runner is not None:
            raise ValueError('C_LOG_FILE_UNUSED_TRANSPORT_RUNNER')
        draft = collect_log_originals(**args, workdir=workdir, readers=readers, max_duration_seconds=max_duration_seconds)
    packet = {'schema': 'guard-sglang-existing-log-file-read-receipts/1',
        'preparation_sha256': sha256_hex(canonical_json(prepared)), 'rows': [r for reader in owned for r in reader.records],
        'selected_copy_source_ids': [s['id'] for s in copies], 'kubernetes_engine_reader_used': kubernetes,
        'producer_authenticated': False, 'independent_clock_verified': False, 'whole_check_verified': False}
    path = Path(workdir) / ARTIFACT
    publish_log_original(path, canonical_json(packet))
    draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=path, collector='sglang-existing-log-file-reader/1'))
    return draft


def review_existing_file_log_report(store, report_ref, evidence_ref):
    report, plan, _ = _report_graph(store, report_ref)
    evd = _reader_for_report(store, report, plan, evidence_ref)
    raw, artifact = _original(store, evd, ARTIFACT, 256 * 1024)
    packet = strict_json(raw, limit=256 * 1024)
    rr, _ = _original(store, evd, READS, 256 * 1024)
    reads = strict_json(rr, limit=256 * 1024)
    sr, _ = _original(store, evd, 'log_samples.json', 16 * 1024**2)
    sample = strict_json(sr, limit=16 * 1024**2)['capture']
    if (type(packet) is not dict or set(packet) != {'schema', 'preparation_sha256', 'rows',
            'selected_copy_source_ids', 'kubernetes_engine_reader_used', 'producer_authenticated',
            'independent_clock_verified', 'whole_check_verified'}
            or packet['schema'] != 'guard-sglang-existing-log-file-read-receipts/1'
            or packet['preparation_sha256'] != sha256_hex(canonical_json(reads['preparation']))
            or type(packet['kubernetes_engine_reader_used']) is not bool
            or any(packet[k] is not False for k in ('producer_authenticated', 'independent_clock_verified', 'whole_check_verified'))):
        raise ValueError('C_LOG_FILE_RECEIPT_SCOPE_CHANGED')
    if packet['kubernetes_engine_reader_used']:
        from .log_kubernetes_reader import review_kubernetes_log_report
        reviewed = review_kubernetes_log_report(store, report_ref, evidence_ref)
    else:
        reviewed = review_collected_log_report(store, report_ref, evidence_ref)
    inventory = reads['preparation']['source_inventory']
    required = [s['id'] for s in inventory if s['kind'] == 'container_file' and s['role'] == 'copy']
    if (not required or packet['selected_copy_source_ids'] != required or type(packet['rows']) is not list
            or len(packet['rows']) > len(required)
            or packet['kubernetes_engine_reader_used'] != any(s['kind'] == 'kubernetes_pod_logs' and s['role'] == 'engine' for s in inventory)):
        raise ValueError('C_LOG_FILE_SOURCE_INVENTORY_CHANGED')
    seen = set(); bound = set(); discarded = []
    for row in packet['rows']:
        keys = {'source_id', 'source_sha256', 'preparation_sha256', 'expected_original_sha256', 'window',
            'started_ns', 'finished_ns', 'read_state', 'file_identity', 'raw_sha256', 'raw_bytes',
            'producer_authenticated', 'independent_clock_verified'}
        if type(row) is not dict or set(row) != keys:
            raise ValueError('C_LOG_FILE_READ_ORIGINAL_CHANGED')
        sid = row['source_id']
        source = next((s for s in inventory if s['id'] == sid), None)
        read = next((r for r in reads['rows'] if r['source_id'] == sid), None)
        if (sid not in required or sid in seen or source is None or read is None
                or row['source_sha256'] != sha256_hex(canonical_json(source))
                or row['preparation_sha256'] != packet['preparation_sha256'] or row['window'] != sample['window']
                or type(row['expected_original_sha256']) is not str or re.fullmatch('[0-9a-f]{64}', row['expected_original_sha256']) is None
                or any(row[k] is not False for k in ('producer_authenticated', 'independent_clock_verified'))
                or any(type(row[k]) is not int for k in ('started_ns', 'finished_ns'))
                or not read['controller_read_interval_ns'][0] <= row['started_ns'] <= row['finished_ns'] <= read['controller_read_interval_ns'][1]):
            raise ValueError('C_LOG_FILE_READ_ORIGINAL_CHANGED')
        seen.add(sid)
        captures = [c for c in sample['captures'] if c['source']['id'] == sid]
        if row['read_state'] == 'SOURCE_FILE_RETURNED':
            identity = row['file_identity']
            if (type(identity) is not dict or set(identity) != {'dev', 'ino', 'mode', 'size', 'mtime_ns', 'ctime_ns'}
                    or any(type(v) is not int for v in identity.values()) or not stat.S_ISREG(identity['mode'])
                    or type(row['raw_bytes']) is not int or not 0 <= row['raw_bytes'] <= MAX_BYTES
                    or row['raw_bytes'] != identity['size'] or row['raw_sha256'] != row['expected_original_sha256']):
                raise ValueError('C_LOG_FILE_READ_ORIGINAL_CHANGED')
            if read['read_state'] == 'READ_BUDGET_EXHAUSTED':
                if captures or read['text_original_sha256'] is not None:
                    raise ValueError('C_LOG_FILE_READ_ORIGINAL_CHANGED')
                discarded.append(sid)
            elif (read['read_state'] != 'READ_RETURNED' or len(captures) != 1
                    or row['raw_sha256'] != read['text_original_sha256']
                    or row['raw_sha256'] != captures[0]['raw_retained_sha256']
                    or row['raw_bytes'] != captures[0]['raw_retained_bytes']):
                raise ValueError('C_LOG_FILE_READ_ORIGINAL_CHANGED')
            else:
                bound.add(sid)
        elif (row['read_state'] != 'SOURCE_FILE_UNAVAILABLE' or read['read_state'] != 'READ_FAILED_OR_INVALID'
                or captures or any(row[k] is not None for k in ('file_identity', 'raw_sha256', 'raw_bytes'))):
            raise ValueError('C_LOG_FILE_READ_ORIGINAL_CHANGED')
    return {**reviewed, 'schema': 'guard-sglang-existing-log-file-report-supplement/1',
        'existing_file_receipt_sha256': artifact.sha256, 'selected_copy_source_ids': required,
        'same_attempt_copy_bytes_correlated': bool(required) and set(required) <= bound,
        'missing_or_unavailable_copy_source_ids': sorted(set(required) - bound),
        'discarded_copy_source_ids': discarded, 'local_copy_identity_is_producer_identity': False,
        'producer_authenticated': False, 'independent_clock_verified': False, 'whole_check_verified': False}


def recipe_files():
    from .log_kubernetes_reader import recipe_files as parent
    return parent() | {Path(__file__)}
