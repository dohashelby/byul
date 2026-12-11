"""Read only a current owned source/journal and retain exact private EVD inputs.

No network, publisher, capability issuer or deployment. Caller-owned live
verification is required to emit the event-specific dependency artifact.
"""
import os
from pathlib import Path
import stat
import time
import re

from .collection_event import (
    FileRead, MAX_JOURNAL, DEPENDENCY_FILE, review_event_read, scope_digest, validate_selection)
from guard.models import DataOrigin, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from ..obs11_notices import _context, _directory, _write, _read_regular


def read_owned_journal(path, *, owner_uid, role, scope, selection):
    """One stable full-file read. Errors retain bounded states, never raw errors."""
    scope_sha = scope_digest(scope); validate_selection(selection)
    if role not in {'management_listener', 'record_journal_reader'} or type(owner_uid) is not int or owner_uid < 0:
        raise ValueError('C_COLLECTION_READER_SCOPE_INVALID')
    receipt = {'schema': 'guard-c-event-journal-read/1', 'scope_sha256': scope_sha,
        'selection_sha256': sha256_hex(canonical_json(selection)), 'role': role}
    state, raw = 'READ_ERROR', None
    try:
        boot, process = _context(); path = Path(path).absolute()
        mono, wall = time.monotonic_ns(), time.time_ns()
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != owner_uid or before.st_mode & 0o022):
            raise ValueError('C_COLLECTION_UNSAFE_SOURCE')
        raw, identity = _read_regular(path, MAX_JOURNAL)
        after = path.lstat(); after_wall, after_mono = time.time_ns(), time.monotonic_ns()
        after_boot, after_process = _context()
        if ([before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns] != identity
                or [after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns] != identity
                or after.st_uid != owner_uid or stat.S_IMODE(before.st_mode) != stat.S_IMODE(after.st_mode)
                or after.st_gid != before.st_gid):
            raise ValueError('SGLANG_OBS11_JOURNAL_CHANGED_DURING_READ')
        if boot != after_boot or process != after_process or after_wall < wall or after_mono < mono:
            raise ValueError('C_COLLECTION_CLOCK_CHANGED')
        state = 'READ_OK'
        receipt.update(file_sha256=sha256_hex(raw), file_bytes=len(raw), source_identity=identity,
            owner_uid=owner_uid, owner_gid=after.st_gid, mode=stat.S_IMODE(after.st_mode),
            path_sha256=sha256_hex(os.fsencode(path)), process=process,
            clock={'boot_sha256': boot, 'epoch_ns': [wall, after_wall], 'monotonic_ns': [mono, after_mono]},
            producer_source_sha256=sha256_hex(Path(__file__).read_bytes()))
    except FileNotFoundError: state = 'NOT_PUBLISHED'
    except (PermissionError, OSError): state = 'READ_ERROR'
    except ValueError as error:
        state = {'SGLANG_OBS11_JOURNAL_CHANGED_DURING_READ': 'ACTIVE_FILE_CHANGED',
            'SGLANG_OBS11_JOURNAL_INVALID': 'JOURNAL_INCOMPLETE',
            'C_COLLECTION_CLOCK_CHANGED': 'CLOCK_CHANGED'}.get(str(error), 'UNSAFE_SOURCE')
    if state == 'READ_OK' and not _metadata_only(raw, role):
        state, raw = 'UNSUPPORTED_METADATA_SCHEMA', None
    receipt['read_state'] = state
    return FileRead(state, raw if state == 'READ_OK' else None, canonical_json(receipt))


def _metadata_only(raw, role):
    """A closed management-metadata profile, never arbitrary log retention."""
    from .collection_event import _rows
    source = {'schema', 'event_id', 'recorded_at', 'method', 'scope', 'actor', 'recording',
        'allowed_count', 'denied_count', 'path', 'status_code', 'allowed'}
    journal = {'schema', 'event_key', 'event_id', 'observed_at', 'source', 'kind', 'data_origin',
        'environment', 'run_id', 'target_ref', 'policy_ref', 'actor', 'method', 'path', 'status_code',
        'allowed', 'allowed_count', 'denied_count', 'write_failure_count', 'verdict'}
    try:
        for _, row in _rows(raw):
            if set(row) - (source if role == 'management_listener' else journal): return False
            if (row.get('schema') != ('runtime-management-access/1.0' if role == 'management_listener' else 'runtime-observation/1.0')
                    or row.get('method') != 'GET' or row.get('path') not in {'/ready', '/metrics', '/v1/models'}
                    or type(row.get('event_id')) is not str or re.fullmatch('[0-9a-f]{32}', row['event_id']) is None
                    or type(row.get('status_code')) is not int or not 100 <= row['status_code'] <= 599
                    or type(row.get('allowed')) is not bool): return False
            stamp = row.get('recorded_at' if role == 'management_listener' else 'observed_at')
            from .collection_capture import _stamp
            _stamp(stamp)
            if 'actor' in row and row['actor'] != {'state': 'unattributed', 'principal_id': None}: return False
            for key in ('allowed_count', 'denied_count', 'write_failure_count'):
                if key in row and (type(row[key]) is not int or row[key] < 0): return False
            if role == 'management_listener':
                if type(row.get('scope')) is not dict or set(row['scope']) != {'environment', 'run_id', 'target_ref', 'policy_ref'}: return False
                refs = row['scope']
                if 'recording' in row:
                    r = row['recording']
                    if (type(r) is not dict or set(r) != {'write_failure_count', 'last_write_error_class'}
                            or type(r['write_failure_count']) is not int or r['write_failure_count'] < 0
                            or r['last_write_error_class'] is not None and (type(r['last_write_error_class']) is not str
                                or re.fullmatch('[A-Za-z_][A-Za-z0-9_]{0,127}', r['last_write_error_class']) is None)): return False
            else:
                if (row.get('source') != 'management_listener' or row.get('kind') != 'management_access'
                        or row.get('data_origin') not in {'real', 'synthetic'}
                        or type(row.get('event_key')) is not str or re.fullmatch('[0-9a-f]{64}', row['event_key']) is None
                        or 'verdict' in row and row['verdict'] not in {'allowed', 'denied', 'unknown'}): return False
                refs = {k: row.get(k) for k in ('environment', 'run_id', 'target_ref', 'policy_ref')}
            if any(v is not None and (type(v) is not str or re.fullmatch(r'[\w.:-]{1,128}', v) is None) for v in refs.values()): return False
        return True
    except (ValueError, TypeError, KeyError): return False


def collect_event_originals(*, scope, selection, source_path, journal_path, source_owner_uid, journal_owner_uid, output):
    """Read exact existing metadata only. No live issuer or dependency seal."""
    from guard.executors.base import DraftArtifact
    scope_digest(scope); validate_selection(selection)
    directory = _directory(output); artifacts = []; reads = {}
    def save(name, raw):
        _write(directory, name, raw)
        artifacts.append(DraftArtifact(name=name, path=directory / name, collector='sglang-exact-event-read/1'))
    for role, path, uid in (('management_listener', source_path, source_owner_uid),
            ('record_journal_reader', journal_path, journal_owner_uid)):
        read = read_owned_journal(path, owner_uid=uid, role=role, scope=scope, selection=selection); reads[role] = read
        if read.raw is not None and not _metadata_only(read.raw, role):
            raise ValueError('C_COLLECTION_METADATA_PROFILE_UNSUPPORTED')
        save(role + '-read.json', read.receipt_raw)
        if read.raw is not None: save(role + '-original.jsonl', read.raw)
    reviewed = review_event_read(scope=scope, selection=selection,
        source_read=reads['management_listener'], journal_read=reads['record_journal_reader'])
    if reviewed['dependency_document'] is not None or reviewed['producer_authenticated'] is not False:
        raise ValueError('C_COLLECTION_UNQUALIFIED_READER_CANNOT_SEAL')
    for name, value in [('collection-event-scope.json', scope), ('collection-event-selection.json', selection),
            ('collection-event-read-review.json', reviewed)]: save(name, canonical_json(value))
    return reviewed, artifacts


def _selected(check, env, policy, plan, attempt_id, scope):
    from .trial_scope import _scope
    _scope(env)
    if (check.id != 'PLT-09' or check.executor != 'api_transport' or not plan.hash_ok() or not policy.hash_ok() or plan.inputs.policy != policy.ref()
            or env.ref() not in plan.inputs.environments or not plan.item(check.id).selected
            or plan.item(check.id).executor != check.executor or plan.item(check.id).check_revision != check.revision
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', attempt_id) is None
            or scope['environment_ref'] != env.ref().model_dump(mode='json')
            or scope['policy_ref'] != policy.ref().model_dump(mode='json') or scope['version'] != env.engine.version):
        raise ValueError('C_COLLECTION_SELECTED_GUARD_SCOPE_CHANGED')
    return {'schema': 'guard-sglang-event-read-attempt/1', 'plan_ref': plan.ref().model_dump(mode='json'),
        'attempt_id': attempt_id, 'scope_sha256': scope_digest(scope), 'producer_authenticated': False,
        'whole_scope_complete': False}


def attach_event_originals(draft, *, check, env, policy, plan, attempt_id, scope, selection,
        source_path, journal_path, source_owner_uid, journal_owner_uid, workdir):
    from guard.executors.base import DraftArtifact
    attempt = _selected(check, env, policy, plan, attempt_id, scope)
    if any(a.name == 'collection-event-attempt.json' for a in draft.artifacts):
        raise ValueError('C_COLLECTION_EVENT_ALREADY_ATTACHED')
    _, artifacts = collect_event_originals(scope=scope, selection=selection, source_path=source_path,
        journal_path=journal_path, source_owner_uid=source_owner_uid, journal_owner_uid=journal_owner_uid, output=workdir)
    path = Path(workdir) / 'collection-event-attempt.json'; _write(Path(workdir), path.name, canonical_json(attempt))
    draft.artifacts.extend([*artifacts, DraftArtifact(name=path.name, path=path, collector='sglang-exact-event-read/1')])
    return draft


def review_event_originals_report(store, report_ref, evidence_ref):
    from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report
    report, plan, results = _report_graph(store, report_ref); evd = _reader_for_report(store, report, plan, evidence_ref)
    result = _result_for_report(report, results, evd)
    env = store.resolve(evd.environment); policy = store.resolve(plan.inputs.policy)
    from guard.store.packs import get_pack
    check = get_pack(store, plan.inputs.pack).checks['PLT-09']
    read_json = lambda name: strict_json(_original(store, evd, name, 65536)[0], limit=65536)
    scope = read_json('collection-event-scope.json'); selection = read_json('collection-event-selection.json')
    attempt = read_json('collection-event-attempt.json'); saved = read_json('collection-event-read-review.json')
    if attempt != _selected(check, env, policy, plan, evd.execution.attempt_id, scope):
        raise ValueError('C_COLLECTION_EVENT_REPORT_SCOPE_CHANGED')
    reads = []
    for role in ('management_listener', 'record_journal_reader'):
        receipt, _ = _original(store, evd, role + '-read.json', 16384)
        meta = strict_json(receipt, limit=16384)
        raw = None
        if meta['read_state'] == 'READ_OK':
            if meta['file_bytes']:
                raw = _original(store, evd, role + '-original.jsonl', MAX_JOURNAL)[0]
            else:
                from guard.store.integrity import verify_attachment
                matches = [a for a in evd.artifacts if a.name == role + '-original.jsonl']
                if len(matches) != 1 or matches[0].bytes != 0:
                    raise ValueError('C_COLLECTION_EMPTY_ORIGINAL_MISSING')
                artifact = matches[0]; verify_attachment(store.root, artifact)
                with (store.root / artifact.path).open('rb') as stream: raw = stream.read(1)
                if raw or artifact.sha256 != sha256_hex(raw):
                    raise ValueError('C_COLLECTION_EMPTY_ORIGINAL_CHANGED')
        if raw is not None and not _metadata_only(raw, role): raise ValueError('C_COLLECTION_METADATA_ORIGINAL_CHANGED')
        reads.append(FileRead(meta['read_state'], raw, receipt))
    reviewed = review_event_read(scope=scope, selection=selection, source_read=reads[0], journal_read=reads[1])
    if reviewed != saved or reviewed['dependency_document'] is not None:
        raise ValueError('C_COLLECTION_UNQUALIFIED_READER_CANNOT_SEAL')
    return {'schema': 'guard-sglang-exact-event-original-report/1', 'source_report_ref': report.ref().model_dump(mode='json'),
        'evidence_ref': evd.ref().model_dump(mode='json'), 'original_result_ref': result.ref().model_dump(mode='json'),
        'original_security_verdict': result.verdicts.security.value, 'event_review': reviewed,
        'actual_TLS_sender_or_hop_verified': False, 'all_five_OBS11_records_verified': False,
        'live_capture_reauthenticated': False, 'official_report': False, 'whole_check_verified': False}


def recipe_files():
    from . import collection_event, collection_capture
    from .. import obs11_notices, obs11_notice_contract
    from .log_collection_report import recipe_files as original_graph
    return original_graph() | {Path(__file__), Path(collection_event.__file__), Path(collection_capture.__file__),
        Path(obs11_notices.__file__), Path(obs11_notice_contract.__file__)}

