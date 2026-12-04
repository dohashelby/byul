"""Read only a current owned source/journal and retain exact private EVD inputs.

No network, publisher, capability issuer or deployment. Caller-owned live
verification is required to emit the event-specific dependency artifact.
"""
import os
from pathlib import Path
import stat
import time

from guard.adapters.sglang_audit_auth_collection_event import (
    FileRead, MAX_JOURNAL, DEPENDENCY_FILE, review_event_read, scope_digest, validate_selection)
from guard.models import canonical_json, sha256_hex
from tools.sglang_reuse_c_obs11_witness import _context, _directory, _write
from tools.sglang_env_s_obs11 import _read_regular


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
    receipt['read_state'] = state
    return FileRead(state, raw if state == 'READ_OK' else None, canonical_json(receipt))


def collect_event_dependency(*, scope, selection, source_path, journal_path, source_owner_uid,
                             journal_owner_uid, output, verify_live_capture=None,
                             trusted_source_pins=None, capture_receipts=None):
    """Return a review and DraftArtifacts for main's same PLT-09 EVD attempt.

    Main binds these paths/UIDs to the current process/generation and supplies
    actual code-issued role capabilities. Neither file readability nor an
    offline descriptor can authorize publication of the dependency document.
    No retry: output must be new, private and inside the attempt workdir.
    """
    from guard.executors.base import DraftArtifact
    scope_digest(scope); validate_selection(selection)
    directory = _directory(output)
    reads = {}
    artifacts = []
    def save(name, raw):
        _write(directory, name, raw)
        artifacts.append(DraftArtifact(name=name, path=directory/name,
            collector='c-owned-exact-event-journal/1'))
    for role, path, uid in (('management_listener', source_path, source_owner_uid),
                            ('record_journal_reader', journal_path, journal_owner_uid)):
        read = read_owned_journal(path, owner_uid=uid, role=role, scope=scope, selection=selection)
        reads[role] = read
        save(role+'-read.json', read.receipt_raw)
        if read.raw is not None: save(role+'-original.jsonl', read.raw)
    report = review_event_read(scope=scope, selection=selection,
        source_read=reads['management_listener'], journal_read=reads['record_journal_reader'],
        verify_live_capture=verify_live_capture, trusted_source_pins=trusted_source_pins,
        capture_receipts=capture_receipts)
    save('collection-event-scope.json', canonical_json(scope))
    save('collection-event-selection.json', canonical_json(selection))
    save('collection-event-read-review.json', canonical_json(report))
    if report['dependency_document'] is not None:
        for role in reads: save(role+'-live-verification.json', capture_receipts[role])
        save(DEPENDENCY_FILE, canonical_json(report['dependency_document']))
    return report, artifacts


def bind_record_delivery_collector(*, scope, selection, source_path, journal_path, source_owner_uid,
                                   journal_owner_uid, verify_live_capture=None,
                                   trusted_source_pins=None, capture_receipts=None):
    """Bind actual read inputs in code, not a RunConfig authority declaration.

    Main installs this callback on KubernetesRecordDeliveryExecutor only inside
    the selected PLAN/attempt and after authenticating the exact live paths.
    """
    from copy import deepcopy
    from guard.executors.kubernetes_record_delivery import EventDependencyRead
    scope, selection = deepcopy(scope), deepcopy(selection)
    scope_digest(scope); validate_selection(selection)
    def collect(*, environment_ref, target_sha256, session, output):
        if (environment_ref != scope['environment_ref'] or target_sha256 != scope['target_sha256']
                or session != scope['session']):
            raise ValueError('C_COLLECTION_PRODUCT_SCOPE_CHANGED')
        report, artifacts = collect_event_dependency(scope=scope, selection=selection,
            source_path=source_path, journal_path=journal_path, source_owner_uid=source_owner_uid,
            journal_owner_uid=journal_owner_uid, output=output, verify_live_capture=verify_live_capture,
            trusted_source_pins=trusted_source_pins, capture_receipts=capture_receipts)
        return EventDependencyRead(environment_ref=environment_ref, target_sha256=target_sha256, session=session,
            scope_sha256=report['scope_sha256'], record=report['record'], event_key=report['event_key'],
            source_read_state=report['source_read_state'], artifacts=tuple(artifacts))
    return collect
