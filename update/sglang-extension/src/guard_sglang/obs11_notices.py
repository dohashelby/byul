"""Consume existing owned marker/ACK/context sets, without issuing notices.

No transport, fault injection, acknowledgement production or role issuer.
Stable file reads do not authenticate a receiver or establish a source event.
"""
from pathlib import Path
import os
import re
import stat
import time

from .obs11_notice_contract import scope_digest, review_bound_notice_set
from guard.executors.base import DraftArtifact
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json

_ACK={'schema','marker_sha256','boot_id_sha256','monotonic_ns','epoch_ns'}
_CONTEXT={'schema','scope_sha256','marker_sha256','ack_sha256','clock','process','producer_source_sha256'}


def collect_existing_notices(*,scope,selections,record_bindings,notice_refs,
                             reference_clocks,base_error_ms,owner_uid,output):
    """Return metadata-only original DraftArtifacts and an unqualified review.

    Each notice_refs item is a marker/ack/context dict of {path,sha256}.
    Actual record/event bindings must come from the typed source consumer.
    Publisher absence, file errors and timing uncertainty never seal dependency
    EVD or establish an operational incident. No retries or source writes.
    """
    if os.name!='posix':raise ValueError('C_NOTICE_SET_POSIX_REQUIRED')
    scope_sha=scope_digest(scope)
    if (type(notice_refs) is not list or not 1<=len(notice_refs)<=64
            or type(selections) is not list or len(notice_refs)!=len(selections)
            or type(owner_uid) is not int or owner_uid<0):
        raise ValueError('C_NOTICE_SET_INPUT_INVALID')
    # Validate every reference before reading any original or creating output.
    for refs in notice_refs:
        if type(refs) is not dict or set(refs)!={'marker','ack','context'}:
            raise ValueError('C_NOTICE_SET_INPUT_INVALID')
        for ref in refs.values():
            if (type(ref) is not dict or set(ref)!={'path','sha256'} or type(ref['path']) is not str
                    or not ref['path'] or type(ref['sha256']) is not str
                    or re.fullmatch('[0-9a-f]{64}',ref['sha256']) is None):
                raise ValueError('C_NOTICE_SET_INPUT_INVALID')
    boot,process=_context();mono,wall=time.monotonic_ns(),time.time_ns()
    parsed=[];raws=[];reads=[];errors=[]
    for index,refs in enumerate(notice_refs):
        row=[]
        for kind in ('marker','ack','context'):
            ref=refs[kind];path=Path(ref['path']).absolute();state='READ_ERROR';data=None
            try:
                before=path.lstat()
                if (not stat.S_ISREG(before.st_mode) or before.st_uid!=owner_uid
                        or stat.S_IMODE(before.st_mode)&0o077):
                    raise ValueError('C_NOTICE_SET_UNSAFE_SOURCE')
                data,identity=_read_regular(path,16384);after=path.lstat()
                if (after.st_uid!=before.st_uid or after.st_gid!=before.st_gid
                        or stat.S_IMODE(after.st_mode)!=stat.S_IMODE(before.st_mode)
                        or [before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns]!=identity):
                    raise ValueError('SGLANG_OBS11_JOURNAL_CHANGED_DURING_READ')
                if sha256_hex(data)!=ref['sha256']:raise ValueError('C_NOTICE_SET_PIN_MISMATCH')
                value=strict_json(data,limit=16384)
                if type(value) is not dict or set(value)!={'marker':FIELDS,'ack':_ACK,'context':_CONTEXT}[kind]:
                    raise ValueError('C_NOTICE_SET_METADATA_INVALID')
                state='READ_OK'
            except FileNotFoundError:state='NOT_PUBLISHED'
            except OSError:state='READ_ERROR'
            except (ValueError,TypeError) as error:
                state={'C_NOTICE_SET_UNSAFE_SOURCE':'UNSAFE_SOURCE','C_NOTICE_SET_PIN_MISMATCH':'PIN_MISMATCH',
                    'SGLANG_OBS11_JOURNAL_CHANGED_DURING_READ':'ACTIVE_FILE_CHANGED'}.get(str(error),'INVALID_METADATA')
            reads.append({'index':index,'kind':kind,'state':state,'expected_sha256':ref['sha256'],
                **({'source_identity':identity,'owner_uid':after.st_uid,'mode':stat.S_IMODE(after.st_mode)}
                    if state=='READ_OK' else {})})
            if state!='READ_OK':errors.append(state)
            row.append(data if state=='READ_OK' else None)
            if state=='READ_OK':raws.append((f'notice-{index:02d}-{kind}.json',data))
        parsed.append(tuple(row))
    after_wall,after_mono=time.time_ns(),time.monotonic_ns();after_boot,after_process=_context()
    if boot!=after_boot or process!=after_process or after_wall<wall or after_mono<mono:
        errors.append('READER_CONTEXT_CHANGED')
    review=None
    if not errors:
        try:
            review=review_bound_notice_set(scope=scope,selections=selections,notice_originals=parsed,
                reference_clocks=reference_clocks,base_error_ms=base_error_ms,record_bindings=record_bindings)
        except (ValueError,KeyError,TypeError):errors.append('NOTICE_RELATION_UNVERIFIED')
    # Never retain arbitrary metadata when its set/relation is invalid. Source
    # errors remain distinct, but no raw exception or private path is exported.
    directory=_directory(output);artifacts=[]
    def save(name,raw):
        _write(directory,name,raw)
        artifacts.append(DraftArtifact(name=name,path=directory/name,collector='c-existing-notice-set/1'))
    if review is not None:
        for name,raw in raws:save(name,raw)
    result={'schema':'guard-existing-notice-set-read/1','scope_sha256':scope_sha,
        'source_read_state':'READ_OK' if not errors else 'ORIGINALS_UNAVAILABLE_OR_UNVERIFIED',
        'reads':reads,'errors':sorted(set(errors)),'structural_review':review,
        'reader_capture':{'process':process,'clock':{'boot_sha256':boot,
            'epoch_ns':[wall,after_wall],'monotonic_ns':[mono,after_mono]},
            'source_sha256':sha256_hex(Path(__file__).read_bytes()),
            'read_time_is_original_notice_arrival_time':False},
        'producer_authenticated':False,'independent_event_verified':False,
        'dependency_document':None,'whole_scope_complete':False,
        'notice_source_not_published_is_incident_proof':False}
    save('notice-set-read-review.json',canonical_json(result))
    return result,artifacts


PINS = {'target_sha256', 'policy_sha256', 'event_key', 'source_line_sha256', 'boot_id_sha256',
        'during_snapshot_sha256', 'failed_snapshot_sha256'}


FIELDS = PINS | {'schema', 'record', 'run_id', 'data_origin', 'event_at_ms', 'gap_marked_at_ms',
                 'monotonic_ns', 'epoch_ns'}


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


def _context():
    if os.name!='posix':raise ValueError('C_OBS11_WITNESS_POSIX_REQUIRED')
    boot=Path('/proc/sys/kernel/random/boot_id').read_bytes()
    if not re.fullmatch(rb'[0-9a-f-]{36}\n',boot):raise ValueError('C_OBS11_WITNESS_BOOT_INVALID')
    fields=Path('/proc/self/stat').read_text().rpartition(')')[2].split()
    return sha256_hex(boot),{'pid':os.getpid(),'uid':os.geteuid(),'start_ticks':int(fields[19])}


def _directory(path):
    path=Path(path).absolute()
    if not path.parent.is_dir() or any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError('C_OBS11_WITNESS_NEW_DIRECTORY_REQUIRED')
    path.mkdir(mode=0o700)
    if path.stat().st_mode&0o777!=0o700 or path.stat().st_uid!=os.geteuid():
        raise ValueError('C_OBS11_WITNESS_PRIVATE_DIRECTORY_REQUIRED')
    return path


def _write(directory,name,raw):
    fd=os.open(directory/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return {'path':str(directory/name),'sha256':sha256_hex(raw)}
