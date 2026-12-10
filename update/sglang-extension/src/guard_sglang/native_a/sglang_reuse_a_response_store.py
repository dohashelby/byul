"""Owned POSIX metadata snapshot sink/readback; not target/source authority.

Reuse the unchanged immutable directory/context helper supplied by the selected
bootstrap. Only a fresh dedicated0700 session directory is writable. No old
file is reopened as a new run; originals stay after close or an error.
"""
import json,os,re,stat,threading
from pathlib import PurePosixPath
from .sglang_reuse_a_response_ids import SglangOwnedResponseIds,_checked_code
from .sglang_reuse_a_identity_sensor import BASE_SHA256
from .sglang_reuse_a_case_cohort import _cases
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

NAME='response-identity.json'
LIMIT=300*1024


def _stamp(s):return (s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
def _dir(s):return (s.st_dev,s.st_ino,s.st_uid,s.st_mode)


def _metadata(value,version,case_names):
    keys={'schema','version','events','note_counts','truncated','emit_failures','original_classification_preserved',
        'installed_source_qualified','producer_authenticated','whole_scope_complete'}
    event_keys={'schema','version','case_id','scope_sha256','case_binding_sha256','identity_session_sha256','context',
        'monotonic_ns','request_id_sha256','asgi_request_hmac_sha256','engine_response_id_sha256',
        'native_request_hmac_sha256','relay_source_sha256','source_receipt_sha256','phase','producer_authenticated'}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-response-id-observation/1'
            or value['version']!=version or type(value['events']) is not list or len(value['events'])>64
            or type(value['note_counts']) is not dict or not set(value['note_counts'])<=case_names
            or any(type(v) is not int or not 1<=v<2**63 for v in value['note_counts'].values())
            or type(value['truncated']) is not bool or type(value['emit_failures']) is not int
            or not 0<=value['emit_failures']<2**63 or value['original_classification_preserved'] is not True
            or any(value[k] is not False for k in ('installed_source_qualified','producer_authenticated','whole_scope_complete'))):
        raise ValueError('SGLANG_RESPONSE_STORE_METADATA_INVALID')
    for event in value['events']:
        if (type(event) is not dict or set(event)!=event_keys or event['schema']!='guard-sglang-response-id-note/1'
                or event['version']!=version or event['case_id'] not in case_names or not _context(event['context'])
                or type(event['monotonic_ns']) is not int or not 1<=event['monotonic_ns']<2**63
                or event['phase']!='ORIGINAL_NOTE_RETURN' or event['producer_authenticated'] is not False
                or any(not _hash(event[k]) for k in ('scope_sha256','case_binding_sha256','identity_session_sha256',
                    'request_id_sha256','asgi_request_hmac_sha256','relay_source_sha256','source_receipt_sha256'))
                or any(event[k] is not None and not _hash(event[k]) for k in
                    ('engine_response_id_sha256','native_request_hmac_sha256'))):
            raise ValueError('SGLANG_RESPONSE_STORE_METADATA_INVALID')


def _selection(directory,session,version,identity_session_sha256,scopes,source_receipt_sha256,base,context):
    if (type(directory) is not str or PurePosixPath(directory).as_posix()!=directory
            or not directory.startswith('/') or '..' in PurePosixPath(directory).parts
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or PurePosixPath(directory).name!=session or type(version) is not str or version not in {'0.5.22','0.5.23'}
            or not _hash(identity_session_sha256) or not _hash(source_receipt_sha256) or not _context(context)):
        raise ValueError('SGLANG_RESPONSE_STORE_SELECTION_INVALID')
    _checked_code(base,BASE_SHA256,('_open_directory','_context'))
    normalized=_cases(scopes)
    if any(s['version']!=version or s['identity_session_sha256']!=identity_session_sha256 for s in normalized.values()):
        raise ValueError('SGLANG_RESPONSE_STORE_SCOPE_UNMATCHED')
    return dict(schema='guard-sglang-response-snapshot-file/1',session=session,version=version,
        identity_session_sha256=identity_session_sha256,scope_set_sha256=sha256_hex(canonical_json(normalized)),
        gateway_context_sha256=sha256_hex(canonical_json(context)),source_receipt_sha256=source_receipt_sha256)


def _directory(base,path,uid):
    fd=base._open_directory(path);info=os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o700 or info.st_uid!=uid:
        os.close(fd);raise ValueError('SGLANG_RESPONSE_STORE_DIRECTORY_UNVERIFIED')
    return fd,info


class ResponseIdentitySnapshotSink:
    def __init__(self,directory,*,session,version,identity_session_sha256,scopes,source_receipt_sha256,base):
        _checked_code(base,BASE_SHA256,('_open_directory','_context'))
        self.context=base._context()
        self.expected=_selection(directory,session,version,identity_session_sha256,scopes,source_receipt_sha256,base,self.context)
        self.base=base;self.directory=directory;self.fd=None;self.lock=threading.RLock();self.observer=None
        self.generation=0;self.last=None;self.pid=os.getpid()
        self.case_names=set(scopes)
        fd,info=_directory(base,directory,self.context['uid'])
        try:
            if os.listdir(fd):raise ValueError('SGLANG_RESPONSE_STORE_FRESH_DIRECTORY_REQUIRED')
            lease=os.open('ACTIVE',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
            try:
                raw=canonical_json(self.expected);view=memoryview(raw)
                while view:
                    count=os.write(lease,view)
                    if count<=0:raise ValueError('SGLANG_RESPONSE_STORE_WRITE_INCOMPLETE')
                    view=view[count:]
            finally:os.close(lease)
            self.fd=fd;self.owner=_dir(info)
        except BaseException:
            os.close(fd);raise

    def bind(self,observer):
        with self.lock:
            if (self.observer is not None or type(observer) is not SglangOwnedResponseIds or observer.pid!=self.pid
                    or observer.version!=self.expected['version'] or observer.context_sha!=self.expected['gateway_context_sha256']
                    or observer.source_receipt!=self.expected['source_receipt_sha256']
                    or sha256_hex(canonical_json(observer.binding.scopes))!=self.expected['scope_set_sha256']):
                raise ValueError('SGLANG_RESPONSE_STORE_OBSERVER_UNMATCHED')
            self.observer=observer
            self.write_event(None)  # Actual empty state, never a generated request/event.

    def write_event(self,_event):
        with self.lock:
            if self.fd is None or self.pid!=os.getpid() or self.observer is None:
                raise ValueError('SGLANG_RESPONSE_STORE_WRITER_UNAVAILABLE')
            if sha256_hex(canonical_json(self.base._context()))!=self.expected['gateway_context_sha256']:
                raise ValueError('SGLANG_RESPONSE_STORE_CONTEXT_CHANGED')
            reopened,info=_directory(self.base,self.directory,self.context['uid'])
            try:
                if _dir(info)!=self.owner or _dir(os.fstat(self.fd))!=self.owner:
                    raise ValueError('SGLANG_RESPONSE_STORE_DIRECTORY_CHANGED')
            finally:os.close(reopened)
            try:current=os.stat(NAME,dir_fd=self.fd,follow_symlinks=False)
            except FileNotFoundError:current=None
            if (self.last is None and current is not None or self.last is not None
                    and (current is None or _stamp(current)!=self.last)):
                raise ValueError('SGLANG_RESPONSE_STORE_ORIGINAL_CHANGED')
            generation=self.generation+1
            snapshot=self.observer.snapshot();_metadata(snapshot,self.expected['version'],self.case_names)
            data=canonical_json({**self.expected,'generation':generation,'snapshot':snapshot})
            if len(data)>LIMIT:raise ValueError('SGLANG_RESPONSE_STORE_LIMIT_EXCEEDED')
            name=f'snapshot-{self.pid}-{generation}.tmp'
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.fd)
            try:
                view=memoryview(data)
                while view:
                    count=os.write(fd,view)
                    if count<=0:raise ValueError('SGLANG_RESPONSE_STORE_WRITE_INCOMPLETE')
                    view=view[count:]
                written=os.fstat(fd)
                if stat.S_IMODE(written.st_mode)!=0o600 or written.st_uid!=self.context['uid'] or written.st_nlink!=1:
                    raise ValueError('SGLANG_RESPONSE_STORE_FILE_UNVERIFIED')
                os.replace(name,NAME,src_dir_fd=self.fd,dst_dir_fd=self.fd)
                final=os.stat(NAME,dir_fd=self.fd,follow_symlinks=False)
                if _stamp(final)!=_stamp(os.fstat(fd)):raise ValueError('SGLANG_RESPONSE_STORE_COMMIT_UNVERIFIED')
                self.last=_stamp(final);self.generation=generation
            finally:os.close(fd)

    def close(self):
        with self.lock:
            if self.fd is not None:os.close(self.fd);self.fd=None


def read_response_snapshot(directory,*,session,version,identity_session_sha256,scopes,source_receipt_sha256,
                           gateway_context,base,preserve_original=None):
    if preserve_original is not None and not callable(preserve_original):
        raise ValueError('SGLANG_RESPONSE_STORE_PRESERVER_INVALID')
    expected=_selection(directory,session,version,identity_session_sha256,scopes,source_receipt_sha256,base,gateway_context)
    reader=base._context();parent,owner=_directory(base,directory,gateway_context['uid']);fd=None
    try:
        fd=os.open(NAME,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode)!=0o600
                or before.st_uid!=gateway_context['uid'] or before.st_nlink!=1 or not 0<before.st_size<=LIMIT):
            raise ValueError('SGLANG_RESPONSE_STORE_FILE_UNVERIFIED')
        chunks=[];remaining=LIMIT+1
        while remaining:
            part=os.read(fd,min(65536,remaining))
            if not part:break
            chunks.append(part);remaining-=len(part)
        raw=b''.join(chunks);after=os.fstat(fd);current=os.stat(NAME,dir_fd=parent,follow_symlinks=False)
        reopened,latest=_directory(base,directory,gateway_context['uid'])
        try:
            if len({_dir(s) for s in (owner,os.fstat(parent),latest,os.fstat(reopened))})!=1:
                raise ValueError('SGLANG_RESPONSE_STORE_DIRECTORY_CHANGED')
        finally:os.close(reopened)
        if len(raw)!=before.st_size or len({_stamp(s) for s in (before,after,current)})!=1:
            raise ValueError('SGLANG_RESPONSE_STORE_READ_CHANGED')
        value=json.loads(raw)
        if (type(value) is not dict or set(value)!=set(expected)|{'generation','snapshot'}
                or any(value[k]!=v for k,v in expected.items()) or type(value['generation']) is not int
                or value['generation']<1 or type(value['snapshot']) is not dict or canonical_json(value)!=raw):
            raise ValueError('SGLANG_RESPONSE_STORE_ENVELOPE_UNMATCHED')
        _metadata(value['snapshot'],version,set(scopes))
        snapshot=canonical_json(value['snapshot'])
        receipt=dict(schema='guard-sglang-response-snapshot-readback/1',file_sha256=sha256_hex(raw),
            snapshot_sha256=sha256_hex(snapshot),generation=value['generation'],directory_identity=list(_stamp(owner)),
            file_identity=list(_stamp(before)),reader_context=reader,gateway_context_sha256=expected['gateway_context_sha256'],
            session=session,version=version,scope_set_sha256=expected['scope_set_sha256'],
            identity_session_sha256=identity_session_sha256,source_receipt_sha256=source_receipt_sha256,
            producer_authenticated=False,current_target_source_qualified=False)
        if preserve_original is not None:preserve_original(raw,json.loads(canonical_json(receipt)))
        return snapshot,receipt
    finally:
        if fd is not None:os.close(fd)
        os.close(parent)
