"""Finite exact owned case permits over protected local control files.

The Gateway-side trusted publisher sends only actual pre-relay ID hashes.
There is no generic ID-pattern selector, public permit loader or request replay.
This target module uses stdlib/private A helpers; Guard/engine imports are absent.
"""
import contextvars
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import threading

from .sglang_reuse_a_exact_asgi import ExactInvocationRegistry,SglangReuseAExactPermit
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash


def _cases(scopes):
    if (type(scopes) is not dict or not 1<=len(scopes)<=16
            or any(type(name) is not str or re.fullmatch(r'[0-7]-(?:before|after)',name) is None for name in scopes)):
        raise ValueError('SGLANG_CASE_COHORT_INVALID')
    ordered=sorted(scopes,key=lambda name:(int(name.split('-')[0]),name.endswith('after')))
    normalized={name:ExactInvocationRegistry(scopes[name],fingerprint=lambda *a:None,
        context_provider=lambda:None).scope for name in ordered}
    baseline=next(iter(normalized.values()))
    fixed=set(baseline)-{'attempt_id','window_ns'}
    if (len({sha256_hex(canonical_json(v)) for v in normalized.values()})!=len(normalized)
            or any(any(scope[k]!=baseline[k] for k in fixed) for scope in normalized.values())):
        raise ValueError('SGLANG_CASE_COHORT_SCOPE_MISMATCH')
    return normalized


def signed_case_permit(*,case_id,scope,header_sha256,registration_sha256,
                       verification_receipt_sha256,key,attempt_hmac_sha256=None):
    """Trusted pre-relay producer only; hashes are not request authorization."""
    selected=_cases({case_id:scope})[case_id]
    if (type(key) is not bytes or len(key)!=32
            or any(not _hash(v) for v in (header_sha256,registration_sha256,verification_receipt_sha256))
            or attempt_hmac_sha256 is not None and not _hash(attempt_hmac_sha256)):
        raise ValueError('SGLANG_CASE_PERMIT_PRODUCER_INVALID')
    value={'schema':'guard-sglang-exact-case-permit/1','case_id':case_id,
        'scope_sha256':sha256_hex(canonical_json(selected)),'header_sha256':header_sha256,
        'registration_sha256':registration_sha256,'context_sha256':selected['context_sha256'],
        'gateway_source_sha256':selected['gateway_source_sha256'],
        'verification_receipt_sha256':verification_receipt_sha256,'attempt_hmac_sha256':attempt_hmac_sha256}
    return canonical_json({'value':value,'hmac_sha256':hmac.new(key,
        b'guard-sglang-exact-case-permit/1\0'+canonical_json(value),hashlib.sha256).hexdigest()})


def publish_case_permit(directory,case_id,raw):
    """Single O_EXCL commit in a dedicated current-UID0700 directory.

    Main's approved transport may call this on the actual target and return
    the hash as its ACK. Never print the key/raw header or overwrite a permit.
    """
    if (type(case_id) is not str or re.fullmatch(r'[0-7]-(?:before|after)',case_id) is None
            or type(raw) is not bytes or not 0<len(raw)<=4096):
        raise ValueError('SGLANG_CASE_PERMIT_PUBLISH_INVALID')
    parent=fd=None
    try:
        parent=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        meta=os.fstat(parent)
        if meta.st_uid!=os.geteuid() or stat.S_IMODE(meta.st_mode)!=0o700:
            raise ValueError('SGLANG_CASE_PERMIT_DIRECTORY_INVALID')
        fd=os.open(case_id+'.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                   0o600,dir_fd=parent)
        view=memoryview(raw)
        while view:
            count=os.write(fd,view)
            if count<=0:raise ValueError('SGLANG_CASE_PERMIT_WRITE_INCOMPLETE')
            view=view[count:]
        after=os.fstat(fd)
        if (not stat.S_ISREG(after.st_mode) or after.st_uid!=os.geteuid()
                or stat.S_IMODE(after.st_mode)!=0o600 or after.st_size!=len(raw)):
            raise ValueError('SGLANG_CASE_PERMIT_WRITE_INCOMPLETE')
        return {'case_id':case_id,'permit_sha256':sha256_hex(raw),'committed':True,
                'producer_authenticated':False}
    finally:
        if fd is not None:os.close(fd)
        if parent is not None:os.close(parent)


class CaseInvocationRegistry:
    """One checked exact ID per predeclared case; one ContextVar per install."""
    def __init__(self,scopes,*,key,directory,fingerprint,context_provider):
        self.scopes=_cases(scopes)
        if type(key) is not bytes or len(key)!=32 or not Path(directory).is_absolute():
            raise ValueError('SGLANG_CASE_COHORT_DEPENDENCY_INVALID')
        self.key=key;self.directory=Path(directory)
        self.children={name:ExactInvocationRegistry(scope,fingerprint=fingerprint,
            context_provider=context_provider) for name,scope in self.scopes.items()}
        self.by_scope={child.scope_sha256:child for child in self.children.values()}
        self.scope=next(iter(self.scopes.values()))
        self.scope_sha256=sha256_hex(canonical_json(self.scopes))
        self.context_provider=context_provider;self.fingerprint=fingerprint
        self.request_context=contextvars.ContextVar('sglang_owned_case_invocation',default=None)
        self.lock=threading.Lock();self.headers={};self.pid=os.getpid()
        self.permit_gaps=set()

    def _read(self,name):
        parent=fd=None
        try:
            parent=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            directory=os.fstat(parent)
            if directory.st_uid!=os.geteuid() or stat.S_IMODE(directory.st_mode)!=0o700:return None
            fd=os.open(name+'.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
            before=os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid()
                    or stat.S_IMODE(before.st_mode)!=0o600 or before.st_nlink!=1 or not 0<before.st_size<=4096):return None
            raw=os.read(fd,4097);after=os.fstat(fd);current=os.stat(name+'.json',dir_fd=parent,follow_symlinks=False)
            def stamp(s):return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
            if stamp(before)!=stamp(after) or stamp(after)!=stamp(current) or len(raw)!=before.st_size:return None
            obj=json.loads(raw)
            if (type(obj) is not dict or set(obj)!={'value','hmac_sha256'} or canonical_json(obj)!=raw
                    or type(obj['hmac_sha256']) is not str):return None
            value=obj['value']
            if (type(value) is not dict or set(value)!={'schema','case_id','scope_sha256','header_sha256',
                    'registration_sha256','context_sha256','gateway_source_sha256','verification_receipt_sha256','attempt_hmac_sha256'}
                    or value['schema']!='guard-sglang-exact-case-permit/1' or value['case_id']!=name
                    or not hmac.compare_digest(obj['hmac_sha256'],hmac.new(self.key,
                        b'guard-sglang-exact-case-permit/1\0'+canonical_json(value),hashlib.sha256).hexdigest())):return None
            return SglangReuseAExactPermit(**{k:v for k,v in value.items() if k not in {'schema','case_id'}})
        except Exception:return None
        finally:
            if fd is not None:os.close(fd)
            if parent is not None:os.close(parent)

    def admit(self,scope):
        if os.getpid()!=self.pid:return None
        with self.lock:
            for name,child in self.children.items():
                if child.ever_registered:continue
                permit=self._read(name)
                if permit is None:continue
                if permit.header_sha256 in self.headers:
                    self.permit_gaps.add('case_header_collision');continue
                try:child.register_exact(permit)
                except ValueError:
                    self.permit_gaps.add('case_permit_scope_or_window_invalid');continue
                self.headers[permit.header_sha256]=name
            for name,child in self.children.items():
                context=child.admit(scope)
                if context is not None:
                    return {**context,'selection_scope_sha256':child.scope_sha256,'case_id':name}
        return None

    def selected_scope(self,context):
        return self.by_scope[context['selection_scope_sha256']].scope

    def snapshot(self):
        with self.lock:
            return {'schema':'guard-sglang-exact-case-cohort/1','cases':{
                name:child.registration_receipt() for name,child in self.children.items()},
                'cohort_sha256':self.scope_sha256,'gaps':sorted(self.permit_gaps),
                'request_authorization_verified':False,'producer_authenticated':False,'whole_scope_complete':False}
