"""Explicit SGLang-only pre-relay observation registration contribution.

No Runtime module/global is replaced. Main may choose a new opt-in derived app
using the existing _init_request_flow_and_retention dependency hook. Default
Gateway/vLLM instances remain untouched. The transport publisher is injected,
never loaded from JSON or granted Kubernetes/network permissions by this code.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time

from .sglang_reuse_a_case_cohort import _cases,signed_case_permit
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

UPSTREAM_APP_SHA256='a62e91442f15e0a577a12f7bbe55dbf9f998ef2f1a6931f1cad59809f5f33555'


class SglangOwnedPermitRecords:
    """Delegate original records, publishing exact permit after START persisted.

    Original append return/exception is preserved. Observer failure neither
    retries nor rejects a working request. Main's bounded publisher must return
    a target commit ACK before returning; then original RequestFlow can relay.
    Additional instrument latency is explicit, never deadline compliance proof.
    """
    def __init__(self,original,*,scopes,key,expected,publish,source_receipt_sha256,case_binding=None,target_identity=None,
                 attempt_markers=None):
        self.scopes=_cases(scopes);self.names=tuple(self.scopes)
        required={'environment','run_id','observation_session_id','target_id','target_sha256',
                  'runtime_policy_sha256','principal_sha256','model_alias'}
        if (not callable(getattr(original,'append',None)) or not callable(publish)
                or type(key) is not bytes or len(key)!=32 or not _hash(source_receipt_sha256)
                or type(expected) is not dict or set(expected)!=required
                or any(not _hash(expected[k]) for k in ('target_sha256','runtime_policy_sha256','principal_sha256'))
                or any(type(expected[k]) is not str or not 0<len(expected[k])<=256
                       for k in required-{'target_sha256','runtime_policy_sha256','principal_sha256'})):
            raise ValueError('SGLANG_GATEWAY_PERMIT_DEPENDENCY_INVALID')
        self.original=original;self.key=key;self.expected=dict(expected);self.publish=publish
        self.source_receipt=source_receipt_sha256;self.next=0;self.lock=threading.Lock();self.events=[]
        from .sglang_reuse_a_live_target import SglangReuseALiveTargetIdentity
        if target_identity is not None and (type(target_identity) is not SglangReuseALiveTargetIdentity
                or target_identity.reference_sha256!=expected['target_sha256']):
            raise ValueError('SGLANG_GATEWAY_LIVE_TARGET_REFERENCE_UNMATCHED')
        self.target_identity=target_identity
        if case_binding is not None:
            from .sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
            import hmac
            if (type(case_binding) is not SglangOwnedGatewayCaseBinding or case_binding.scopes!=self.scopes
                    or not hmac.compare_digest(case_binding.key,key)):
                raise ValueError('SGLANG_GATEWAY_CASE_BINDING_MISMATCH')
        self.case_binding=case_binding
        # Explicit lif12/req12 caller supplies markers from the existing
        # identity helper and protected finite receipt. No sequential fallback.
        if attempt_markers is not None and (case_binding is None or type(attempt_markers) is not dict
                or set(attempt_markers)!=set(self.scopes) or any(not _hash(v) for v in attempt_markers.values())
                or len(set(attempt_markers.values()))!=len(attempt_markers)):
            raise ValueError('SGLANG_GATEWAY_ATTEMPT_MARKERS_INVALID')
        from types import MappingProxyType
        self.attempt_markers=None if attempt_markers is None else MappingProxyType(dict(attempt_markers))

    def __getattr__(self,name):
        # Original trusted dependency only; no module/global mutation or raw
        # request property inspection. Existing query/status store is preserved.
        return getattr(self.original,name)

    def append(self,record):
        result=self.original.append(record)
        if result is not True:return result
        try:
            if type(record) is not dict or record.get('phase')!='started':return result
            self._register(record)
        except Exception:
            # No arbitrary producer/transport exceptions or raw record content.
            with self.lock:
                if len(self.events)<32:self.events.append({'code':'gateway_case_registration_unavailable'})
        return result

    def _register(self,record):
        from .sglang_reuse_a_live_target import target_matches
        rid=record.get('request_id');auth=record.get('auth');policy=record.get('policy')
        if (record.get('schema_version')!='runtime-mvp-record/1.0' or record.get('backend_kind')!='sglang'
                or type(rid) is not str or re.fullmatch('[0-9a-f]{32}',rid) is None
                or record.get('upstream_request_id')!=rid or type(record.get('stream')) is not bool
                or record.get('data_origin')!='external_backend'
                or any(record.get(k)!=self.expected[k] for k in ('environment','run_id','observation_session_id','target_id'))
                or not target_matches(record.get('target'),self.expected['target_sha256'],record.get('recorded_at'),live_target=self.target_identity)
                or type(auth) is not dict or auth.get('state')!='authenticated'
                or type(auth.get('principal_id')) is not str
                or sha256_hex(auth['principal_id'].encode())!=self.expected['principal_sha256']
                or type(policy) is not dict or policy.get('profile')!='default'
                or policy.get('sha256')!=self.expected['runtime_policy_sha256']
                or type(record.get('decision')) is not dict or record['decision'].get('result')!='ALLOWED'
                or type(record.get('delivery')) is not dict or record['delivery'].get('attempted') is not False
                or type(record.get('request')) is not dict or record['request'].get('model')!=self.expected['model_alias']):
            return
        selected=None
        if self.case_binding is not None:
            selected=self.case_binding.claim(record)
            if selected is None:return
        elif record['stream'] is not False:
            # Legacy sequential observation remains JSON-only. SSE requires
            # an exact signed own body plus its predeclared per-case mode.
            return
        with self.lock:
            if self.next>=len(self.names):
                if len(self.events)<32:self.events.append({'code':'gateway_case_cohort_exhausted'})
                return
            name=selected['case_id'] if selected is not None else self.names[self.next];scope=self.scopes[name]
            # RequestRecords stores the qualified HTTP route; the source
            # selection/ASGI scope continues to contain its literal path.
            if record.get('route')!='POST '+scope['path']:return
            # Consume even on observation failure. Never retransmit/rearm a
            # working normal request or relabel the next one as the lost case.
            self.next+=1
        registered=sha256_hex(canonical_json(record))
        raw=signed_case_permit(case_id=name,scope=scope,header_sha256=sha256_hex(rid.encode()),
            registration_sha256=registered,verification_receipt_sha256=self.source_receipt,key=self.key,
            attempt_hmac_sha256=None if self.attempt_markers is None else self.attempt_markers[name])
        start=time.monotonic_ns();ack=self.publish(name,raw);end=time.monotonic_ns()
        committed=(type(ack) is dict and ack.get('case_id')==name and ack.get('committed') is True
                   and ack.get('permit_sha256')==sha256_hex(raw))
        with self.lock:
            self.events.append({'case_id':name,'scope_sha256':sha256_hex(canonical_json(scope)),
                'started_document_sha256':registered,'permit_sha256':sha256_hex(raw),
                'registration_digest_kind':'canonical_runtime_started_document',
                'target_commit_ack_matched':committed,'registration_overhead_ns':end-start,
                'code':'registered_before_relay' if committed else 'target_commit_ack_unverified',
                'request_authorization_verified':False,'producer_authenticated':False})
            if selected is not None:self.events[-1]['own_case_binding']=selected
            if self.attempt_markers is not None:self.events[-1]['attempt_hmac_sha256']=self.attempt_markers[name]

    def registration_snapshot(self):
        with self.lock:
            return {'schema':'guard-sglang-gateway-case-registration/1','events':list(self.events),
                'consumed_case_slots':self.next,'maximum_case_slots':len(self.names),
                'source_qualification_receipt_sha256':self.source_receipt,
                'instrumented_pre_relay_latency_is_policy_compliance':False,
                'producer_authenticated':False,'whole_scope_complete':False}


def _checked_source_file(path,expected_source_sha256):
    path=Path(path);fd=None
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        before=os.fstat(fd);raw=os.read(fd,1024**2+1);after=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or not 0<before.st_size<=1024**2
                or (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                or len(raw)!=before.st_size or hashlib.sha256(raw).hexdigest()!=expected_source_sha256):
            raise ValueError('SGLANG_GATEWAY_APP_SOURCE_INVALID')
        return raw
    finally:
        if fd is not None:os.close(fd)


def make_gateway_app_class(base_class,*,wrap_records,expected_source_sha256,case_binding=None,gateway_image=None,version=None):
    """Existing protected constructor hook; explicit new SGLang app class only.

    Main's source-qualified launcher supplies the original upstream GatewayApp
    class and current dependency wrapper. This is not an upstream patch, an
    entrypoint replacement, or a permission/channel setup implementation.
    """
    selected_app_sha=UPSTREAM_APP_SHA256
    if gateway_image is not None:
        from .sglang_reuse_a_gateway_image_sources import gateway_app_source_sha256
        selected_app_sha=gateway_app_source_sha256(gateway_image=gateway_image,version=version,read=_checked_source_file)
    elif version is not None and (type(version) is not str or version not in {'0.5.22','0.5.23'}):
        raise ValueError('SGLANG_FIELD_GATEWAY_IMAGE_SELECTION_INVALID')
    module=sys.modules.get('serving_runtime.gateway.app')
    if (type(base_class) is not type or module is None or vars(module).get('GatewayApp') is not base_class
            or base_class.__module__!='serving_runtime.gateway.app' or not callable(wrap_records)
            or expected_source_sha256!=selected_app_sha):
        raise ValueError('SGLANG_GATEWAY_APP_SOURCE_INVALID')
    _checked_source_file(vars(module)['__file__'],expected_source_sha256)
    class OwnedSglangGatewayApp(base_class):
        def _init_request_flow_and_retention(self,config):
            if self.backend.kind!='sglang':raise ValueError('SGLANG_GATEWAY_APP_BACKEND_UNSUPPORTED')
            original=self._records;wrapped=wrap_records(original)
            if type(wrapped) is not SglangOwnedPermitRecords or wrapped.original is not original:
                raise ValueError('SGLANG_GATEWAY_RECORD_DEPENDENCY_INVALID')
            if wrapped.case_binding is not case_binding:
                raise ValueError('SGLANG_GATEWAY_CASE_BINDING_MISMATCH')
            self._records=wrapped
            result=super()._init_request_flow_and_retention(config)
            if case_binding is not None:self._request_flow=case_binding.wrap_flow(self._request_flow)
            return result
    return OwnedSglangGatewayApp
