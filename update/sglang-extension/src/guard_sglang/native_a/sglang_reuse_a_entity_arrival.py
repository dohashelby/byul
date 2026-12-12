"""Finite selected Gateway egress / independent HTTP application-read metadata.

Only HTTP entity bytes after Gateway rewriting are compared. No response body
is retained, decoded, parsed or exported. Read/write return is not device work,
network arrival time, native output origin or authorization. Main qualifies the
actual source/target/process/reader independently of this consistency record.
"""
from copy import deepcopy
import hashlib,hmac,os,stat,sys,threading,time,types
from .sglang_reuse_a_case_cohort import _cases
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_response_ids import _checked_code
from .sglang_reuse_a_gateway_permits import _checked_source_file
from .sglang_reuse_a_gateway_image_sources import checked_image_sources

DOMAIN=b'guard-sglang-gateway-entity-to-client/1\0'
GAPS=frozenset({'context_changed','entity_bound','concurrent_operation','original_raised',
    'start_unobserved','entity_shape_invalid','flow_failed','emitter_failed','explicit_close_before_eof'})


def _current(provider,pid):
    value=provider()
    if not _context(value) or value['pid']!=pid or pid!=os.getpid():
        raise ValueError('SGLANG_ENTITY_ARRIVAL_CONTEXT_INVALID')
    return value


def _state(scope,case,body_binding,key,key_id,request_id,stream):
    if (type(request_id) is not str or len(request_id)!=32 or any(c not in '0123456789abcdef' for c in request_id)
            or not _hash(body_binding) or type(stream) is not bool):
        raise ValueError('SGLANG_ENTITY_ARRIVAL_IDENTITY_INVALID')
    identity=dict(version=scope['version'],case_id=case,scope_sha256=sha256_hex(canonical_json(scope)),
        case_binding_sha256=body_binding,key_id_sha256=key_id,request_id_sha256=sha256_hex(request_id.encode()),stream=stream)
    return identity,hmac.new(key,DOMAIN+canonical_json(identity)+b'\0',hashlib.sha256)


class _Recording:
    def __init__(self,identity,prefix,*,role,context,source_sha256,source_receipt_sha256,emit):
        self.identity=identity;self.prefix=prefix;self.role=role;self.context=context
        self.source=source_sha256;self.receipt=source_receipt_sha256;self.emit=emit
        self.records=[];self.total=0;self.complete=False;self.gaps=set();self.status=None
        self.registered_ns=time.monotonic_ns();self.finished_ns=None;self.emit_failures=0
    def output(self):
        try:self.emit(self.snapshot())
        except BaseException:self.emit_failures+=1;self.gaps.add('emitter_failed')
    def body(self,raw):
        if type(raw) is not bytes:self.gaps.add('entity_shape_invalid');return
        if len(self.records)>=256 or self.total+len(raw)>1048576:self.gaps.add('entity_bound');return
        self.total+=len(raw);self.prefix.update(raw)
        self.records.append(dict(sequence=len(self.records)+1,entity_bytes=self.total,prefix_hmac_sha256=self.prefix.copy().hexdigest()))
    def snapshot(self):
        return dict(schema='guard-sglang-selected-entity-arrival/1',**self.identity,role=self.role,
            context=dict(self.context),source_sha256=self.source,source_receipt_sha256=self.receipt,
            registered_ns=self.registered_ns,finished_ns=self.finished_ns,status=self.status,
            records=deepcopy(self.records),entity_bytes=self.total,prefix_hmac_sha256=self.prefix.copy().hexdigest(),
            complete=self.complete and not self.gaps and not self.emit_failures,gaps=sorted(self.gaps),
            emit_failures=self.emit_failures,registration_sha256=getattr(self,'registration_sha256',None),
            connection_sha256=getattr(self,'connection_sha256',None),
            content_encoding='identity',boundary='Gateway_ChatIO_original_return' if self.role=='gateway' else 'HTTPResponse_application_read_return',
            body_content_retained=False,producer_authenticated=False,whole_scope_complete=False)


class GatewayEntityObserver:
    """Bound to the existing case binding before it consumes any selected case."""
    def __init__(self,binding,*,version,key_id_sha256,gateway_image,context_provider,source_receipt_sha256,emit):
        from .sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
        if (type(binding) is not SglangOwnedGatewayCaseBinding or any(s['version']!=version for s in binding.scopes.values())
                or key_id_sha256!=next(iter(binding.scopes.values()))['identity_session_sha256']
                or not _hash(source_receipt_sha256) or not callable(emit)):
            raise ValueError('SGLANG_ENTITY_GATEWAY_BINDING_INVALID')
        catalog=checked_image_sources(gateway_image,version,read=_checked_source_file)
        rows=[r for r in catalog['sources'] if r['path']=='serving_runtime/gateway/http_handler.py']
        if len(rows)!=1:raise ValueError('SGLANG_ENTITY_GATEWAY_SOURCE_INVALID')
        self.binding=binding;self.key_id=key_id_sha256;self.source=rows[0]['sha256'];self.receipt=source_receipt_sha256
        self.provider=context_provider;self.pid=os.getpid();self.context=_current(context_provider,self.pid)
        self.emit=emit;self.cases={};self.lock=threading.RLock()
    def __call__(self,io,state):
        from .sglang_reuse_a_gateway_case_binding import _CaseIO
        module=sys.modules.get('serving_runtime.gateway.http_handler')
        cls=vars(module).get('Handler') if type(module) is types.ModuleType else None
        if type(io) is not _CaseIO or type(io.original) is not cls or state is not io.state:
            raise ValueError('SGLANG_ENTITY_GATEWAY_IO_INVALID')
        names=('Handler._send','Handler.send_response_body','Handler.start_stream_response','Handler.write_stream_chunk')
        _checked_code(module,self.source,names)
        if any(n.rsplit('.',1)[1] in vars(io.original) for n in names):raise ValueError('SGLANG_ENTITY_GATEWAY_IO_INVALID')
        return _GatewayIO(io,state,self)
    def snapshot(self):
        with self.lock:return {n:r.snapshot() for n,r in self.cases.items()}


class _GatewayIO:
    def __init__(self,original,state,owner):self.original=original;self.state=state;self.owner=owner;self.record=None;self.lock=threading.RLock();self.active=0
    def __getattr__(self,name):return getattr(self.original,name)
    def _start(self,status,rid,stream):
        owner=self.owner;state=self.state
        if (self.record is not None or state.get('body_reads')!=1 or state.get('body_matched') is not True
                or rid!=state['request_id'] or _current(owner.provider,owner.pid)!=owner.context):
            raise ValueError('SGLANG_ENTITY_GATEWAY_START_UNQUALIFIED')
        selected=state['value'];case=selected['case_id'];scope=owner.binding.scopes[case]
        if stream is not owner.binding.stream_modes[case]:raise ValueError('SGLANG_ENTITY_GATEWAY_MODE_UNMATCHED')
        ident,prefix=_state(scope,case,selected['case_binding_sha256'],owner.binding.key,owner.key_id,rid,stream)
        record=_Recording(ident,prefix,role='gateway',context=owner.context,source_sha256=owner.source,
            source_receipt_sha256=owner.receipt,emit=owner.emit);record.status=status
        with owner.lock:
            if case in owner.cases:raise ValueError('SGLANG_ENTITY_GATEWAY_CASE_REUSED')
            owner.cases[case]=record;self.record=record
    def _invoke(self,name,*args,**kwargs):
        with self.lock:
            if self.active and self.record:self.record.gaps.add('concurrent_operation')
            self.active+=1
        try:return getattr(self.original,name)(*args,**kwargs)
        except BaseException:
            if self.record:self.record.gaps.add('original_raised')
            raise
        finally:
            with self.lock:
                self.active-=1
                if self.record:
                    try:
                        if _current(self.owner.provider,self.owner.pid)!=self.owner.context:self.record.gaps.add('context_changed')
                    except BaseException:self.record.gaps.add('context_changed')
    def send_response_body(self,status,content_type,body,*,request_id=None):
        try:self._start(status,request_id,False);self.record.body(body)
        except BaseException:pass
        try:result=self._invoke('send_response_body',status,content_type,body,request_id=request_id)
        except BaseException:
            if self.record:self.record.gaps.add('original_raised');self.record.output()
            raise
        return result
    def start_stream_response(self,request_id):
        try:self._start(200,request_id,True)
        except BaseException:pass
        return self._invoke('start_stream_response',request_id)
    def write_stream_chunk(self,chunk):
        if self.record:
            try:self.record.body(chunk)
            except BaseException:self.record.gaps.add('entity_shape_invalid')
        try:return self._invoke('write_stream_chunk',chunk)
        except BaseException:
            if self.record:self.record.gaps.add('original_raised');self.record.output()
            raise
    def observation_finished(self,succeeded):
        if self.record:
            if not succeeded:self.record.gaps.add('flow_failed')
            self.record.finished_ns=time.monotonic_ns();self.record.complete=bool(succeeded)
            self.record.output()


class IndependentEntityReceiverRegistry:
    """One real HTTPResponse/socket registration per finite owned case.

    Registration precedes this wrapper's first application body read, not the
    network's first byte (the HTTP parser may already buffer bytes). No socket,
    request, credential or retry is created. The caller owns the original reader.
    """
    def __init__(self,scopes,case_bindings,stream_modes,*,key,key_id_sha256,http_source_sha256,
                 source_receipt_sha256,context_provider,emit):
        self.scopes=_cases(scopes)
        if (type(key) is not bytes or len(key)!=32 or type(case_bindings) is not dict or set(case_bindings)!=set(scopes)
                or any(not _hash(v) for v in case_bindings.values()) or type(stream_modes) is not dict
                or set(stream_modes)!=set(scopes) or any(type(v) is not bool for v in stream_modes.values())
                or any(s['identity_session_sha256']!=key_id_sha256 for s in self.scopes.values())
                or not _hash(http_source_sha256) or not _hash(source_receipt_sha256) or not callable(emit)):
            raise ValueError('SGLANG_ENTITY_RECEIVER_REGISTRATION_INVALID')
        self.key=key;self.key_id=key_id_sha256;self.bindings=dict(case_bindings);self.modes=dict(stream_modes)
        self.source=http_source_sha256;self.receipt=source_receipt_sha256;self.provider=context_provider;self.emit=emit
        self.pid=os.getpid();self.context=_current(context_provider,self.pid);self.cases={};self.lock=threading.RLock()
    def register(self,case_id,response):
        module=sys.modules.get('http.client');cls=vars(module).get('HTTPResponse') if type(module) is types.ModuleType else None
        if (case_id not in self.scopes or type(response) is not cls 
                or _current(self.provider,self.pid)!=self.context):raise ValueError('SGLANG_ENTITY_RECEIVER_UNQUALIFIED')
        names=('HTTPResponse.read','HTTPResponse.read1','HTTPResponse.isclosed','HTTPResponse.getheaders')
        _checked_code(module,self.source,names)
        if any(n.rsplit('.',1)[1] in vars(response) for n in names):raise ValueError('SGLANG_ENTITY_RECEIVER_SOURCE_INVALID')
        if response.isclosed():raise ValueError('SGLANG_ENTITY_RECEIVER_UNQUALIFIED')
        headers=response.getheaders();ids=[v for n,v in headers if n.lower()=='x-request-id']
        encoding=[v.lower() for n,v in headers if n.lower()=='content-encoding']
        content=[v.split(';',1)[0].strip().lower() for n,v in headers if n.lower()=='content-type']
        expected_type='text/event-stream' if self.modes[case_id] else 'application/json'
        if len(ids)!=1 or encoding not in ([],['identity']) or content!=[expected_type]:raise ValueError('SGLANG_ENTITY_RECEIVER_HEADER_UNQUALIFIED')
        fd=response.fileno();meta=os.fstat(fd)
        if not stat.S_ISSOCK(meta.st_mode):raise ValueError('SGLANG_ENTITY_RECEIVER_CONNECTION_INVALID')
        ident,prefix=_state(self.scopes[case_id],case_id,self.bindings[case_id],self.key,self.key_id,ids[0],self.modes[case_id])
        record=_Recording(ident,prefix,role='receiver',context=self.context,source_sha256=self.source,
            source_receipt_sha256=self.receipt,emit=self.emit);record.status=response.status
        connection=[meta.st_dev,meta.st_ino,meta.st_mode,fd]
        record.connection_sha256=sha256_hex(canonical_json(dict(context=self.context,connection=connection)))
        registration=dict(schema='guard-sglang-independent-reader-registration/1',**ident,context=self.context,
            connection_sha256=record.connection_sha256,http_source_sha256=self.source,source_receipt_sha256=self.receipt,
            registered_ns=record.registered_ns,nonce_sha256=sha256_hex(os.urandom(32)))
        record.registration_sha256=sha256_hex(canonical_json(registration))
        with self.lock:
            if case_id in self.cases:raise ValueError('SGLANG_ENTITY_RECEIVER_CASE_REUSED')
            self.cases[case_id]=(record,registration)
        record.output()
        return _Receiver(response,record,self,connection)
    def snapshot(self):
        with self.lock:return {n:dict(registration=deepcopy(reg),arrival=rec.snapshot()) for n,(rec,reg) in self.cases.items()}


class _Receiver:
    def __init__(self,original,record,owner,connection):
        self.original=original;self.record=record;self.owner=owner;self.connection=connection
        self.lock=threading.RLock();self.active=0
    def __getattr__(self,name):return getattr(self.original,name)
    def _read(self,method,*args,**kwargs):
        with self.lock:
            if self.active:self.record.gaps.add('concurrent_operation')
            self.active+=1
        try:
            if not self.original.isclosed():
                fd=self.original.fileno();st=os.fstat(fd)
                if [st.st_dev,st.st_ino,st.st_mode,fd]!=self.connection:self.record.gaps.add('context_changed')
        except BaseException:self.record.gaps.add('context_changed')
        try:result=getattr(self.original,method)(*args,**kwargs)
        except BaseException:
            with self.lock:self.active-=1;self.record.gaps.add('original_raised');self.record.output()
            raise
        try:
            with self.lock:
                self.active-=1
                if _current(self.owner.provider,self.owner.pid)!=self.owner.context:self.record.gaps.add('context_changed')
                if result:self.record.body(result)
                ended=(self.original.isclosed() and
                    (result==b'' if self.record.identity['stream'] else self.original.length==0))
                if ended:self.record.complete=True;self.record.finished_ns=time.monotonic_ns()
                if ended or self.record.gaps:self.record.output()
        except BaseException:
            self.record.gaps.add('entity_shape_invalid')
        return result
    def read(self,*args,**kwargs):return self._read('read',*args,**kwargs)
    def read1(self,*args,**kwargs):return self._read('read1',*args,**kwargs)

    def close(self):
        if not self.record.complete:self.record.gaps.add('explicit_close_before_eof')
        try:return self.original.close()
        finally:self.record.output()
