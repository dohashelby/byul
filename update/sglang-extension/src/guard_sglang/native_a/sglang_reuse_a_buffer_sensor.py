"""Passive source-pinned HTTP transport samples for an admitted finite cohort.

No socket/request is opened, message/body is read or retained, device is
synchronized, or vLLM observer/selector is configured. Metrics remain samples,
never complete inventory, independent receipt, or release-deadline proof.
"""
import contextvars,functools,hashlib,json,os,threading,time,types,weakref
from asyncio.selector_events import _SelectorSocketTransport
from .sglang_reuse_a_case_cohort import _cases
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_buffer_sources import SglangReuseABufferSite,TARGETS,CATALOG_SHA256,METRICS_SHA256,_codes

_SEND=contextvars.ContextVar('sglang_owned_buffer_send',default=None)
METRIC_KEYS={'transport_kind','write_buffer_bytes','kernel_outq_bytes','socket_inode',
    'socket_identity_stable','transport_closing','process_rss_bytes'}
GAPS={'source_context_unavailable','transport_unsupported','observation_unavailable','observation_bound'}

class SglangReuseABufferObserver:
    def __init__(self,sites,*,catalog_original,scopes,source_receipt_sha256,metrics_module,read_source,
            code_digest,fields,fingerprint,current_asgi,context_provider,emit,owner_class):
        self.scopes=_cases(scopes)
        if (type(catalog_original) is not bytes or sha256_hex(catalog_original)!=CATALOG_SHA256
                or type(sites) is not tuple or len(sites)!=5 or any(type(s) is not SglangReuseABufferSite for s in sites)
                or not _hash(source_receipt_sha256) or type(metrics_module) is not types.ModuleType
                or not all(callable(v) for v in (read_source,code_digest,fields,fingerprint,current_asgi,context_provider,emit,owner_class))):
            raise ValueError('SGLANG_BUFFER_OBSERVER_DEPENDENCY_INVALID')
        profiles={p['uvicorn_profile']:p for p in json.loads(catalog_original)['profiles']};chosen={s.profile for s in sites}
        if len(chosen)!=1 or not chosen<=profiles.keys():raise ValueError('SGLANG_BUFFER_OBSERVER_PROFILE_UNMATCHED')
        profile=profiles[next(iter(chosen))]
        expected={(m,p) for m,points in TARGETS.items() for p in points}
        if ({(s.module,s.point) for s in sites}!=expected or any(s.version!=next(iter(self.scopes.values()))['version']
                or (s.source_sha256,s.source_bytes)!=(profile['sources'][s.module]['sha256'],profile['sources'][s.module]['bytes'])
                or s.coroutine is not TARGETS[s.module][s.point] for s in sites)):
            raise ValueError('SGLANG_BUFFER_OBSERVER_SITE_UNMATCHED')
        path=vars(metrics_module).get('__file__');raw=read_source(path)
        if type(raw) is not bytes or sha256_hex(raw)!=METRICS_SHA256:raise ValueError('SGLANG_BUFFER_METRICS_SOURCE_UNMATCHED')
        compiled=_codes(raw,path)
        for name in ('attrs','integer','transport_metrics'):
            fn=vars(metrics_module).get(name)
            if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(metrics_module)
                    or len(compiled.get(name,[]))!=1 or code_digest(fn.__code__)!=code_digest(compiled[name][0])):
                raise ValueError('SGLANG_BUFFER_METRICS_CODE_UNMATCHED')
        self.sites=sites;self.read_source=read_source;self.code_digest=code_digest;self.fields=fields
        self.fingerprint=fingerprint;self.current_asgi=current_asgi;self.context=context_provider;self.emit=emit;self.owner_class=owner_class
        self.metrics=vars(metrics_module)['transport_metrics'];self.source_receipt_sha256=source_receipt_sha256
        self.pid=os.getpid();self.lock=threading.RLock();self.connections=weakref.WeakKeyDictionary()
        self.salt=os.urandom(32);self.sequence=0;self.bounded=False;self.gaps=set()

    def _gap(self,code):
        with self.lock:
            if code in self.gaps:return
            self.gaps.add(code)
        try:self.emit('SG_BUFFER_GAP',dict(schema='guard-sglang-buffer-gap/1',code=code,
            source_receipt_sha256=self.source_receipt_sha256,producer_authenticated=False,whole_scope_complete=False))
        except BaseException:pass

    def _active(self):
        context=self.context();active=self.current_asgi();now=time.monotonic_ns()
        if (self.pid!=os.getpid() or not _context(context) or context['pid']!=self.pid or type(active) is not dict
                or active.get('pid')!=self.pid or active.get('closed') is not False):return None
        name=active.get('case_id');scope=self.scopes.get(name) if type(name) is str else None
        if (scope is None or active.get('selection_scope_sha256')!=sha256_hex(canonical_json(scope))
                or sha256_hex(canonical_json(context))!=scope['context_sha256']
                or not scope['window_ns']['start_ns']<=now<=scope['window_ns']['end_ns']
                or any(not _hash(active.get(k)) for k in ('request','invocation','attempt'))):return None
        return dict(case_id=name,scope_sha256=active['selection_scope_sha256'],external_request_hmac_sha256=active['request'],
            asgi_invocation_hmac_sha256=active['invocation'],attempt_hmac_sha256=active['attempt'],context=context)

    def _before(self,site,args):
        if self.pid!=os.getpid():return None
        if self.sequence>=1024:
            self._gap('observation_bound');return None
        owner=args[0] if args else None
        if type(owner) is not self.owner_class(site.module,site.point.rsplit('.',1)[0]):return None
        close=site.point.endswith('.connection_lost');active=None if close else self._active()
        if not close and active is None:return None
        data=self.fields(owner)
        if type(data) is not dict:return None
        transport=data.get('_transport' if site.point=='FlowControl.drain' else 'transport')
        if type(transport) is not _SelectorSocketTransport:
            if active is not None:self._gap('transport_unsupported')
            return None
        with self.lock:
            entry=self.connections.get(transport)
            if entry is None:
                if close or len(self.connections)>=32:return None
                digest=self.fingerprint('native-state',b'sglang-buffer-connection/1\0'+self.salt+str(id(transport)).encode())
                if not _hash(digest):return None
                entry=dict(connection_hmac_sha256=digest,requests=set(),scopes=set());self.connections[transport]=entry
            if active is not None:
                request=active['external_request_hmac_sha256'];scope=active['scope_sha256']
                if ((request not in entry['requests'] and len(entry['requests'])>=16)
                        or (scope not in entry['scopes'] and len(entry['scopes'])>=16)):
                    self._gap('observation_bound');return None
                entry['requests'].add(request);entry['scopes'].add(scope)
            parent=None
            if site.point=='FlowControl.drain':
                bound=_SEND.get()
                if (type(bound) is not dict or bound['connection_hmac_sha256']!=entry['connection_hmac_sha256']
                        or bound['scope_sha256']!=active['scope_sha256'] or bound['asgi_invocation_hmac_sha256']!=active['asgi_invocation_hmac_sha256']):return None
                parent=bound['operation_hmac_sha256']
            operation=self.fingerprint('native-state',b'sglang-buffer-operation/1\0'+os.urandom(32))
            if not _hash(operation):return None
            context=self.context()
            if not _context(context) or context['pid']!=self.pid:return None
            return transport,dict(version=site.version,source_module=site.module,point=site.point,source_sha256=site.source_sha256,
                source_code_sha256=site.code_sha256,source_receipt_sha256=self.source_receipt_sha256,context=context,
                connection_hmac_sha256=entry['connection_hmac_sha256'],associated_requests=sorted(entry['requests']),
                associated_scope_sha256=sorted(entry['scopes']),operation_hmac_sha256=operation,parent_operation_hmac_sha256=parent,
                case_id=active['case_id'] if active else None,scope_sha256=active['scope_sha256'] if active else None,
                external_request_hmac_sha256=active['external_request_hmac_sha256'] if active else None,
                asgi_invocation_hmac_sha256=active['asgi_invocation_hmac_sha256'] if active else None,
                attempt_hmac_sha256=active['attempt_hmac_sha256'] if active else None)

    def _write(self,bound,phase,started=None,finished=None):
        if bound is None:return
        with self.lock:
            if self.sequence>=1024:
                self._gap('observation_bound');return
        transport,frame=bound
        try:
            metrics=self.metrics(transport)
            if type(metrics) is not dict or set(metrics)!=METRIC_KEYS:raise ValueError()
            with self.lock:
                if self.sequence>=1024:
                    self._gap('observation_bound');return
                self.sequence+=1;sequence=self.sequence
                # Preserve this observer's sequence at the selected sink even
                # when another admitted send runs on a different thread.
                self.emit('SG_BUFFER_SAMPLE',dict(schema='guard-sglang-buffer-sample/1',**frame,sequence=sequence,
                    phase=phase,started_ns=started,finished_ns=finished,observed_ns=time.monotonic_ns(),metrics=metrics,
                    observed_boundary='selected_current_parent_call',inner_native_function_entry_verified=False,
                    utility_sha256=METRICS_SHA256,process_rss_is_connection_cost=False,resource_return_verified=False,
                    independent_client_close_verified=False,producer_authenticated=False,whole_scope_complete=False))
        except BaseException:self._gap('observation_unavailable')

    def wrap(self,parent,*,native_original,site):
        if type(parent) is not types.FunctionType or type(native_original) is not types.FunctionType or site not in self.sites:
            raise ValueError('SGLANG_BUFFER_OBSERVER_NATIVE_CALLABLE_INVALID')
        path=native_original.__code__.co_filename;raw=self.read_source(path);codes=_codes(raw,path)
        if (type(raw) is not bytes or len(raw)!=site.source_bytes or sha256_hex(raw)!=site.source_sha256
                or sha256_hex(path.encode())!=site.filename_sha256 or native_original.__module__!=site.module
                or native_original.__qualname__!=site.point or len(codes.get(site.point,[]))!=1
                or self.code_digest(codes[site.point][0])!=site.code_sha256
                or self.code_digest(native_original.__code__)!=site.code_sha256):
            raise ValueError('SGLANG_BUFFER_OBSERVER_NATIVE_SOURCE_UNMATCHED')
        current=parent
        for _ in range(9):
            if current is native_original:break
            current=vars(current).get('__wrapped__') if type(current) is types.FunctionType else None
        else:raise ValueError('SGLANG_BUFFER_OBSERVER_PARENT_CHAIN_UNMATCHED')
        def before(args):
            try:return self._before(site,args)
            except BaseException:self._gap('source_context_unavailable');return None
        if site.coroutine:
            @functools.wraps(parent)
            async def wrapped(*args,**kwargs):
                bound=before(args);self._write(bound,'ENTER');started=time.monotonic_ns();token=None
                if bound is not None and site.point.endswith('.send'):token=_SEND.set(bound[1])
                try:result=await parent(*args,**kwargs)
                except BaseException:self._write(bound,'RAISE',started,time.monotonic_ns());raise
                else:self._write(bound,'RETURN',started,time.monotonic_ns());return result
                finally:
                    if token is not None:_SEND.reset(token)
        else:
            @functools.wraps(parent)
            def wrapped(*args,**kwargs):
                bound=before(args);self._write(bound,'ENTER');started=time.monotonic_ns()
                try:result=parent(*args,**kwargs)
                except BaseException:self._write(bound,'RAISE',started,time.monotonic_ns());raise
                self._write(bound,'RETURN',started,time.monotonic_ns());return result
        return wrapped
