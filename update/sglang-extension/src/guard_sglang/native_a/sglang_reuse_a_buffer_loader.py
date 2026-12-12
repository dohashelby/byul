"""Selected SGLang private loader contribution, before HTTP protocol imports.

Reuse the existing checked loader and exact passive buffer observer. This does
not install a Finder, import Uvicorn/an engine, alter a common module or open a
socket. The caller owns the one original input-observer installation and the
protected source/target/PLAN recipe. Samples are not release/arrival evidence.
"""
import contextvars
import os
import sys
import types
from .sglang_reuse_a_buffer_sources import compile_buffer_sites,TARGETS
from .sglang_reuse_a_buffer_sensor import SglangReuseABufferObserver
from .sglang_reuse_a_buffer_session import SglangReuseABufferSession,validate_buffer_metadata
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint,_dependency
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex


def configure_buffer_loader(base,*,receipt,scopes,private_key,source_originals,
        source_filenames,catalog_original,metrics_module,request_context,fields):
    """Configure one already private SGLang base; no global module replacement.

    Pass actual installed protocol source bytes/filenames, not tag filenames.
    A mismatch or already imported protocol fails before changing the base.
    Main's current source/issuer/clock verification remains separate authority.
    """
    scopes=validate_buffer_metadata(receipt,scopes)
    session,key,key_sha=decode_key(private_key)
    if (type(base) is not types.ModuleType or getattr(base,'PROFILE',None)!='sglang-native-input-path-candidate/1'
            or getattr(base,'COMMIT',None)!=receipt['source_commit']
            or session!=receipt['input_session'] or key_sha!=receipt['private_key_sha256']
            or getattr(base,'_SGLANG_BUFFER_LOADER_CONFIGURED',False)
            or not callable(fields) or type(request_context) is not contextvars.ContextVar
            or not callable(getattr(base,'code_digest',None))
            or type(base.SOURCE_SHA) is not dict or type(base.POINTS) is not dict):
        raise ValueError('SGLANG_BUFFER_LOADER_BASE_OR_CONTEXT_INVALID')
    sites=compile_buffer_sites(receipt['version'],source_originals,source_filenames,
        catalog_original=catalog_original,code_digest=base.code_digest)
    metadata=[dict(version=s.version,profile=s.profile,module=s.module,point=s.point,
        source_sha256=s.source_sha256,source_bytes=s.source_bytes,filename_sha256=s.filename_sha256,
        code_sha256=s.code_sha256,coroutine=s.coroutine) for s in sites]
    if metadata!=receipt['sites']:raise ValueError('SGLANG_BUFFER_LOADER_SITE_RECEIPT_UNMATCHED')
    protocol_modules=frozenset(TARGETS)
    if any(name in sys.modules for name in protocol_modules):
        raise ValueError('SGLANG_BUFFER_LOADER_ALREADY_IMPORTED')
    sources=dict(base.SOURCE_SHA)
    for site in sites:
        if site.module in sources and sources[site.module]!=site.source_sha256:
            raise ValueError('SGLANG_BUFFER_LOADER_SOURCE_CONFLICT')
        sources[site.module]=site.source_sha256
    points={module:{name:tuple(methods) for name,methods in classes.items()}
            for module,classes in base.POINTS.items()}
    for site in sites:
        cls,method=site.point.split('.')
        selected=points.setdefault(site.module,{})
        selected[cls]=tuple(dict.fromkeys((*selected.get(cls,()),method)))
    # Existing observer constructor validates the immutable utility's actual
    # source/code ABI. Do this before changing even this private base.
    metrics_path=vars(metrics_module).get('__file__') if type(metrics_module) is types.ModuleType else None
    from .sglang_reuse_a_buffer_sources import METRICS_SHA256
    allowed={source_filenames[s.module]:s.source_sha256 for s in sites}
    if type(metrics_path) is not str or metrics_path in allowed:
        raise ValueError('SGLANG_BUFFER_LOADER_METRICS_PATH_INVALID')
    allowed[metrics_path]=METRICS_SHA256
    def read_source(path):
        if path not in allowed:raise ValueError('SGLANG_BUFFER_LOADER_SOURCE_PATH_UNSELECTED')
        return _dependency(path,allowed[path])
    def owner_class(module,name):
        loaded=sys.modules.get(module)
        return vars(loaded).get(name) if type(loaded) is types.ModuleType else None
    arguments=dict(catalog_original=catalog_original,scopes=scopes,
        source_receipt_sha256=receipt['source_receipt_sha256'],metrics_module=metrics_module,
        read_source=read_source,code_digest=base.code_digest,fields=fields,
        fingerprint=lambda domain,raw:fingerprint(key,domain,raw),current_asgi=request_context.get,
        context_provider=base._context,owner_class=owner_class)
    SglangReuseABufferObserver(sites,emit=lambda *args:None,**arguments)
    parent=base.Observer;writer_parent=base.Writer
    class Writer(writer_parent):
        def write(self,event,payload):
            # Keep foreign HTTP MODULE rows out of the original input wire,
            # including its inherited Writer replay. No old schema is widened.
            if event=='MODULE' and payload.get('module') in protocol_modules:return
            return super().write(event,payload)
    class Observer(parent):
        def __init__(self,*args,**kwargs):
            self.buffer_pid=os.getpid();self.buffer_session=None;self.buffer_observer=None
            self.buffer_failed=False;self.buffer_source_modules={}
            super().__init__(*args,**kwargs)
        def _buffer(self):
            if self.buffer_pid!=os.getpid() or self.buffer_failed:return None
            if self.buffer_observer is not None:return self.buffer_observer
            try:
                sink=SglangReuseABufferSession(base,receipt=receipt,scopes=scopes)
                try:observer=SglangReuseABufferObserver(sites,emit=sink.emit,**arguments)
                except BaseException:
                    sink.close('CONTROL_UNAVAILABLE');raise
                self.buffer_session=sink;self.buffer_observer=observer;return observer
            except Exception:
                self.buffer_failed=True;return None
        def wrap(self,module,point,original):
            if module not in protocol_modules:return super().wrap(module,point,original)
            site=next((s for s in sites if s.module==module and s.point==point),None)
            if site is None:raise ValueError('SGLANG_BUFFER_LOADER_POINT_UNSELECTED')
            observer=self._buffer()
            # Missing measurement never suppresses the original protocol call.
            if observer is None:return original
            return observer.wrap(original,native_original=original,site=site)
        def emit(self,event,payload):
            if event=='MODULE' and payload.get('module') in protocol_modules:
                self.buffer_source_modules[payload['module']]=dict(payload)
                if payload.get('verified') is not True:
                    observer=self._buffer()
                    if observer is not None:observer._gap('source_context_unavailable')
                return
            return super().emit(event,payload)
        def buffer_loader_status(self):
            return dict(schema='guard-sglang-buffer-loader-state/1',pid=self.buffer_pid,
                source_receipt_sha256=receipt['source_receipt_sha256'],
                receipt_sha256=sha256_hex(canonical_json(receipt)),
                source_modules=dict(self.buffer_source_modules),sink_opened=self.buffer_session is not None,
                setup_failed=self.buffer_failed,fork_requires_own_bootstrap=self.buffer_pid!=os.getpid(),
                inner_native_entry_verified=False,independent_client_verified=False,
                resource_return_verified=False,producer_authenticated=False,whole_scope_complete=False)
        def close(self):
            if self.buffer_pid==os.getpid() and self.buffer_session is not None:
                self.buffer_session.close('PROCESS_EXIT')
            return super().close()
    base.SOURCE_SHA=sources;base.POINTS=points;base.Observer=Observer;base.Writer=Writer
    base._SGLANG_BUFFER_LOADER_CONFIGURED=True
    return base
