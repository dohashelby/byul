"""Separate bounded sampling metadata journal over the unchanged Writer helper.

The actual selected input observer/loader supplies its private checked base and
live native membership. This class never mutates that base's globals, originals,
methods or writer; it subclasses the original immutable Writer for its own sink.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import threading
import types

from .sglang_reuse_a_input_path_sensor import BASE_SHA256
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_sampling_worker import (
    SglangReuseASamplingCallMonitor,prepare_sampling_site,sampling_source_release)
from .sglang_reuse_a_sampling_binding import SglangReuseASamplingBindingProvider,binding_source_release
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

SCHEMA='guard-sglang-sampling-host-events/1'
PROFILE='sglang-native-sampling-host/1'


def _writer_class(base):
    """Read/reuse the actual immutable parent, never replace common code."""
    if type(base) is not types.ModuleType or not callable(getattr(base,'code_digest',None)):
        raise ValueError('SGLANG_SAMPLING_WRITER_BASE_INVALID')
    parent=next((cls for cls in base.Writer.__mro__ if cls.__module__==base.__name__
        and cls.__qualname__=='Writer' and '__init__' in vars(cls)),None)
    if parent is None:raise ValueError('SGLANG_SAMPLING_WRITER_PARENT_UNAVAILABLE')
    # The existing private input configuration intentionally changes base.__file__
    # for its own START sensor fingerprint. The immutable helper's real code
    # origin remains co_filename; do not accept an input sensor as that helper.
    path=Path(vars(parent)['__init__'].__code__.co_filename);fd=None
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        before=os.fstat(fd);raw=os.read(fd,1024**2+1);after=os.fstat(fd)
        stamp=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if (not stat.S_ISREG(before.st_mode) or len(raw)!=before.st_size or stamp(before)!=stamp(after)
                or stamp(after)!=stamp(path.stat()) or sha256_hex(raw)!=BASE_SHA256):
            raise ValueError('SGLANG_SAMPLING_WRITER_SOURCE_UNMATCHED')
    finally:
        if fd is not None:os.close(fd)
    compiled={}
    def visit(code):
        if code.co_qualname.startswith('Writer.'):compiled[code.co_qualname]=code
        for value in code.co_consts:
            if type(value) is types.CodeType:visit(value)
    visit(compile(raw,str(path),'exec',dont_inherit=True,optimize=0))
    for name in ('__init__','write','_append','_watch','close'):
        function=vars(parent).get(name)
        if (type(function) is not types.FunctionType or function.__globals__ is not vars(base)
                or base.code_digest(function.__code__)!=base.code_digest(compiled['Writer.'+name])):
            raise ValueError('SGLANG_SAMPLING_WRITER_CODE_UNMATCHED')
    return parent


class SglangReuseASamplingSession:
    """Explicit opt-in source/load callback and one independent sealed sink.

    Config directories already exist and remain private. A failed monitor never
    changes an engine function or policy. Source-only failures become bounded
    GAP metadata and leave ordinary native behavior intact.
    """
    def __init__(self,base,*,version,session,input_session,cohort_sha256,tool_id,
                 config,config_sha256,source_modules,membership,fields,source_receipt_sha256,object_fingerprint=None):
        release=sampling_source_release(version)
        if (any(type(s) is not str or re.fullmatch('[0-9a-f]{32}',s) is None for s in (session,input_session))
                or session==input_session or not _hash(cohort_sha256) or not _hash(config_sha256)
                or type(config) is not dict or set(config)!={'schema','session','output_dir','control_path'}
                or config!={'schema':'guard-native-lifecycle-settings/1','session':session,
                    'output_dir':'/guard-lifecycle/data/'+session,'control_path':'/guard-lifecycle/data/'+session+'/SEALED'}
                or sha256_hex(canonical_json(config))!=config_sha256 or type(tool_id) is not int or tool_id not in {3,4}):
            raise ValueError('SGLANG_SAMPLING_SESSION_CONFIG_INVALID')
        context=base._context()
        if not _context(context):raise ValueError('SGLANG_SAMPLING_SESSION_CONTEXT_INVALID')
        parent=_writer_class(base)
        self.base=base;self.release=release;self.monitor=None;self.sites={};self.tool_id=tool_id;self.sources={}
        self.cohort_sha256=cohort_sha256
        self.lock=threading.RLock();self.failed=False;self.pid=os.getpid()
        self.processing_site=None;self.processing_observer=None;self.processing_failed=False
        self.processing_attached=False;self.object_fingerprint=object_fingerprint;self.fields=fields
        self.transfer_site=None;self.transfer_observer=None;self.transfer_failed=False;self.transfer_attached=False
        self.forward_site=None;self.forward_observer=None;self.forward_failed=False;self.forward_attached=False
        self.info_return_observer=None;self.info_return_failed=False
        self.minimum_return_observer=None;self.minimum_return_failed=False
        self.minimum_apply_observer=None;self.minimum_apply_failed=False
        self.stop_observer=None;self.stop_failed=False;self.stop_attached=False
        self.seed_observer=None;self.seed_failed=False;self.seed_attached=False
        self.binding=SglangReuseASamplingBindingProvider(version,source_modules=source_modules,membership=membership,
            fields=fields,context_provider=base._context,source_receipt_sha256=source_receipt_sha256)
        owner=self
        metadata={'schema':SCHEMA,'profile':PROFILE,'commit':release['source_commit'],'session':session,
            'input_session':input_session,'cohort_sha256':cohort_sha256,'settings_sha256':config_sha256,
            'sensor_sha256':sha256_hex(Path(__file__).read_bytes()),'writer_helper_sha256':BASE_SHA256,
            'context':context,'producer_authenticated':False}
        class Writer(parent):
            def write(self,event,payload):
                if event=='START':payload=metadata
                return super().write(event,payload)
            def close(self,reason):
                monitor=owner.monitor
                if monitor is not None:monitor.close()
                return super().close(reason)
        self.writer=Writer(config,config_sha256,context)

    def emit(self,event,payload):
        if self.pid!=os.getpid() or self.writer.closed:return
        self.writer.write(event,payload)

    def record_source(self,module,info):
        from .sglang_reuse_a_sampling_processing import processing_source_release
        processing=processing_source_release(self.release['version'])
        if module==processing['module']:
            valid=(type(info) is dict and info.get('verified') is True and info.get('source_sha256')==processing['sha256']
                and _hash(info.get('code_sha256')))
            payload=dict(module=module,verified=valid,source_sha256=info['source_sha256'] if valid else None,
                code_sha256=info['code_sha256'] if valid else None,producer_authenticated=False)
            if self.sources.get(module)!=payload:self.sources[module]=payload;self.emit('PROCESS_SOURCE',payload)
            return
        pin=binding_source_release(self.release['version'])['modules'].get(module)
        if pin is None or type(info) is not dict:return
        valid=(info.get('verified') is True and info.get('source_sha256')==pin['sha256'] and _hash(info.get('code_sha256')))
        payload=dict(module=module,verified=valid,source_sha256=info['source_sha256'] if valid else None,
            code_sha256=info['code_sha256'] if valid else None,producer_authenticated=False)
        if self.sources.get(module)==payload:return
        self.sources[module]=payload
        self.emit('SOURCE',payload)

    def on_module(self,module):
        """Called only after the existing exact-source checked loader executes.

        No classmethod is replaced/wrapped; local monitoring tracks its actual
        original code object. Repeated imports cannot rearm a closed session.
        """
        if self.pid!=os.getpid() or self.writer.closed or self.failed or type(module) is not types.ModuleType:return
        from .sglang_reuse_a_token_transfer import BATCH,COMMON
        if module.__name__ in {BATCH,COMMON}:self._transfer_module()
        if module.__name__==BATCH:self._stop_module(module)
        from .sglang_reuse_a_token_forward import MODULE as FORWARD_MODULE
        if module.__name__ in {BATCH,FORWARD_MODULE}:self._forward_module()
        from .sglang_reuse_a_sampling_processing import MODULE
        if module.__name__==MODULE:
            self._processing_module(module)
            return
        selected=[(point,pin) for point,pin in self.release['points'].items() if pin['module']==module.__name__]
        if not selected:return
        with self.lock:
            for point,pin in selected:
                if point in self.sites:continue
                try:
                    cls_name,name=point.split('.');cls=vars(module).get(cls_name)
                    if type(cls) is not type:raise ValueError()
                    original=vars(cls).get(name)
                    if type(original) is classmethod:original=original.__func__
                    site=prepare_sampling_site(original,version=self.release['version'],point=point,
                        source_path=vars(module)['__file__'],code_digest=self.base.code_digest)
                    self.emit('SITE',dict(version=site.version,point=site.point,module=site.module,
                        source_sha256=site.source_sha256,code_sha256=site.code_sha256,
                        offsets=[list(pair) for pair in site.offsets],producer_authenticated=False))
                    if self.monitor is None:
                        import sys
                        torch=sys.modules.get('torch')
                        self.monitor=SglangReuseASamplingCallMonitor((site,),tool_id=self.tool_id,
                            tensor_callable=vars(torch).get('tensor'),binding_provider=self.binding,
                            context_provider=self.base._context,emit=self.emit)
                    else:self.monitor.add_site(site)
                    self.sites[point]=site
                    if point=='SamplingBatchInfo.from_schedule_batch':
                        self._info_return_site(site,cls)
                    if point=='BatchedMinNewTokensPenalizer._prepare':
                        self._minimum_return_site(site,cls)
                        self._minimum_apply_site(module,cls)
                    self._attach_processing()
                    self._attach_transfer()
                    self._attach_forward()
                    self._attach_stop()
                    self._attach_seed()
                except Exception:
                    self.failed=True
                    if self.monitor is not None:self.monitor.close()
                    self.emit('GAP',dict(point=point,code='SAMPLING_SITE_SOURCE_ABI_OR_TOOL_UNAVAILABLE',producer_authenticated=False))

    def _processing_module(self,module):
        if self.processing_site is not None or self.processing_failed:return
        try:
            from .sglang_reuse_a_sampling_processing import prepare_processing_site,SglangReuseASamplingProcessingObserver
            cls=vars(module).get('Sampler')
            if type(cls) is not type or not callable(self.object_fingerprint):raise ValueError()
            site=prepare_processing_site(vars(cls).get('forward'),vars(module).get('_trace_e2e_sampler'),
                version=self.release['version'],source_path=vars(module)['__file__'],code_digest=self.base.code_digest)
            observer=SglangReuseASamplingProcessingObserver(site,sampler_class=cls,binding_provider=self.binding,
                fields=self.fields,object_fingerprint=self.object_fingerprint,context_provider=self.base._context,emit=self.emit)
            self.emit('PROCESS_SITE',dict(version=site.version,point=site.point,module=site.module,
                source_sha256=site.source_sha256,code_sha256=site.code_sha256,trace_code_sha256=site.trace_code_sha256,
                offsets=[list(p) for p in site.offsets],returns=list(site.returns),producer_authenticated=False))
            self.processing_site=site;self.processing_observer=observer;self._attach_processing()
            self._seed_module(module)
        except Exception:
            self.processing_failed=True
            self.emit('PROCESS_GAP',dict(code='SAMPLING_PROCESSING_SOURCE_ABI_UNAVAILABLE',producer_authenticated=False))

    def _stop_module(self,module):
        if self.stop_observer is not None or self.stop_failed:return
        try:
            from .sglang_reuse_a_sampling_stop import prepare_stop_site,SglangReuseAStopComparisonObserver,stop_site_descriptor
            cls=vars(module).get('Req')
            if type(cls) is not type:raise ValueError()
            site=prepare_stop_site(vars(cls).get('_check_str_based_finish'),version=self.release['version'],
                source_path=vars(module)['__file__'],code_digest=self.base.code_digest)
            self.stop_observer=SglangReuseAStopComparisonObserver(site,binding_provider=self.binding.stop_comparison_binding,
                context_provider=self.base._context,emit=self.emit)
            self.emit('STOP_SITE',stop_site_descriptor(site));self._attach_stop()
        except Exception:
            self.stop_failed=True
            self.emit('STOP_GAP',dict(code='STOP_COMPARISON_SOURCE_ABI_OR_MONITOR_UNAVAILABLE',producer_authenticated=False))

    def _seed_module(self,module):
        if self.seed_observer is not None or self.seed_failed:return
        try:
            import sys
            from .sglang_reuse_a_sampling_seed import HELPERS,PARENTS,prepare_seed_site,seed_site_descriptor,SglangReuseASeedHelperObserver
            torch=sys.modules.get('torch');cls=vars(module).get('Sampler')
            if type(torch) is not types.ModuleType or type(cls) is not type:raise ValueError()
            parents={point:vars(cls).get(point.split('.')[1]) for point in PARENTS};sites=[]
            for point in HELPERS:
                try:
                    site=prepare_seed_site(vars(module).get(point),parents,version=self.release['version'],point=point,
                        source_path=vars(module)['__file__'],code_digest=self.base.code_digest)
                    sites.append(site);self.emit('SEED_SITE',seed_site_descriptor(site))
                except Exception:
                    self.emit('SEED_GAP',dict(point=point,code='SEED_HELPER_SOURCE_ABI_UNAVAILABLE',producer_authenticated=False))
            if not sites:raise ValueError()
            # Existing checked finite sites only. This bounded source/ABI probe
            # neither inspects runtime args nor invokes any engine function.
            try:
                from .sglang_reuse_a_sampling_seed import probe_seed_runtime_sources
                metadata=probe_seed_runtime_sources(tuple(sites),runtime_module=torch,scope_sha256=self.cohort_sha256,
                    context_provider=self.base._context,code_digest=self.base.code_digest)
                self.emit('SEED_RUNTIME_SOURCE',metadata)
            except Exception:
                self.emit('SEED_RUNTIME_SOURCE_GAP',dict(code='SEED_RUNTIME_PUBLIC_SOURCE_UNAVAILABLE',producer_authenticated=False))
            self.seed_observer=SglangReuseASeedHelperObserver(tuple(sites),forward_site=self.processing_site,
                tensor_class=vars(torch).get('Tensor'),binding_provider=self.binding.seed_helper_rows,
                fields=self.fields,object_fingerprint=self.object_fingerprint,context_provider=self.base._context,emit=self.emit)
            self._attach_seed()
        except Exception:
            self.seed_failed=True
            self.emit('SEED_GAP',dict(point='all',code='SEED_HELPER_MONITOR_UNAVAILABLE',producer_authenticated=False))

    def _attach_seed(self):
        if self.seed_failed or self.seed_attached or self.seed_observer is None or self.monitor is None:return
        try:
            self.monitor.add_seed_helper_observer(self.seed_observer);self.seed_attached=True
        except Exception:
            self.seed_failed=True
            self.emit('SEED_GAP',dict(point='all',code='SEED_HELPER_MONITOR_UNAVAILABLE',producer_authenticated=False))

    def _attach_stop(self):
        if self.stop_failed or self.stop_attached or self.stop_observer is None or self.monitor is None:return
        try:
            self.monitor.add_stop_comparison_observer(self.stop_observer);self.stop_attached=True
        except Exception:
            self.stop_failed=True
            self.emit('STOP_GAP',dict(code='STOP_COMPARISON_SOURCE_ABI_OR_MONITOR_UNAVAILABLE',producer_authenticated=False))

    def _info_return_site(self,site,cls):
        if self.info_return_observer is not None or self.info_return_failed:return
        try:
            import sys
            from .sglang_reuse_a_sampling_info_return import SglangReuseASamplingInfoReturnObserver
            torch=sys.modules.get('torch')
            if type(torch) is not types.ModuleType:raise ValueError()
            observer=SglangReuseASamplingInfoReturnObserver(site,info_class=cls,tensor_class=vars(torch).get('Tensor'),
                binding_provider=self.binding,fields=self.fields,object_fingerprint=self.object_fingerprint,
                selected_params_provider=self.binding.selected_sampling_params,
                context_provider=self.base._context,emit=self.emit)
            self.monitor.add_site_return_observer(site,observer.returned)
            self.info_return_observer=observer
        except Exception:
            self.info_return_failed=True
            self.emit('SAMPLING_INFO_RETURN_GAP',dict(code='SAMPLING_INFO_RETURN_SOURCE_OR_MONITOR_UNAVAILABLE',producer_authenticated=False))

    def _minimum_return_site(self,site,cls):
        if self.minimum_return_observer is not None or self.minimum_return_failed:return
        try:
            import sys
            from .sglang_reuse_a_sampling_minimum_return import SglangReuseAMinimumPrepareReturnObserver
            torch=sys.modules.get('torch')
            if type(torch) is not types.ModuleType:raise ValueError()
            observer=SglangReuseAMinimumPrepareReturnObserver(site,penalizer_class=cls,tensor_class=vars(torch).get('Tensor'),
                binding_provider=self.binding,fields=self.fields,object_fingerprint=self.object_fingerprint,
                context_provider=self.base._context,emit=self.emit)
            self.monitor.add_site_return_observer(site,observer.returned)
            self.minimum_return_observer=observer
        except Exception:
            self.minimum_return_failed=True
            self.emit('MINIMUM_PREPARE_RETURN_GAP',dict(code='MINIMUM_PREPARE_RETURN_SOURCE_OR_MONITOR_UNAVAILABLE',producer_authenticated=False))

    def _minimum_apply_site(self,module,cls):
        if self.minimum_apply_observer is not None or self.minimum_apply_failed:return
        try:
            import sys
            from .sglang_reuse_a_sampling_minimum_apply import prepare_minimum_apply_site,SglangReuseAMinimumApplyObserver,apply_site_descriptor
            torch=sys.modules.get('torch');original=vars(cls).get('_apply')
            if type(torch) is not types.ModuleType or type(original) is not types.FunctionType or original.__globals__.get('torch') is not torch:raise ValueError()
            site=prepare_minimum_apply_site(original,version=self.release['version'],source_path=vars(module)['__file__'],code_digest=self.base.code_digest)
            observer=SglangReuseAMinimumApplyObserver(site,penalizer_class=cls,tensor_class=vars(torch).get('Tensor'),where_callable=vars(torch).get('where'),
                binding_provider=self.binding,fields=self.fields,object_fingerprint=self.object_fingerprint,context_provider=self.base._context,emit=self.emit)
            self.emit('MINIMUM_APPLY_SITE',apply_site_descriptor(site))
            self.monitor.add_minimum_apply_observer(site,observer.call,observer.c_return,observer.returned)
            self.minimum_apply_observer=observer
        except Exception:
            self.minimum_apply_failed=True
            self.emit('MINIMUM_APPLY_GAP',dict(code='MINIMUM_APPLY_SOURCE_ABI_OR_MONITOR_UNAVAILABLE',producer_authenticated=False))

    def _attach_processing(self):
        if self.processing_failed or self.processing_attached or self.processing_observer is None or self.monitor is None:return
        try:
            self.monitor.add_call_observer(self.processing_site.code,self.processing_observer.call,
                return_callback=self.processing_observer.returned)
            self.processing_attached=True
        except Exception:
            self.processing_failed=True
            self.emit('PROCESS_GAP',dict(code='SAMPLING_PROCESSING_MONITOR_UNAVAILABLE',producer_authenticated=False))

    def close(self,reason='SEALED'):
        if self.pid!=os.getpid():return
        self.writer.close(reason)

    def _transfer_module(self):
        if self.transfer_site is not None or self.transfer_failed:return
        import sys
        from .sglang_reuse_a_token_transfer import BATCH,COMMON,HELPER,prepare_transfer_site,SglangReuseATokenTransferObserver
        batch=sys.modules.get(BATCH);common=sys.modules.get(COMMON);torch=sys.modules.get('torch')
        if type(batch) is not types.ModuleType or type(common) is not types.ModuleType:return
        cls=vars(batch).get('ScheduleBatch');helper=vars(common).get(HELPER)
        if type(cls) is not type or type(helper) is not types.FunctionType:return
        try:
            if vars(batch).get(HELPER) is not helper or type(torch) is not types.ModuleType:raise ValueError()
            site=prepare_transfer_site(vars(cls).get('prepare_for_extend'),helper,version=self.release['version'],
                source_path=vars(batch)['__file__'],helper_path=vars(common)['__file__'],code_digest=self.base.code_digest)
            observer=SglangReuseATokenTransferObserver(site,batch_class=cls,tensor_class=vars(torch).get('Tensor'),
                binding_provider=self.binding,membership=self.binding.member,fields=self.fields,
                object_fingerprint=self.object_fingerprint,context_provider=self.base._context,emit=self.emit)
            self.transfer_site=site;self.transfer_observer=observer
            self.emit('TOKEN_TRANSFER_SITE',dict(version=site.version,point=site.point,module=site.module,
                source_sha256=site.source_sha256,code_sha256=site.code_sha256,helper_sha256=site.helper_sha256,
                helper_code_sha256=site.helper_code_sha256,offsets=list(site.offsets),returns=list(site.returns),producer_authenticated=False))
            self._attach_transfer()
        except Exception:
            self.transfer_failed=True;self.emit('TOKEN_TRANSFER_GAP',dict(code='TOKEN_TRANSFER_SOURCE_ABI_UNAVAILABLE',producer_authenticated=False))

    def _attach_transfer(self):
        if self.transfer_failed or self.transfer_attached or self.transfer_observer is None or self.monitor is None:return
        try:
            self.monitor.add_call_observer(self.transfer_site.code,self.transfer_observer.call,return_callback=self.transfer_observer.returned)
            self.transfer_attached=True
        except Exception:
            self.transfer_failed=True;self.emit('TOKEN_TRANSFER_GAP',dict(code='TOKEN_TRANSFER_MONITOR_UNAVAILABLE',producer_authenticated=False))

    def _forward_module(self):
        if self.forward_site is not None or self.forward_failed:return
        import sys,inspect
        from .sglang_reuse_a_token_forward import MODULE,POINT,prepare_forward_site,SglangReuseATokenForwardObserver
        from .sglang_reuse_a_sampling_binding import BATCH
        module=sys.modules.get(MODULE);batch=sys.modules.get(BATCH);torch=sys.modules.get('torch')
        if type(module) is not types.ModuleType or type(batch) is not types.ModuleType:return
        cls=vars(batch).get('ScheduleBatch');function=vars(module).get(POINT)
        if type(cls) is not type or type(function) is not types.FunctionType:return
        try:
            if type(torch) is not types.ModuleType:raise ValueError()
            tensor=vars(torch).get('Tensor');to=inspect.getattr_static(tensor,'to')
            if (type(to) is not types.MethodDescriptorType or to.__name__!='to'
                    or to.__objclass__ not in tensor.__mro__):raise ValueError()
            site=prepare_forward_site(function,version=self.release['version'],source_path=vars(module)['__file__'],code_digest=self.base.code_digest)
            observer=SglangReuseATokenForwardObserver(site,batch_class=cls,tensor_class=tensor,tensor_to=to,
                binding_provider=self.binding,fields=self.fields,object_fingerprint=self.object_fingerprint,
                context_provider=self.base._context,emit=self.emit)
            self.forward_site=site;self.forward_observer=observer
            self.emit('TOKEN_FORWARD_SITE',dict(version=site.version,point=site.point,module=site.module,
                source_sha256=site.source_sha256,code_sha256=site.code_sha256,offsets=list(site.offsets),returns=list(site.returns),producer_authenticated=False))
            self._attach_forward()
        except Exception:
            self.forward_failed=True;self.emit('TOKEN_FORWARD_GAP',dict(code='TOKEN_FORWARD_SOURCE_ABI_UNAVAILABLE',producer_authenticated=False))

    def _attach_forward(self):
        if self.forward_failed or self.forward_attached or self.forward_observer is None or self.monitor is None:return
        try:
            self.monitor.add_call_observer(self.forward_site.code,self.forward_observer.call,return_callback=self.forward_observer.returned)
            self.forward_attached=True
        except Exception:
            self.forward_failed=True;self.emit('TOKEN_FORWARD_GAP',dict(code='TOKEN_FORWARD_MONITOR_UNAVAILABLE',producer_authenticated=False))
