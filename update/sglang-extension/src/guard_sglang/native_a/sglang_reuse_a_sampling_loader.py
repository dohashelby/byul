"""Optional contribution on the existing private SGLang checked-loader base.

No common module/default/provider is reconfigured. This is called only by the
owned input observer's explicit sampling option before its Finder is installed.
Original native calls/returns/exceptions remain those of the parent observer.
"""
import functools
import os
import sys
import types

from .sglang_reuse_a_sampling_binding import binding_source_release
from .sglang_reuse_a_sampling_session import SglangReuseASamplingSession
from .sglang_reuse_a_sampling_worker import sampling_source_release
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_sampling_frontend import SglangReuseASamplingFrontend
from .sglang_reuse_a_sampling_binding import PARAMS
from .sglang_reuse_a_input_path_sensor import CHAT
from .sglang_reuse_a_sampling_processing import processing_source_release


def configure_sampling_loader(base,*,version,spec,input_session,membership,fields,request_context):
    release=binding_source_release(version);points=sampling_source_release(version)['points']
    if (type(base) is not types.ModuleType or getattr(base,'PROFILE',None)!='sglang-native-input-path-candidate/1'
            or getattr(base,'COMMIT',None)!=release['source_commit'] or not callable(fields)
            or type(spec) is not dict or set(spec)!={'session','input_session','cohort_sha256','tool_id',
                'config','config_sha256','source_receipt_sha256','asset_metadata'}
            or spec['input_session']!=input_session or not _hash(spec['source_receipt_sha256'])):
        raise ValueError('SGLANG_SAMPLING_LOADER_BASE_OR_SPEC_INVALID')
    original_sources=set(base.SOURCE_SHA);sources=dict(base.SOURCE_SHA)
    processing=processing_source_release(version);dependencies={**release['modules'],processing['module']:processing}
    from .sglang_reuse_a_token_transfer import transfer_source_release
    dependencies.update(transfer_source_release(version)['modules'])
    from .sglang_reuse_a_token_forward import forward_source_release
    forward=forward_source_release(version);dependencies[forward['module']]=forward
    for module,pin in dependencies.items():
        if module in sources and sources[module]!=pin['sha256']:raise ValueError('SGLANG_SAMPLING_LOADER_SOURCE_CONFLICT')
        if module not in sources and module in sys.modules:raise ValueError('SGLANG_SAMPLING_LOADER_ALREADY_IMPORTED')
        sources[module]=pin['sha256']
    sampling_only=set(dependencies)-original_sources
    points_config={module:{name:tuple(methods) for name,methods in classes.items()} for module,classes in base.POINTS.items()}
    params=points_config.setdefault(PARAMS,{});params['SamplingParams']=tuple(dict.fromkeys(
        (*params.get('SamplingParams',()),'normalize','verify')))
    chat=points_config.setdefault(CHAT,{})
    chat['OpenAIServingChat']=tuple(dict.fromkeys((*chat.get('OpenAIServingChat',()),'_render_and_encode_chat_template')))
    parent=base.Observer;writer_parent=base.Writer
    class Writer(writer_parent):
        def write(self,event,payload):
            # The old immutable Writer replays inherited MODULE rows directly.
            # New sampling-only dependencies belong to the separate journal;
            # an existing input parser is never silently expanded/relaxed.
            if event=='MODULE' and payload.get('module') in sampling_only:return
            return super().write(event,payload)
    class Observer(parent):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self.sampling_pid=None;self.sampling_session=None;self.sampling_failed=False
            self.sampling_frontend=None
            self.sampling_param_wrappers={}
        def _sampling(self):
            pid=os.getpid()
            if self.sampling_pid==pid:return self.sampling_session
            self.sampling_pid=pid;self.sampling_session=None;self.sampling_failed=False;self.sampling_frontend=None;self.sampling_param_wrappers={}
            try:
                state=SglangReuseASamplingSession(base,version=version,session=spec['session'],
                    input_session=input_session,cohort_sha256=spec['cohort_sha256'],tool_id=spec['tool_id'],
                    config=spec['config'],config_sha256=spec['config_sha256'],source_modules=self.modules,
                    membership=membership,fields=fields,source_receipt_sha256=spec['source_receipt_sha256'],object_fingerprint=self.object_id)
                self.sampling_session=state
                def exported(module,name):
                    loaded=sys.modules.get(module)
                    return vars(loaded).get(name) if type(loaded) is types.ModuleType and module in self.modules else None
                self.sampling_frontend=SglangReuseASamplingFrontend(version,membership=membership,
                    request_context=request_context,source_modules=self.modules,fields=fields,
                    object_fingerprint=self.object_id,context_provider=base._context,exported=exported,
                    emit=state.emit,code_digest=base.code_digest,source_receipt_sha256=spec['source_receipt_sha256'])
                for module,info in self.modules.items():
                    if module in release['modules']:state.record_source(module,{'verified':True,**info})
                # Fork may inherit already checked original code. Setup never
                # invokes those functions; prepare_sampling_site rechecks it.
                for pin in points.values():
                    loaded=sys.modules.get(pin['module'])
                    if type(loaded) is types.ModuleType and pin['module'] in self.modules:state.on_module(loaded)
                for name in transfer_source_release(version)['modules']:
                    loaded=sys.modules.get(name)
                    if type(loaded) is types.ModuleType and name in self.modules:state.on_module(loaded)
                loaded=sys.modules.get(forward['module'])
                if type(loaded) is types.ModuleType and forward['module'] in self.modules:state.on_module(loaded)
                return state
            except Exception:
                self.sampling_failed=True
                return None
        def instrument(self,module):
            result=super().instrument(module)
            if module.__name__ in dependencies:
                state=self._sampling()
                if state is not None:state.on_module(module)
            return result
        def emit(self,event,payload):
            if event=='MODULE' and payload.get('module') in dependencies:
                state=self._sampling()
                if state is not None:state.record_source(payload['module'],payload)
                if payload['module'] in sampling_only:return
            return super().emit(event,payload)
        def wrap(self,module,point,original):
            if module==CHAT and point=='OpenAIServingChat._render_and_encode_chat_template':
                @functools.wraps(original)
                def rendered(*args,**kwargs):
                    selected=original
                    try:
                        self._sampling();frontend=self.sampling_frontend
                        if frontend is not None:
                            key=(point,original)
                            if key not in self.sampling_param_wrappers:
                                self.sampling_param_wrappers[key]=frontend.wrap_renderer(original)
                            selected=self.sampling_param_wrappers[key]
                    except BaseException:pass
                    return selected(*args,**kwargs)
                return rendered
            if module==PARAMS and point in {'SamplingParams.normalize','SamplingParams.verify'}:
                # Binding is evaluated at actual call time after module source
                # registration, never by calling the normalizer at setup.
                @functools.wraps(original)
                def normalized(*args,**kwargs):
                    selected=original
                    try:
                        self._sampling();frontend=self.sampling_frontend
                        if frontend is not None:
                            key=(point,original)
                            if key not in self.sampling_param_wrappers:
                                self.sampling_param_wrappers[key]=frontend.wrap_params(point,original)
                            selected=self.sampling_param_wrappers[key]
                    except BaseException:pass
                    return selected(*args,**kwargs)
                return normalized
            wrapped=super().wrap(module,point,original)
            if point=='TokenizerManager._validate_one_request':
                @functools.wraps(wrapped)
                def validated(*args,**kwargs):
                    selected=wrapped
                    try:
                        self._sampling();frontend=self.sampling_frontend
                        if frontend is not None:
                            key=(point,original)
                            if key not in self.sampling_param_wrappers:
                                self.sampling_param_wrappers[key]=frontend.wrap_input_validation(wrapped,original)
                            selected=self.sampling_param_wrappers[key]
                    except BaseException:pass
                    return selected(*args,**kwargs)
                return validated
            if point=='TokenizerManager._create_tokenized_object':
                @functools.wraps(wrapped)
                def created(*args,**kwargs):
                    count=None
                    try:
                        self._sampling();frontend=self.sampling_frontend
                        if frontend is not None:
                            count=frontend.request_count_call(args[1] if len(args)>1 else kwargs.get('obj'))
                    except BaseException:pass
                    result=wrapped(*args,**kwargs)
                    try:
                        self._sampling();frontend=self.sampling_frontend
                        if frontend is not None:frontend.dto_return(result,original,request_count=count)
                    except BaseException:pass
                    return result
                return created
            if point not in {'Scheduler.handle_generate_request','TpModelWorker.forward_batch_generation'}:return wrapped
            @functools.wraps(wrapped)
            def observe(*args,**kwargs):
                self._sampling()  # Before receiver/batch construction, once per actual PID.
                return wrapped(*args,**kwargs)
            return observe
        def close(self):
            state=self.sampling_session if self.sampling_pid==os.getpid() else None
            if state is not None:state.close('PROCESS_EXIT')
            return super().close()
    base.SOURCE_SHA=sources;base.POINTS=points_config;base.Observer=Observer;base.Writer=Writer
    return base
