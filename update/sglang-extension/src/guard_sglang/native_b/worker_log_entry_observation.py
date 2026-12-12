"""Opt-in extension of ONE private B31 Observer.instrument instance.

Leaves B31/base bytes, class methods, emit/wrap and ContextVars intact. Only
the exact known scheduler entry chain gains before/after B66 observation.
No global helper/registry/logging/monitoring change or unknown wrapper peel.
"""
import functools
import json
import os
import sys
import threading
import types

CAUSE_SHA256='60fc006fa2bf15305b9d01eb5af1fb14256c7c929e2e97bb6b0d3709b82c81d7'
LEGACY_SHA256='fbca8fbca408f89b7e7c7958c9b30b7b4212fa4a53785d6da1e459232daed982'
BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
SESSION_SHA256='5e1d2a22f0fc3e34a2a75b934bb3b13fae979f84cc91df648f7f388c3174180c'
MODULE='sglang.srt.managers.scheduler'
POINT='run_scheduler_process'


def attach_worker_log_entry_from_assets(cause_module,base,*,cause_source,legacy_source,base_source,
        template,key,assets,read_file,code_digest,context_reader,directory_for_context,on_session_status):
    """Install the existing pre-entry hook from its exact stdlib dependencies.

    Main already authenticates this entry asset and the existing private cause
    observer. No engine import, unknown module execution or key generation is
    performed. Dependency bytes are all checked before any are executed.
    """
    import hashlib
    pins={'worker_log_session_observation.py':SESSION_SHA256,
        'worker_error_log_observation.py':'92b26ec128d0f929142cbb5c9e6152deb337d05505720ef26d21b4c2ed2d047d',
        'startup_exit_observation.py':'256aafa16cd2873cbb59afef76dac34851a3fc3056cdf13fa06df58bec9c49f3'}
    if (type(assets) is not dict or set(assets)!=set(pins)
            or any(type(assets[name]) is not bytes or hashlib.sha256(assets[name]).hexdigest()!=pin
                for name,pin in pins.items())):
        raise ValueError('SGLANG_WORKER_LOG_ENTRY_ASSET_UNVERIFIED')
    modules={}
    for name,source in assets.items():
        module=types.ModuleType('_guard_sglang_worker_entry_'+name[:-3])
        module.__file__='<'+module.__name__+'>'
        exec(compile(source,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module))
        modules[name]=module
    return attach_worker_log_entry(cause_module,base,cause_source=cause_source,legacy_source=legacy_source,
        base_source=base_source,template=template,key=key,
        session_module=modules['worker_log_session_observation.py'],session_source=assets['worker_log_session_observation.py'],
        observer_module=modules['worker_error_log_observation.py'],observer_source=assets['worker_error_log_observation.py'],
        files_module=modules['startup_exit_observation.py'],files_source=assets['startup_exit_observation.py'],
        read_file=read_file,code_digest=code_digest,context_reader=context_reader,
        directory_for_context=directory_for_context,on_session_status=on_session_status)


def _code(parent,*names):
    for name in names:
        found=[c for c in parent.co_consts if type(c) is types.CodeType and c.co_name==name]
        if len(found)!=1:raise ValueError('SGLANG_WORKER_LOG_ENTRY_CODE_UNVERIFIED')
        parent=found[0]
    return parent


def _closure(fn,expected):
    if type(fn) is not types.FunctionType or fn.__closure__ is None or set(fn.__code__.co_freevars)!=set(expected):raise ValueError
    values={n:c.cell_contents for n,c in zip(fn.__code__.co_freevars,fn.__closure__)}
    if any(values[n] is not v if n in ('self','observer','original','wrapped') else type(values[n]) is not str or values[n]!=v
            for n,v in expected.items()):raise ValueError


def attach_worker_log_entry(cause_module,base,*,cause_source,legacy_source,base_source,template,key,
        session_module,session_source,observer_module,observer_source,files_module,files_source,
        read_file,code_digest,context_reader,directory_for_context,on_session_status):
    """Call after genuine B31 install, before scheduler import, in private base.

    directory_for_context supplies an empty0700 current-worker directory from
    Main's selected private mount. The status callback is protected metadata
    only; a callback return is not independent receipt or sink authentication.
    """
    if (type(session_module) is not types.ModuleType or type(session_source) is not bytes
            or not all(callable(v) for v in (read_file,code_digest,context_reader,directory_for_context,on_session_status))):
        raise ValueError('SGLANG_WORKER_LOG_ENTRY_INPUT_UNVERIFIED')
    # This function itself is supplied from the exact B66 raw source. Main
    # separately pins this extension and the existing B31/base installation.
    import hashlib
    if hashlib.sha256(session_source).hexdigest()!=SESSION_SHA256:raise ValueError('SGLANG_WORKER_LOG_ENTRY_SESSION_SOURCE_UNVERIFIED')
    qualify=vars(session_module).get('_qualified')
    if type(qualify) is not types.FunctionType or qualify.__globals__ is not vars(session_module):raise ValueError
    expected=_code(compile(session_source,qualify.__code__.co_filename,'exec',dont_inherit=True,optimize=0),'_qualified')
    if code_digest(qualify.__code__)!=code_digest(expected):raise ValueError('SGLANG_WORKER_LOG_ENTRY_SESSION_CODE_UNVERIFIED')
    qualify(session_module,session_source,SESSION_SHA256,('install_current_worker_session',),code_digest)
    qualify(cause_module,cause_source,CAUSE_SHA256,('configure','legacy_namespace'),code_digest)
    qualify(observer_module,observer_source,session_module.OBSERVER_SHA256,('resolve_current_worker_input','install'),code_digest)
    observer_module.validate_template(template)
    template=json.loads(observer_module.canonical(template))
    if (type(key) is not bytes or len(key)!=32 or hashlib.sha256(observer_module.canonical(
            {'schema':'guard-sglang-startup-cause-key/1','key_hex':key.hex()})).hexdigest()!=template['key_file_sha256']):
        raise ValueError('SGLANG_WORKER_LOG_ENTRY_KEY_UNVERIFIED')
    if (type(base) is not types.ModuleType or vars(base).get('__name__')!='_guard_sglang_startup_cause_base8'
            or sys.modules.get('guard.adapters.vllm_lifecycle_sensor') is base
            or vars(cause_module).get('_BASE') is not base or vars(cause_module).get('_INSTALL_PID')!=os.getpid()
            or MODULE in sys.modules):raise ValueError('SGLANG_WORKER_LOG_ENTRY_PRIVATE_PREENGINE_REQUIRED')
    owner=vars(base).get('_OBSERVER');legacy=vars(cause_module).get('_LEGACY')
    qualify(legacy,legacy_source,LEGACY_SHA256,('configure',),code_digest)
    if (owner is None or type(owner) is not vars(base).get('Observer')
            or type(owner).__getattribute__ is not object.__getattribute__):
        raise ValueError('SGLANG_WORKER_LOG_ENTRY_OWNER_UNVERIFIED')
    data=vars(owner)
    if any(n in data for n in ('instrument','wrap','emit')):raise ValueError('SGLANG_WORKER_LOG_ENTRY_FOREIGN_CALLBACK_PRESENT')
    instruments=[vars(cls)['instrument'] for cls in type(owner).__mro__ if 'instrument' in vars(cls)]
    original_instrument=instruments[0] if instruments else None
    # The actual B31 hierarchy inherits the SGLang initialization instrument,
    # which records install outcome and delegates to the immutable base.
    if (len(instruments)!=2 or type(original_instrument) is not types.FunctionType
            or original_instrument.__globals__ is not vars(legacy)
            or code_digest(original_instrument.__code__)!=code_digest(_code(
                compile(legacy_source,original_instrument.__code__.co_filename,'exec',dont_inherit=True,optimize=0),'configure','Observer','instrument'))
            or type(instruments[1]) is not types.FunctionType or instruments[1].__globals__ is not vars(base)
            or type(base_source) is not bytes or hashlib.sha256(base_source).hexdigest()!=BASE_SHA256
            or code_digest(instruments[1].__code__)!=code_digest(_code(
                compile(base_source,instruments[1].__code__.co_filename,'exec',dont_inherit=True,optimize=0),'Observer','instrument'))):
        raise ValueError('SGLANG_WORKER_LOG_ENTRY_INSTRUMENT_SOURCE_UNVERIFIED')
    cause_compile=compile(cause_source,vars(cause_module)['configure'].__code__.co_filename,'exec',dont_inherit=True,optimize=0)
    legacy_compile=compile(legacy_source,vars(legacy)['configure'].__code__.co_filename,'exec',dont_inherit=True,optimize=0)
    process_code=_code(cause_compile,'configure','Observer','wrap','process')
    legacy_process_code=_code(legacy_compile,'configure','Observer','wrap','process')
    for name in ('wrap','emit'):
        fn=next((vars(cls)[name] for cls in type(owner).__mro__ if name in vars(cls)),None)
        if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(cause_module)
                or code_digest(fn.__code__)!=code_digest(_code(cause_compile,'configure','Observer',name))):
            raise ValueError('SGLANG_WORKER_LOG_ENTRY_CAUSE_METHOD_UNVERIFIED')
    install_factory=session_module.install_current_worker_session;resolve=observer_module.resolve_current_worker_input
    factory_code=install_factory.__code__;resolve_code=resolve.__code__
    instrument_codes=[fn.__code__ for fn in instruments]
    state={'active':True,'pid':os.getpid(),'instrumented_module_count':0,'entry_attempts':0,'sessions_installed':0,
        'sessions_closed':0,'active_entries':0,'last_gap':None};lock=threading.RLock();installed=[]

    def current_state():
        nonlocal lock
        if state['pid']!=os.getpid():
            # No inherited lock/parent filter session or context is reused.
            lock=threading.RLock();state.update(pid=os.getpid(),entry_attempts=0,sessions_installed=0,sessions_closed=0,active_entries=0,last_gap=None)
        return state

    def stable():
        return (vars(cause_module).get('_BASE') is base and vars(base).get('_OBSERVER') is owner
            and vars(session_module).get('install_current_worker_session') is install_factory
            and vars(observer_module).get('resolve_current_worker_input') is resolve
            and install_factory.__code__ is factory_code and resolve.__code__ is resolve_code)

    def instrument(self,module):
        if type(module) is types.ModuleType and any(module is m and vars(module).get(POINT) is wrapper for m,_,wrapper in installed):
            return None # Both exact original instrument methods return None.
        if any(fn.__code__ is not code for fn,code in zip(instruments,instrument_codes)):
            state['last_gap']='original_instrument_code_changed'
            raise ValueError('SGLANG_WORKER_LOG_ENTRY_INSTRUMENT_CHANGED')
        result=original_instrument(self,module) # preserve original helper return/exception
        if type(module) is not types.ModuleType or vars(module).get('__name__')!=MODULE:return result
        try:
            if not current_state()['active'] or not stable():raise ValueError
            callback=vars(module).get(POINT)
            if any(module is m and callback is wrapper for m,_,wrapper in installed):return result
            if installed:raise ValueError # One pre-engine scheduler generation, no unbounded reload retention.
            if type(callback) is not types.FunctionType or callback.__globals__ is not vars(cause_module):raise ValueError
            if code_digest(callback.__code__)!=code_digest(process_code):raise ValueError
            native=vars(callback).get('__wrapped__')
            if type(native) is not types.FunctionType or native.__globals__ is not vars(module):raise ValueError
            cells={n:c.cell_contents for n,c in zip(callback.__code__.co_freevars,callback.__closure__ or ())}
            wrapped=cells.get('wrapped');_closure(callback,{'original':native,'self':owner,'wrapped':wrapped})
            if type(wrapped) is not types.FunctionType or wrapped.__globals__ is not vars(legacy):raise ValueError
            if code_digest(wrapped.__code__)!=code_digest(legacy_process_code):raise ValueError
            _closure(wrapped,{'module':MODULE,'observer':owner,'original':native,'point':'scheduler.run_scheduler_process'})
            source,size,_=observer_module.SOURCES[template['version']];path=vars(module).get('__file__')
            if type(path) is not str:raise ValueError
            body=observer_module._read(read_file,path,size,source)
            expected=_code(compile(body,path,'exec',dont_inherit=True,optimize=sys.flags.optimize),POINT)
            if code_digest(native.__code__)!=code_digest(expected):raise ValueError
            original_code=callback.__code__
            @functools.wraps(callback)
            def entry(*args,**kwargs):
                current_state();session=None;config=None;directory=None;returned=False
                with lock:state['entry_attempts']+=1;state['active_entries']+=1
                try:
                    try:
                        if not state['active'] or not stable() or callback.__code__ is not original_code:raise ValueError
                        config=resolve(template,read_file=read_file,context_reader=context_reader)
                        directory=directory_for_context(dict(config['expected_context']))
                        resolved,session=install_factory(template,module,observer_module=observer_module,observer_source=observer_source,
                            files_module=files_module,files_source=files_source,directory=directory,key=key,read_file=read_file,
                            code_digest=code_digest,context_reader=context_reader,cause_sensor_module=cause_module,cause_observer=owner)
                        if resolved!=config:raise ValueError
                        with lock:state['sessions_installed']+=1
                    except BaseException:
                        with lock:state['last_gap']='worker_session_install_unconfirmed'
                    value=callback(*args,**kwargs);returned=True;return value
                finally:
                    close_result=None
                    if session is not None:
                        try:
                            close_result=session.close()
                            with lock:state['sessions_closed']+=1
                        except BaseException:
                            with lock:state['last_gap']='worker_session_finalization_unconfirmed'
                    try:
                        on_session_status({'schema':'guard-sglang-worker-log-entry-status/1','version':template['version'],
                            'context':dict(config['expected_context']) if config is not None else None,
                            'resolved_input':config,
                            'input_sha256':hashlib.sha256(observer_module.canonical(config)).hexdigest() if config is not None else None,
                            'directory_sha256':hashlib.sha256(directory.encode()).hexdigest() if type(directory) is str else None,
                            'entry_returned':returned,'session_installed':session is not None,'session_close':close_result,
                            'last_gap':state['last_gap'],'entry_return_is_not_ready_or_cleanup':True,'whole_scope_complete':False})
                    except BaseException:
                        with lock:state['last_gap']='worker_entry_status_export_unconfirmed'
                    with lock:state['active_entries']-=1
            vars(module)[POINT]=entry;installed.append((module,callback,entry))
            state['instrumented_module_count']+=1
        except BaseException:state['last_gap']='scheduler_entry_chain_or_source_unverified'
        return result

    bound=types.MethodType(instrument,owner);data['instrument']=bound
    class Extension:
        def status(self):
            current_state()
            with lock:return {**state,'current_private_instance_hook':vars(owner).get('instrument') is bound,
                'original_cause_emit_wrap_preserved':True,'source_or_worker_authenticated':False,'whole_scope_complete':False}
        def close(self):
            nonlocal key
            current_state()
            with lock:
                if state['active_entries']:raise ValueError('SGLANG_WORKER_LOG_ENTRY_STILL_RUNNING')
                state['active']=False
                key=None
                if vars(owner).get('instrument') is bound:del vars(owner)['instrument']
                else:state['last_gap']='foreign_instrument_callback_preserved'
                for module,original,wrapper in installed:
                    if vars(module).get(POINT) is wrapper:vars(module)[POINT]=original
                    else:state['last_gap']='foreign_native_callback_preserved'
                return self.status()
    return Extension()
