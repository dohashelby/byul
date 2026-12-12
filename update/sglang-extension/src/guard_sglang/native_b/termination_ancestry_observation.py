"""Opt-in private termination emitter -> existing startup invocation ancestry.

No engine/control/device calls, frames/locals/messages retained, new monitor,
or global/class callback replacement. Original emit return/exception wins.
Main owns the protected bounded sink and independent original collection.
"""
import contextvars
import hashlib
import hmac
import json
import os
import threading
import time
import types
import sys
from pathlib import Path

CAUSE_SOURCE='60fc006fa2bf15305b9d01eb5af1fb14256c7c929e2e97bb6b0d3709b82c81d7'
TERM_SOURCE='6943200ffd07756d50eb18576cfc1606979f137707a4cc81ea880eaa70a3f9e3'
BASE_SOURCE='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
SCHEDULER='sglang.srt.managers.scheduler'
MAX_RECORDS=16
MAX_BYTES=8192
CALL_FIELDS={'point','source_module','source_verified','operation','thread_id','owner_class_qualified',
    'owner_hmac_sha256','state_before','state_after','phase','result_is_none','exception_object_hmac_sha256',
    'process_exit_verified','gpu_release_verified','host_release_effect_verified',
    'cross_process_request_link_verified','owner_continuity_verified'}


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def integer(value):return type(value) is int and 0<value<2**63


def _code(tree,*path):
    for name in path:
        found=[c for c in tree.co_consts if type(c) is types.CodeType and c.co_name==name]
        if len(found)!=1:raise ValueError('SGLANG_TERMINATION_ANCESTRY_CODE_UNVERIFIED')
        tree=found[0]
    return tree


def _method(owner,name,module,source,*path):
    declared=next((cls for cls in type(owner).__mro__ if name in vars(cls)),None)
    fn=None if declared is None else vars(declared)[name]
    if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(module)
            or fn.__code__!=_code(compile(source,fn.__code__.co_filename,'exec',dont_inherit=True,optimize=0),*path)):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_CALLBACK_UNVERIFIED')
    if '__class__' in fn.__code__.co_freevars:
        cells=dict(zip(fn.__code__.co_freevars,fn.__closure__ or ()))
        if '__class__' not in cells or cells['__class__'].cell_contents is not declared:
            raise ValueError('SGLANG_TERMINATION_ANCESTRY_CALLBACK_UNVERIFIED')
    return fn


def attach_termination_ancestry(cause_module,termination_module,*,cause_source,termination_source,base_source,on_record_for_context):
    """After both private installs, before the selected worker/control.

    Return a handle whose final status must also be retained. Installing this
    hook, or receiving its callback, authenticates no writer, target or role.
    on_record_for_context(context, raw) must dispatch to a fresh protected
    current-worker writer, not an inherited parent FD. Fork resets only this
    private metadata state and key before using its lock; no fork hook is added.
    """
    if (type(cause_module) is not types.ModuleType or type(termination_module) is not types.ModuleType
            or type(cause_source) is not bytes or sha(cause_source)!=CAUSE_SOURCE
            or type(termination_source) is not bytes or sha(termination_source)!=TERM_SOURCE
            or type(base_source) is not bytes or sha(base_source)!=BASE_SOURCE
            or not callable(on_record_for_context)):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_SOURCE_UNVERIFIED')
    cb=vars(cause_module).get('_BASE');tb=vars(termination_module).get('_BASE')
    if (type(cb) is not types.ModuleType or type(tb) is not types.ModuleType or cb is tb
            or any(sys.modules.get('guard.adapters.vllm_lifecycle_sensor') is b for b in (cb,tb))
            or vars(cause_module).get('_INSTALL_PID')!=os.getpid()
            or vars(termination_module).get('INSTALL_STATUS')!={'stage':'installed','installed':True}):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_PRIVATE_INSTALL_REQUIRED')
    co=vars(cb).get('_OBSERVER');to=vars(tb).get('_OBSERVER');entry=vars(cause_module).get('_ENTRY')
    if (co is None or to is None or type(type(co)) is not type or type(type(to)) is not type
            or type(co) is not vars(cb).get('Observer')
            or type(to) is not vars(tb).get('Observer')
            or type(co).__getattribute__ is not object.__getattribute__
            or type(to).__getattribute__ is not object.__getattribute__
            or type(entry) is not contextvars.ContextVar or entry.name!='guard_sglang_startup_cause_entry'
            or any(k in vars(to) for k in ('emit','wrap','instrument'))
            or any(k in vars(co) for k in ('emit','wrap'))):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_FOREIGN_CALLBACK_PRESERVED')
    sessions=[]
    for owner in (co,to):
        config=vars(owner).get('config');value=config.get('session') if type(config) is dict else None
        if type(value) is not str or len(value)!=32 or any(c not in '0123456789abcdef' for c in value):
            raise ValueError('SGLANG_TERMINATION_ANCESTRY_SESSION_UNVERIFIED')
        sessions.append(value)
    original=_method(to,'emit',termination_module,termination_source,'configure','Observer','emit')
    cause_emit=_method(co,'emit',cause_module,cause_source,'configure','Observer','emit')
    cause_wrap=_method(co,'wrap',cause_module,cause_source,'configure','Observer','wrap')
    process_wrapper_code=_code(cause_wrap.__code__,'process')
    checked=[(fn,fn.__code__) for fn in (original,cause_emit,cause_wrap)]
    for name in ('_context','sha'):
        fn=vars(tb).get(name)
        if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(tb)
                or fn.__code__!=_code(compile(base_source,fn.__code__.co_filename,'exec',dont_inherit=True,optimize=0),name)):
            raise ValueError('SGLANG_TERMINATION_ANCESTRY_CONTEXT_READER_UNVERIFIED')
        checked.append((fn,fn.__code__))
    context_reader=vars(tb)['_context']
    if any(vars(tb).get(k) is not v for k,v in (('sys',sys),('os',os),('Path',Path),('hashlib',hashlib))):
        raise ValueError('SGLANG_TERMINATION_ANCESTRY_CONTEXT_READER_UNVERIFIED')
    pid=os.getpid();key=os.urandom(32);lock=threading.RLock()
    state={'active':True,'attempted_records':0,'returned_records':0,'last_gap':None,'detail_bound_reached':False}

    def current_state():
        nonlocal pid,key,lock
        if os.getpid()!=pid:
            pid=os.getpid();key=os.urandom(32);lock=threading.RLock()
            state.update(attempted_records=0,returned_records=0,last_gap=None,detail_bound_reached=False)

    def stable():
        return (os.getpid()==pid and vars(cause_module).get('_BASE') is cb
            and vars(termination_module).get('_BASE') is tb and vars(cb).get('_OBSERVER') is co
            and vars(tb).get('_OBSERVER') is to and vars(cause_module).get('_ENTRY') is entry
            and vars(tb).get('_context') is context_reader
            and next((vars(c)['emit'] for c in type(to).__mro__ if 'emit' in vars(c)),None) is original
            and next((vars(c)['emit'] for c in type(co).__mro__ if 'emit' in vars(c)),None) is cause_emit
            and next((vars(c)['wrap'] for c in type(co).__mro__ if 'wrap' in vars(c)),None) is cause_wrap
            and all(vars(tb).get(k) is v for k,v in (('sys',sys),('os',os),('Path',Path),('hashlib',hashlib),('sha',checked[-1][0])))
            and all(fn.__code__ is code for fn,code in checked))

    def emit(self,event,payload):
        result=original(self,event,payload) # preserve return/exception before any sideband work
        if event!='TERM_CALL' or not state['active']:return result
        try:
            current_state()
            if (type(payload) is not dict or set(payload)!=CALL_FIELDS
                    or payload['point']!='Scheduler.release_host_resources'
                    or payload['source_module']!=SCHEDULER
                    or type(payload['phase']) is not str or payload['phase'] not in ('CALL','RETURN','RAISE')
                    or not integer(payload['operation']) or not integer(payload['thread_id'])):return result
            with lock:
                if state['attempted_records']>=MAX_RECORDS:
                    state['detail_bound_reached']=True;state['last_gap']='ancestry_detail_bound_reached';return result
                state['attempted_records']+=1;sequence=state['attempted_records']
            start=time.monotonic_ns();context=entry.get();parent=None;frame_hmac=None;physical=None
            if stable():
                try:physical=context_reader()
                except (OSError,ValueError):pass
            valid=bool(stable() and physical is not None and type(context) is dict and context.get('observer_id')==id(co)
                and context.get('pid')==pid and context.get('thread_id')==threading.get_ident()
                and payload['thread_id']==threading.get_ident() and type(context.get('process')) is dict
                and context['process'].get('source_verified') is True
                and integer(context['process'].get('operation')))
            if valid:
                code=context.get('caller_code');globals_=vars(to).get('_term_globals',{}).get(SCHEDULER)
                trees=vars(to).get('_term_codes',{}).values()
                candidates=[c for tree in trees if type(tree) is types.CodeType for c in tree.co_consts
                    if type(c) is types.CodeType and c.co_name=='run_scheduler_process']
                valid=bool(type(code) is types.CodeType and type(globals_) is dict
                    and len(candidates)==1 and candidates[0]==code
                    and SCHEDULER in vars(to).get('modules',{}) and SCHEDULER in vars(co).get('modules',{}))
                current=sys._getframe(1)
                try:
                    for _ in range(64):
                        if current is None:break
                        # A nearer private process wrapper without its native
                        # body on stack is not an outer same-code invocation.
                        if current.f_code is process_wrapper_code and current.f_globals is vars(cause_module):break
                        if valid and current.f_code is code and current.f_globals is globals_:
                            parent=context['process']['operation']
                            frame_hmac=hmac.new(key,str(pid).encode()+b':'+str(id(current)).encode(),hashlib.sha256).hexdigest();break
                        current=current.f_back
                finally:del current
            packet={'schema':'guard-sglang-termination-ancestry-observation/1','sequence':sequence,'pid':pid,
                'startup_session':sessions[0],'termination_session':sessions[1],
                'thread_id':threading.get_ident(),'termination_payload_sha256':sha(canonical(payload)),
                'context':physical,
                'termination_operation':payload['operation'],'termination_phase':payload['phase'],
                'observed_started_ns':start,'observed_finished_ns':time.monotonic_ns(),
                'source_process_operation':parent,'source_native_frame_hmac_sha256':frame_hmac,
                'actual_same_native_invocation_on_stack_observed':parent is not None,
                'cause_source_sha256':CAUSE_SOURCE,'termination_source_sha256':TERM_SOURCE,
                'actual_error_or_stop_cause_verified':False,'resource_reclamation_verified':False,
                'writer_authenticated':False,'whole_check_verified':False}
            raw=canonical(packet)+b'\n'
            if len(raw)>MAX_BYTES:raise ValueError
            on_record_for_context(physical,raw)
            with lock:state['returned_records']+=1
        except BaseException:
            with lock:state['last_gap']='ancestry_observation_or_export_unconfirmed'
        return result

    bound=types.MethodType(emit,to);vars(to)['emit']=bound
    class Handle:
        def status(self):
            current_state()
            with lock:return {**state,'current_process_generation':os.getpid()==pid,
                'owned_instance_callback_present':vars(to).get('emit') is bound,
                'writer_authenticated':False,'whole_check_verified':False}
        def close(self):
            nonlocal key
            current_state()
            with lock:
                if not state['active']:return self.status()
                state['active']=False
                if vars(to).get('emit') is bound:del vars(to)['emit']
                else:state['last_gap']='foreign_termination_callback_preserved'
                key=None
                return self.status()
    return Handle()
