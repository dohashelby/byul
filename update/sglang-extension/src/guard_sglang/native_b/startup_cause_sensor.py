"""Opt-in source-qualified caught-exception metadata; no injected failures.

Reuses the immutable startup observer. Never retains an exception, frame,
traceback, model result or raw error message in a context or record.
"""
import contextvars
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import stat
import sys
import threading
import types

LEGACY_SHA256='fbca8fbca408f89b7e7c7958c9b30b7b4212fa4a53785d6da1e459232daed982'
UTILITY_SHA256='7da52dcf63e3399c3d04dfe5ca4b99aabac54fa3a034e0a6526252462e75d4ef'
UTILITY_BYTES=21922
PROFILE='sglang-native-startup-cause-candidate/1'
SCHEMA='guard-sglang-startup-cause-events/1'
LEGACY_SOURCE=None
_LEGACY=None
_BASE=None
_INSTALL_PID=None
INSTALL_STATUS={'stage':'not_attempted','installed':False}
_ENTRY=contextvars.ContextVar('guard_sglang_startup_cause_entry',default=None)
DETAIL_LIMIT=16
UTILITY='sglang.utils'
SCHEDULER='sglang.srt.managers.scheduler'
PREFIX=b'Scheduler hit an exception: '


def _read(path,expected,private=False):
    path=Path(path)
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('SGLANG_STARTUP_CAUSE_ASSET_UNVERIFIED')
    stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
    before=path.stat();fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        opened=os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1 or not 0<opened.st_size<=262144
                or private and (opened.st_uid!=os.geteuid() or stat.S_IMODE(opened.st_mode)!=0o600)):
            raise ValueError('SGLANG_STARTUP_CAUSE_ASSET_UNVERIFIED')
        raw=stream.read(262145);after=os.fstat(stream.fileno())
    if (len(raw)!=opened.st_size or len({stamp(v) for v in (before,opened,after,path.stat())})!=1
            or any(p.is_symlink() for p in (path,*path.parents)) or hashlib.sha256(raw).hexdigest()!=expected):
        raise ValueError('SGLANG_STARTUP_CAUSE_ASSET_UNVERIFIED')
    return raw


def legacy_namespace():
    global _LEGACY
    if _LEGACY is not None:return _LEGACY
    raw=LEGACY_SOURCE
    path=Path('/guard-lifecycle/guard_initialization_sensor.py')
    if raw is None:raw=_read(path,LEGACY_SHA256)
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest()!=LEGACY_SHA256:
        raise ValueError('SGLANG_STARTUP_CAUSE_LEGACY_UNVERIFIED')
    module=types.ModuleType('_guard_sglang_startup_cause_legacy');module.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module))
    _LEGACY=module
    return module


def message_fingerprint(key,message):
    if type(key) is not bytes or len(key)!=32 or type(message) is not bytes or not 0<len(message)<=65536+len(PREFIX):
        raise ValueError('SGLANG_STARTUP_CAUSE_MESSAGE_INPUT_INVALID')
    return hmac.new(key,b'engine-error-message\0'+message,hashlib.sha256).hexdigest()


def _record(observer,event,payload):
    try:observer.record(event,payload)
    except Exception:pass


def configure(base,release,helper,key):
    if type(key) is not bytes or len(key)!=32:raise ValueError('SGLANG_STARTUP_CAUSE_KEY_INVALID')
    legacy=legacy_namespace();base=legacy.configure(base,release,helper)
    if UTILITY not in base.SOURCE_SHA:raise ValueError('SGLANG_STARTUP_CAUSE_SOURCES_INCOMPLETE')
    base.FUNCTION_POINTS={**base.FUNCTION_POINTS,UTILITY:('get_exception_traceback',)}
    base.PROFILE=PROFILE;base.SCHEMA=SCHEMA;base.__file__=__file__
    key_sha256=hashlib.sha256(json.dumps({'schema':'guard-sglang-startup-cause-key/1','key_hex':key.hex()},
        sort_keys=True,separators=(',',':')).encode()).hexdigest()
    parent=base.Observer
    class Observer(parent):
        def emit(self,event,payload):
            context=_ENTRY.get()
            if (event=='SG_INIT_PROCESS' and type(context) is dict and context['observer_id']==id(self)
                    and context['pid']==os.getpid() and context['thread_id']==threading.get_ident()):
                context['process']=dict(payload)
            return super().emit(event,payload)

        def wrap(self,module_name,point,original):
            if module_name==UTILITY and point=='utils.get_exception_traceback':
                if not inspect.isfunction(original) or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original):
                    raise ValueError('SGLANG_STARTUP_CAUSE_FORMATTER_UNSUPPORTED')
                @functools.wraps(original)
                def formatter(*args,**kwargs):
                    context=_ENTRY.get();metadata=None
                    try:
                        # Read only the caller's immutable code, never locals.
                        caller=sys._getframe(1).f_code
                        process=context.get('process') if type(context) is dict else None
                        if (type(context) is dict and context['observer_id']==id(self) and context['pid']==os.getpid()
                                and context['thread_id']==threading.get_ident() and caller is context['caller_code']
                                and process is not None and process['source_verified'] is True
                                and UTILITY in self.modules):
                            context['total']=min(2**62-1,context['total']+1)
                            if len(context['operations'])<DETAIL_LIMIT:
                                operation=self.serial();context['operations'].append(operation)
                                error=sys.exception()
                                metadata={'point':point,'source_module':UTILITY,'source_verified':True,
                                    'source_sha256':base.SOURCE_SHA[UTILITY],'operation':operation,
                                    'process_operation':process['operation'],'thread_id':context['thread_id'],
                                    'cause_key_sha256':key_sha256,
                                    'caller_source_verified':True,'exception_present':error is not None,
                                    'exception_object_hmac_sha256':hmac.new(self._owner_key,
                                        f'{os.getpid()}:{id(error)}'.encode(),hashlib.sha256).hexdigest() if error is not None else None}
                                del error
                                _record(self,'SG_INIT_CAUSE',{**metadata,'phase':'CALL','formatter_result_available':False,
                                    'formatter_result_bytes':None,'formatted_message_hmac_sha256':None})
                    except Exception:metadata=None
                    try:
                        result=original(*args,**kwargs)
                    except BaseException:
                        if metadata is not None:_record(self,'SG_INIT_CAUSE',{**metadata,'phase':'RAISE',
                            'formatter_result_available':False,'formatter_result_bytes':None,'formatted_message_hmac_sha256':None})
                        raise
                    if metadata is not None:
                        size=fingerprint=None
                        try:
                            if type(result) is str and 0<len(result)<=65536:
                                encoded=result.encode('utf-8')
                                if len(encoded)<=65536:
                                    size=len(encoded);fingerprint=message_fingerprint(key,PREFIX+encoded)
                        except Exception:pass
                        _record(self,'SG_INIT_CAUSE',{**metadata,'phase':'RETURN','formatter_result_available':fingerprint is not None,
                            'formatter_result_bytes':size,'formatted_message_hmac_sha256':fingerprint})
                    return result
                return formatter
            wrapped=super().wrap(module_name,point,original)
            if module_name!=SCHEDULER or point!='scheduler.run_scheduler_process':return wrapped
            @functools.wraps(original)
            def process(*args,**kwargs):
                context={'observer_id':id(self),'pid':os.getpid(),'thread_id':threading.get_ident(),
                    'caller_code':original.__code__,'process':None,'total':0,'operations':[]}
                token=_ENTRY.set(context);phase='RAISE'
                try:
                    result=wrapped(*args,**kwargs);phase='RETURN';return result
                finally:
                    try:
                        value=context['process']
                        if value is not None:
                            _record(self,'SG_INIT_PROCESS_END',{'process_operation':value['operation'],
                                'source_module':SCHEDULER,'source_verified':value['source_verified'],'phase':phase,
                                'cause_calls':context['total'],'detail_calls':len(context['operations']),
                                'omitted_calls':max(0,context['total']-len(context['operations'])),
                                'cause_operations':list(context['operations']),'counter_saturated':context['total']==2**62-1,
                                'normal_exit_verified':False,'process_termination_verified':False,'cleanup_verified':False})
                    finally:_ENTRY.reset(token)
            return process
    base.Observer=Observer
    return base


def install(*,expected_key_sha256,allow_sealed=False):
    global _BASE,_INSTALL_PID,INSTALL_STATUS
    INSTALL_STATUS={'stage':'install_preflight','installed':False}
    if _BASE is not None:
        INSTALL_STATUS['stage']='already_initialized' if _INSTALL_PID==os.getpid() else 'inherited_state_unverified'
        return False
    if type(allow_sealed) is not bool:return False
    INSTALL_STATUS['stage']='preengine_source'
    if any(name=='sglang.utils' or name=='sglang.srt' or name.startswith('sglang.srt.') or name=='sglang.launch_server'
            for name in tuple(sys.modules)):return False
    try:
        INSTALL_STATUS['stage']='legacy_source'
        legacy=legacy_namespace();root=Path('/guard-lifecycle')
        INSTALL_STATUS['stage']='helper_source'
        raw=_read(root/'guard_request_identity_sensor.py',legacy.HELPER_SHA256)
        helper=types.ModuleType('_guard_sglang_startup_cause_helper');helper.__file__=str(root/'guard_request_identity_sensor.py')
        exec(compile(raw,helper.__file__,'exec',dont_inherit=True,optimize=0),vars(helper))
        INSTALL_STATUS['stage']='private_key'
        private=json.loads(_read(root/'startup-cause-key.json',expected_key_sha256,private=True))
        if (type(private) is not dict or set(private)!={'schema','key_hex'} or private['schema']!='guard-sglang-startup-cause-key/1'
                or type(private['key_hex']) is not str or len(private['key_hex'])!=64):return False
        key=bytes.fromhex(private['key_hex'])
        if len(key)!=32 or key.hex()!=private['key_hex']:return False
        INSTALL_STATUS['stage']='release_catalog'
        catalog=json.loads(helper._dependency(root/'sglang_serving_sources.json',legacy.CATALOG_SHA256))
        INSTALL_STATUS['stage']='installed_distribution'
        version=importlib.metadata.version('sglang');releases=[r for r in catalog['releases'] if r['version']==version]
        if len(releases)!=1:return False
        INSTALL_STATUS['stage']='source_profile'
        release=releases[0];release['sources']['sglang/utils.py']={'size':UTILITY_BYTES,'sha256':UTILITY_SHA256}
        release['groups']['initialization'].append('sglang/utils.py')
        INSTALL_STATUS['stage']='base_source'
        raw=helper._dependency(root/'guard_lifecycle_base.py',legacy.BASE_SHA256)
        base=types.ModuleType('_guard_sglang_startup_cause_base8');base.__file__=str(root/'guard_lifecycle_base.py')
        exec(compile(raw,base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
        INSTALL_STATUS['stage']='configure'
        base=configure(base,release,helper,key)
        if allow_sealed:
            INSTALL_STATUS['stage']='sealed_source'
            raw=helper._dependency(root/'guard_sealed_session.py',legacy.SEALED_HELPER_SHA256)
            sealed=types.ModuleType('_guard_sglang_startup_cause_sealed')
            exec(compile(raw,str(root/'guard_sealed_session.py'),'exec',dont_inherit=True,optimize=0),vars(sealed))
            INSTALL_STATUS['stage']='observer_install'
            installed=sealed.install_observer(base,legacy.SETTINGS)
        else:
            INSTALL_STATUS['stage']='observer_install'
            installed=base.install(legacy.SETTINGS,open_sink=True)
        if installed:
            _BASE=base;_INSTALL_PID=os.getpid();INSTALL_STATUS={'stage':'installed','installed':True};return True
    except Exception:pass
    return False
