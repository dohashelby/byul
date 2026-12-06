"""Opt-in SGLang-only passive filter, with source/caller/key/actor gates.

Observes actual source-logger filter visits, never formats or saves the message,
exception or frame. Preserves existing levels/filters/factories, never patches logging,
install a profile hook, import an engine, send control or query a device.
Main owns the pinned callbacks, private durable sink and same-trial bootstrap.
"""
import hashlib
import hmac
import contextvars
import json
import logging
import os
import re
import sys
import threading
import time
import types

MODULE='sglang.srt.managers.scheduler'
POINT='run_scheduler_process'
PREFIX=b'Scheduler hit an exception: '
SOURCES={
    '0.5.22':('ab23556739fc4a1a089da5d33f8cb925c14b7c68ae564294b5ed13d96b427c36',271239,6138),
    '0.5.23':('cb8f6de62ad1e200df34114cbcffec747e16d667eddbc719ccb9052723e8b4e5',282156,6372)}
MAX_DETAILS=16
CAUSE_SOURCE_SHA256='60fc006fa2bf15305b9d01eb5af1fb14256c7c929e2e97bb6b0d3709b82c81d7'
CAUSE_SOURCE_BYTES=12739
SCOPE=('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def context(value):
    fields={'pid','start_ticks','uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'}
    return (type(value) is dict and set(value)==fields
        and all(type(value[k]) is int and (0 if k=='uid' else 1)<=value[k]<2**63
            for k in ('pid','start_ticks','uid','pid_namespace','time_namespace'))
        and all(digest(value[k]) for k in ('boot_sha256','time_offsets_sha256')))


def validate_input(config):
    keys={'schema',*SCOPE,'session','expected_context','key_file_sha256','logging_source_sha256','logging_source_bytes'}
    if (type(config) is not dict or set(config)!=keys or config['schema']!='guard-sglang-worker-error-log-input/1'
            or type(config['version']) is not str or config['version'] not in SOURCES
            or any(not digest(config[k]) for k in (*SCOPE[1:],'key_file_sha256','logging_source_sha256'))
            or type(config['session']) is not str or re.fullmatch('[0-9a-f]{32}',config['session']) is None
            or not context(config['expected_context']) or type(config['logging_source_bytes']) is not int
            or not 1<=config['logging_source_bytes']<=262144):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_INPUT_UNVERIFIED')


def _read(read_file,path,size,expected):
    try:raw,proof=read_file(path,[size],limit=size)
    except Exception:raise ValueError('SGLANG_WORKER_ERROR_LOG_SOURCE_UNVERIFIED') from None
    if (type(raw) is not bytes or len(raw)!=size or sha(raw)!=expected or type(proof) is not dict
            or proof.get('sha256')!=expected or proof.get('bytes')!=size or proof.get('group_or_other_writable') is not False):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_SOURCE_UNVERIFIED')
    return raw


def _code(parent,name):
    found=[c for c in parent.co_consts if type(c) is types.CodeType and c.co_name==name]
    if len(found)!=1:raise ValueError('SGLANG_WORKER_ERROR_LOG_CODE_UNVERIFIED')
    return found[0]


def validate_template(template):
    fields={'schema',*SCOPE,'session','key_file_sha256'}
    if (type(template) is not dict or set(template)!=fields or template['schema']!='guard-sglang-worker-error-log-template/1'
            or type(template['version']) is not str or template['version'] not in SOURCES
            or any(not digest(template[k]) for k in (*SCOPE[1:],'key_file_sha256'))
            or type(template['session']) is not str or re.fullmatch('[0-9a-f]{32}',template['session']) is None):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_TEMPLATE_UNVERIFIED')


def resolve_current_worker_input(template,*,read_file,context_reader):
    """Resolve actual child/context/installed stdlib bytes, no parent fallback.

    The stdlib digest is an observed code pin, not organizational approval.
    Main separately binds the selected image/installed recipe/PLAN authority.
    """
    validate_template(template);template=json.loads(canonical(template))
    if not all(callable(fn) for fn in (read_file,context_reader)):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_TEMPLATE_UNVERIFIED')
    expected=context_reader()
    if not context(expected) or expected['pid']!=os.getpid():
        raise ValueError('SGLANG_WORKER_ERROR_LOG_CURRENT_WORKER_UNVERIFIED')
    expected=dict(expected)
    path=vars(logging).get('__file__')
    if type(path) is not str:raise ValueError('SGLANG_WORKER_ERROR_LOG_STDLIB_UNVERIFIED')
    # The existing fixed reader verifies nofollow/stability and write modes.
    try:size=os.stat(path,follow_symlinks=False).st_size
    except OSError:raise ValueError('SGLANG_WORKER_ERROR_LOG_STDLIB_UNVERIFIED') from None
    if type(size) is not int or not 1<=size<=262144:raise ValueError('SGLANG_WORKER_ERROR_LOG_STDLIB_UNVERIFIED')
    try:raw,proof=read_file(path,[size],limit=size)
    except Exception:raise ValueError('SGLANG_WORKER_ERROR_LOG_STDLIB_UNVERIFIED') from None
    if (type(raw) is not bytes or len(raw)!=size or type(proof) is not dict or proof.get('bytes')!=size
            or proof.get('sha256')!=sha(raw) or proof.get('group_or_other_writable') is not False):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_STDLIB_UNVERIFIED')
    config={**template,'schema':'guard-sglang-worker-error-log-input/1','expected_context':dict(expected),
        'logging_source_bytes':size,'logging_source_sha256':sha(raw)}
    validate_input(config)
    current=context_reader()
    if not context(current) or current!=expected:raise ValueError('SGLANG_WORKER_ERROR_LOG_CURRENT_WORKER_UNVERIFIED')
    return config


def install(config,native_module,*,key,read_file,code_digest,context_reader,on_record,cause_sensor_module=None,cause_observer=None):
    """Trusted pinned Main callbacks only; not an arbitrary user/plugin API.

    Each child must install a fresh observer using its own current context.
    An inherited filter is inactive. A callback return is not a durable write.
    Only this filter is removed by close; foreign callbacks are preserved.
    """
    validate_input(config);config=json.loads(canonical(config))
    if (not all(callable(v) for v in (read_file,code_digest,context_reader,on_record)) or type(key) is not bytes or len(key)!=32
            or sha(canonical({'schema':'guard-sglang-startup-cause-key/1','key_hex':key.hex()}))!=config['key_file_sha256']
            or type(native_module) is not types.ModuleType or type(vars(native_module).get('__name__')) is not str
            or vars(native_module)['__name__']!=MODULE
            or sys.modules.get(MODULE) is not native_module):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_INSTALL_UNVERIFIED')
    values=vars(native_module);path=values.get('__file__');logger=values.get('logger')
    if (type(path) is not str or type(logger) is not logging.Logger or type(logging.Logger) is not type
            or logging.Logger.__getattribute__ is not object.__getattribute__):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_LOGGER_UNVERIFIED')
    logger_type=type(logger)
    logger_descriptor=next((vars(cls).get('__dict__') for cls in logger_type.__mro__
        if type(vars(cls).get('__dict__')) is types.GetSetDescriptorType),None)
    logger_fields=logger_descriptor.__get__(logger,logger_type) if logger_descriptor is not None else None
    if (type(logger_fields) is not dict or type(logger_fields.get('filters')) is not list
            or type(logger_fields.get('name')) is not str or logger_fields['name']!=MODULE):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_LOGGER_UNVERIFIED')
    logger_getattribute=logger_type.__getattribute__
    original_filters=logger_fields['filters']
    source,size,line=SOURCES[config['version']]
    vendor=_read(read_file,path,size,source)
    vendor_code=_code(compile(vendor,path,'exec',dont_inherit=True,optimize=sys.flags.optimize),POINT)
    expected_code=code_digest(vendor_code)
    if not digest(expected_code):raise ValueError('SGLANG_WORKER_ERROR_LOG_CODE_UNVERIFIED')
    stdpath=vars(logging).get('__file__')
    if type(stdpath) is not str:raise ValueError('SGLANG_WORKER_ERROR_LOG_STDLIB_UNVERIFIED')
    stdraw=_read(read_file,stdpath,config['logging_source_bytes'],config['logging_source_sha256'])
    stdcode=compile(stdraw,stdpath,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    checked=[];globals_checked=[]
    for name in ('getLogRecordFactory','_acquireLock','_releaseLock'):
        fn=vars(logging).get(name)
        if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(logging)
                or code_digest(fn.__code__)!=code_digest(_code(stdcode,name))):
            raise ValueError('SGLANG_WORKER_ERROR_LOG_EXISTING_CALLBACK_UNVERIFIED')
        globals_checked.append((name,fn,fn.__code__))
    for cls,names in ((logging.Logger,('error','_log','makeRecord','handle','callHandlers','isEnabledFor','getEffectiveLevel','findCaller')),
            (logging.Filterer,('addFilter','removeFilter','filter'))):
        cls_code=_code(stdcode,cls.__name__)
        for name in names:
            fn=vars(cls).get(name)
            if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(logging)
                    or code_digest(fn.__code__)!=code_digest(_code(cls_code,name))):
                raise ValueError('SGLANG_WORKER_ERROR_LOG_EXISTING_CALLBACK_UNVERIFIED')
            checked.append((cls,name,fn,fn.__code__))
    if any(name in logger_fields for name in ('error','_log','makeRecord','handle','callHandlers','addFilter','removeFilter','filter')):
        raise ValueError('SGLANG_WORKER_ERROR_LOG_EXISTING_CALLBACK_UNVERIFIED')
    record_class=logging.LogRecord
    descriptor=vars(record_class).get('__dict__')
    if type(descriptor) is not types.GetSetDescriptorType or logging.getLogRecordFactory() is not record_class:
        raise ValueError('SGLANG_WORKER_ERROR_LOG_RECORD_FACTORY_UNVERIFIED')
    expected=dict(config['expected_context']);install_pid=os.getpid()
    current=context_reader()
    if expected['pid']!=install_pid or not context(current) or current!=expected:
        raise ValueError('SGLANG_WORKER_ERROR_LOG_CURRENT_WORKER_UNVERIFIED')
    cause_values=cause_variable=None;cause_observer_id=None;cause_methods=[];cause_type=None
    if cause_sensor_module is not None or cause_observer is not None:
        if type(cause_sensor_module) is not types.ModuleType or cause_observer is None:
            raise ValueError('SGLANG_WORKER_ERROR_LOG_CAUSE_OBSERVER_UNVERIFIED')
        cause_values=vars(cause_sensor_module);cause_path=cause_values.get('__file__');configure=cause_values.get('configure')
        if type(cause_path) is not str or type(cause_values.get('_ENTRY')) is not contextvars.ContextVar:
            raise ValueError('SGLANG_WORKER_ERROR_LOG_CAUSE_OBSERVER_UNVERIFIED')
        raw=_read(read_file,cause_path,CAUSE_SOURCE_BYTES,CAUSE_SOURCE_SHA256)
        if type(configure) is not types.FunctionType or configure.__globals__ is not cause_values:
            raise ValueError('SGLANG_WORKER_ERROR_LOG_CAUSE_OBSERVER_UNVERIFIED')
        configure_code=_code(compile(raw,configure.__code__.co_filename,'exec',dont_inherit=True,optimize=0),'configure')
        owner_code=_code(configure_code,'Observer');cause_type=type(cause_observer)
        if code_digest(configure.__code__)!=code_digest(configure_code) or type(cause_type) is not type:
            raise ValueError('SGLANG_WORKER_ERROR_LOG_CAUSE_OBSERVER_UNVERIFIED')
        for name in ('emit','wrap'):
            fn=next((vars(cls)[name] for cls in cause_type.__mro__ if name in vars(cls)),None)
            if (type(fn) is not types.FunctionType or fn.__globals__ is not cause_values
                    or code_digest(fn.__code__)!=code_digest(_code(owner_code,name))):
                raise ValueError('SGLANG_WORKER_ERROR_LOG_CAUSE_OBSERVER_UNVERIFIED')
            cause_methods.append((name,fn,fn.__code__))
        cause_variable=cause_values['_ENTRY'];cause_observer_id=id(cause_observer)
    state={'matching_source_record_count':0,'export_callback_return_count':0,'detail_omitted_count':0,'last_gap':None,'closed':False}
    lock=threading.Lock()

    def callbacks_unchanged():
        return (logger_descriptor.__get__(logger,logger_type) is logger_fields
            and logger_fields.get('filters') is original_filters and 'filters' not in vars(logger_type)
            and not any(name in logger_fields for name in ('error','_log','makeRecord','handle','callHandlers','addFilter','removeFilter','filter'))
            and logger_type.__getattribute__ is logger_getattribute
            and all(vars(logging).get(name) is fn and fn.__code__ is code for name,fn,code in globals_checked)
            and all(vars(cls).get(name) is fn and fn.__code__ is code for cls,name,fn,code in checked))

    def registered(handler):
        if (logger_descriptor.__get__(logger,logger_type) is not logger_fields
                or logger_fields.get('filters') is not original_filters or 'filters' in vars(logger_type)
                or logger_type.__getattribute__ is not logger_getattribute):return None
        return any(item is handler for item in original_filters)

    def caller():
        frame=sys._getframe(1);matches=[]
        try:
            for _ in range(48):
                if frame is None:break
                if (frame.f_globals is values and frame.f_code.co_name==POINT and frame.f_lineno==line
                        and code_digest(frame.f_code)==expected_code):matches.append(frame.f_code)
                frame=frame.f_back
        finally:del frame
        return matches[0] if len(matches)==1 else None

    def cause_reference(caller_code):
        if cause_variable is None or cause_values.get('_ENTRY') is not cause_variable:return None
        if any(next((vars(cls)[name] for cls in cause_type.__mro__ if name in vars(cls)),None) is not fn or fn.__code__ is not code
                for name,fn,code in cause_methods):return None
        active=cause_variable.get(None)
        if type(active) is not dict:return None
        process=active.get('process');operations=active.get('operations');total=active.get('total')
        if (any(type(active.get(k)) is not int for k in ('observer_id','pid','thread_id'))
                or active['observer_id']!=cause_observer_id or active['pid']!=os.getpid()
                or active['thread_id']!=threading.get_ident() or active.get('caller_code') is not caller_code
                or type(process) is not dict or process.get('source_verified') is not True
                or type(process.get('source_module')) is not str or process['source_module']!=MODULE
                or type(process.get('point')) is not str or process['point']!='scheduler.run_scheduler_process'
                or type(process.get('operation')) is not int or not 0<process['operation']<2**63
                or type(operations) is not list or type(total) is not int or not 1<=total==len(operations)<=16
                or any(type(op) is not int or not 0<op<2**63 for op in operations)):
            return None
        return process['operation'],operations[-1]

    class Observer:
        def _observe(self,record):
            # Logging must keep its original return/exception/control behavior.
            # Never retain an observation exception or invoke record formatting.
            try:
                if state['closed'] or os.getpid()!=install_pid:return
                if type(record) is not record_class:return
                data=descriptor.__get__(record,record_class)
                if type(data) is not dict:return
                message=data.get('msg');args=data.get('args')
                if (type(message) is not str or args is not None and (type(args) is not tuple or len(args)!=0)
                        or data.get('exc_info') is not None):return
                if (any(type(data.get(k)) is not str for k in ('name','funcName','pathname'))
                        or data['name']!=MODULE or data['funcName']!=POINT or type(data.get('lineno')) is not int
                        or data['lineno']!=line or data.get('pathname')!=path or type(data.get('levelno')) is not int
                        or data['levelno']!=logging.ERROR):return
                encoded=message.encode('utf-8')
                if not encoded.startswith(PREFIX) or not len(PREFIX)<len(encoded)<=65536+len(PREFIX):return
                caller_code=caller()
                if caller_code is None:return
                with lock:
                    state['matching_source_record_count']+=1;serial=state['matching_source_record_count']
                    if serial>MAX_DETAILS:
                        state['detail_omitted_count']+=1;state['last_gap']='detail_bound_reached';return
                started=time.monotonic_ns()
                if (vars(native_module).get('logger') is not logger or logging.getLogRecordFactory() is not record_class
                        or not callbacks_unchanged()):
                    state['last_gap']='logger_or_callback_changed';return
                before=context_reader()
                _read(read_file,path,size,source);_read(read_file,stdpath,config['logging_source_bytes'],config['logging_source_sha256'])
                after=context_reader()
                if not context(before) or not context(after) or before!=expected or after!=expected:
                    state['last_gap']='current_worker_changed';return
                reference=cause_reference(caller_code)
                packet={'schema':'guard-sglang-worker-error-log-observation/1',**{k:config[k] for k in SCOPE},
                    'session':config['session'],'input_sha256':sha(canonical(config)),'sequence':serial,'context':dict(expected),
                    'thread_id':threading.get_ident(),'observed_started_ns':started,'observed_finished_ns':time.monotonic_ns(),
                    'native_source_sha256':source,'native_function_code_sha256':expected_code,'statement_line':line,
                    'key_file_sha256':config['key_file_sha256'],'message_hmac_sha256':hmac.new(key,b'engine-error-message\0'+encoded,hashlib.sha256).hexdigest(),
                    'active_cause_context_verified':reference is not None,
                    'source_process_operation':reference[0] if reference is not None else None,
                    'source_cause_operation':reference[1] if reference is not None else None,
                    'source_logger_filter_observed':True,'original_primary_log_sink_write_verified':False,
                    'durable_observation_write_verified':False,'exit_cause_verified':False,'cleanup_verified':False,'whole_scope_complete':False}
                on_record(packet)
                with lock:state['export_callback_return_count']+=1
            except BaseException:
                state['last_gap']='observation_or_export_unavailable'

        def filter(self,record):
            # Always accept the original record, including observer failures.
            # No handler is added: lastResort and existing sink routing retain
            # their original behavior. Never replace a LogRecord or format it.
            try:self._observe(record)
            except BaseException:state['last_gap']='observation_or_export_unavailable'
            return True

        def status(self):
            with lock:return {**state,'current_install_process':os.getpid()==install_pid,
                'own_filter_still_registered':registered(self),
                'source_or_sink_authenticated':False,'whole_scope_complete':False}

        def close(self):
            # Do not restore/replace another filter or the logging factory.
            nonlocal key
            state['closed']=True
            key=None
            if registered(self) is None:state['last_gap']='filter_registry_changed';return
            for index,item in enumerate(original_filters):
                if item is self:
                    del original_filters[index];break

    handler=Observer()
    if not callbacks_unchanged():raise ValueError('SGLANG_WORKER_ERROR_LOG_CALLBACK_CHANGED_DURING_INSTALL')
    # Identity-only append/removal does not call an unknown existing filter's
    # __eq__. The standard add/remove/filter methods were source checked; no
    # registry/list/callback is replaced. Other filters keep identity/order.
    original_filters.append(handler)
    return handler
