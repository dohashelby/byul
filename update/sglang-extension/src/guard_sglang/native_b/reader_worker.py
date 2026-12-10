"""Opt-in header controls from the EXISTING post-load private sink callback.

Standalone stdlib worker asset. No engine/native import, new hook, monitor,
signal, GPU query or collector thread. The original sink is always called
first; its exact return/exception stays unchanged. The independent header
trial has its own private raw sink and never enters normal reader accounting.
An export still needs the controller's original source/worker-operation join.
"""
import hashlib
import json
import os
import sys
import threading
import time
import types

READER_SOURCE='36572218870ea26a718cd5211a1e2552a34b187f1da04b2a0990980523c18f0d'
SENSOR_SOURCE='c1ba1192c943ebdf9aa6af20b7c9a3acfe1c3a36f3c950d3a2c9b918b5db7004'
BASE_SOURCE='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
MODEL_RUNNER='sglang.srt.model_executor.model_runner'


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def hash_value(value):return type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value)
def integer(value):return type(value) is int and 0<=value<2**63


def _functions(module,expected,names,read_source,code_digest):
    if type(module) is not types.ModuleType or type(vars(module).get('__file__')) is not str:
        raise ValueError('SGLANG_READER_WORKER_MODULE_UNVERIFIED')
    filename=vars(module)['__file__'];raw=read_source(filename,expected)
    if type(raw) is not bytes or sha(raw)!=expected:raise ValueError('SGLANG_READER_WORKER_SOURCE_UNVERIFIED')
    code=compile(raw,filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    definitions={c.co_name:c for c in code.co_consts if type(c) is types.CodeType};functions=[]
    for name in names:
        fn=vars(module).get(name);reference=definitions.get(name)
        if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(module) or reference is None
                or code_digest(fn.__code__)!=code_digest(reference)):
            raise ValueError('SGLANG_READER_WORKER_BODY_UNVERIFIED')
        functions.append((module,name,fn,fn.__code__))
    return functions


def _context_function(fn,read_source,code_digest):
    if (type(fn) is not types.FunctionType or fn.__name__!='_context' or fn.__globals__.get('_context') is not fn
            or type(code_digest) is not types.FunctionType or code_digest.__globals__ is not fn.__globals__
            or fn.__globals__.get('code_digest') is not code_digest):
        raise ValueError('SGLANG_READER_WORKER_CONTEXT_READER_UNVERIFIED')
    raw=read_source(fn.__code__.co_filename,BASE_SOURCE)
    if type(raw) is not bytes or sha(raw)!=BASE_SOURCE:raise ValueError('SGLANG_READER_WORKER_CONTEXT_SOURCE_UNVERIFIED')
    root=compile(raw,fn.__code__.co_filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    definitions={c.co_name:c for c in root.co_consts if type(c) is types.CodeType}
    # Authenticate the digest function BEFORE calling it to check any other
    # module. This structural code comparison needs no caller hash callback.
    if (definitions.get('_context')!=fn.__code__ or definitions.get('code_digest')!=code_digest.__code__):
        raise ValueError('SGLANG_READER_WORKER_CONTEXT_BODY_UNVERIFIED')
    return fn,fn.__code__,fn.__globals__,code_digest,code_digest.__code__


def create_worker_header_sink(config,*,dependency_config_sha256,expected_model_source_sha256,
        reader_module,sensor_module,context_reader,read_source,code_digest,dependency_sink,header_sink):
    """Pass this callable as the existing worker_dependency_sink, explicitly.

    Main provides the current fixed modules/helper and protected sinks. This
    factory supplies no authority, root mount, identity or live transport.
    Its status must be retained when source/actor failure suppresses a trial;
    no missing trial packet is fabricated to make replay accept it.
    """
    if (not hash_value(dependency_config_sha256) or not hash_value(expected_model_source_sha256)
            or not all(callable(x) for x in (read_source,code_digest,dependency_sink,header_sink))):
        raise ValueError('SGLANG_READER_WORKER_INPUT_UNVERIFIED')
    context_function=_context_function(context_reader,read_source,code_digest)
    functions=_functions(reader_module,READER_SOURCE,('_hash','_sha','_stamp','_canonical','validate_input',
        'approved_policy_reader','harmless_cases','prepare_trial_input','_checked_extension','_file_identity',
        '_current_context','run_header_trials'),read_source,code_digest)
    functions+=_functions(sensor_module,SENSOR_SOURCE,('sglang_reuse_b_load_body_receipt',),read_source,code_digest)
    reader_module.validate_input(config);frozen=json.loads(canonical(config))
    pid=os.getpid();lock=threading.Lock()
    status={'attempted':False,'header_called':False,'header_exported':False,'stage':'not_called','gap':None}
    def current_functions():
        return (all(vars(m).get(n) is f and f.__code__ is c and f.__globals__ is vars(m) for m,n,f,c in functions)
            and context_reader is context_function[0] and context_reader.__code__ is context_function[1]
            and context_reader.__globals__ is context_function[2]
            and context_reader.__globals__.get('_context') is context_reader
            and code_digest is context_function[3] and code_digest.__code__ is context_function[4]
            and context_reader.__globals__.get('code_digest') is code_digest)
    def unique(pairs):
        value=dict(pairs)
        if len(value)!=len(pairs):raise ValueError('SGLANG_READER_WORKER_DUPLICATE_JSON')
        return value
    def sink(original):
        # The existing dependency writer's original bytes, exception object
        # and return value are never replaced by this optional observation.
        returned=dependency_sink(original)
        if type(original) is not bytes:
            status['gap']='original_dependency_export_type_unverified';return returned
        if returned is not None and (type(returned) is not int or returned!=len(original)):
            status['gap']='original_dependency_sink_return_unconfirmed';return returned
        with lock:
            if os.getpid()!=pid:status['gap']='inherited_header_sink_inactive';return returned
            if status['attempted']:return returned
            status['attempted']=True
        try:
            status['stage']='source_callbacks'
            if not current_functions():raise ValueError('source_callback_changed')
            status['stage']='dependency_export'
            if type(original) is not bytes or not 0<len(original)<=1048576:raise ValueError('dependency_export_unverified')
            value=json.loads(original,object_pairs_hook=unique)
            if (type(value) is not dict or set(value)!={'schema','input_sha256','collector_thread_id','trigger','packet'}
                    or value['schema']!='guard-sglang-worker-dependency-export/1'
                    or canonical(value)+b'\n'!=original or value['input_sha256']!=dependency_config_sha256
                    or type(value['collector_thread_id']) is not int
                    or value['collector_thread_id']!=threading.get_ident() or type(value['packet']) is not dict):
                raise ValueError('dependency_export_unverified')
            status['stage']='body_and_actor'
            trigger=value['trigger'];packet=value['packet'];current=context_reader()
            if (type(trigger) is not dict or set(trigger)!={'point','source_module','operation','source_sha256',
                    'body_code_sha256','source_context','python_load_body_boundary'}
                    or trigger['point']!='ModelRunner.load_model' or trigger['source_module']!=MODEL_RUNNER
                    or not integer(trigger['operation']) or trigger['operation']==0
                    or trigger['source_sha256']!=expected_model_source_sha256
                    or trigger['source_context']!=current or packet.get('context_before')!=current
                    or packet.get('context_after')!=current or packet.get('module_table_scope')!='current_worker_sys_modules'
                    or not integer(packet.get('started_ns')) or not integer(packet.get('finished_ns'))
                    or not packet['started_ns']<=packet['finished_ns']<=time.monotonic_ns()):
                raise ValueError('body_trigger_or_current_actor_unverified')
            boundary=sensor_module.sglang_reuse_b_load_body_receipt(trigger['python_load_body_boundary'],
                expected_model_source_sha256,trigger['body_code_sha256'],pid,
                thread_id=threading.get_ident(),finished_ns=packet['started_ns'])
            if boundary is None or boundary['python_body_return_observed'] is not True:
                raise ValueError('positive_python_body_return_unverified')
            started=time.monotonic_ns()
            status['stage']='header_trial'
            native=sys.modules.get(reader_module.MODULE);package=sys.modules.get('safetensors')
            version=vars(package).get('__version__') if type(package) is types.ModuleType else None
            status['header_called']=True
            trial=reader_module.run_header_trials(frozen,native,actual_package_version=version,context_reader=context_reader)
            finished=time.monotonic_ns()
            status['stage']='final_source_actor'
            if not current_functions() or context_reader()!=current:raise ValueError('final_source_or_actor_unverified')
            export={'schema':'guard-sglang-worker-reader-header-export/1','header_config_sha256':sha(canonical(frozen)),
                'dependency_export_sha256':sha(original),'dependency_config_sha256':dependency_config_sha256,
                'reader_source_sha256':READER_SOURCE,'sensor_source_sha256':SENSOR_SOURCE,'context_source_sha256':BASE_SOURCE,
                'started_ns':started,'finished_ns':finished,'body_trigger':trigger,'source_context':current,'packet':trial,
                'same_sealed_worker_operation_verified':False,'producer_authenticated':False,'whole_check_verified':False}
            raw=canonical(export)+b'\n'
            if len(raw)>65536:raise ValueError('header_export_bound_reached')
            status['stage']='header_export'
            result=header_sink(raw)
            if result is not None and (type(result) is not int or result!=len(raw)):raise ValueError('header_sink_return_unconfirmed')
            status['header_exported']=True
            status['stage']='exported'
        except Exception:
            # Preserve only a closed stage, not arbitrary exception text. Main
            # retains this status beside original sink receipts; no retries.
            status['gap']='header_trial_or_private_export_unconfirmed'
        return returned
    sink.reader_trial_status=status
    return sink
