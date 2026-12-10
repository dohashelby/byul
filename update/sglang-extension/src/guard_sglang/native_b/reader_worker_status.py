"""Bounded closed status export around the unchanged optional worker sink.

Main supplies its existing protected status writer. This adds no store,
hook, monitor, thread, native call, retry or replacement primary callback.
Status callback return alone is not durable storage or producer authority.
"""
import hashlib,json,os,sys,threading,time,types

WORKER_SOURCE='9bd7e0a71b32db914e6f7516c0064f24537b94e0243234d338537b25e98dab96'
MAX_RECORDS=16
STAGES=('not_called','source_callbacks','dependency_export','body_and_actor','header_trial',
        'final_source_actor','header_export','exported')
GAPS=(None,'original_dependency_export_type_unverified','original_dependency_sink_return_unconfirmed',
      'inherited_header_sink_inactive','header_trial_or_private_export_unconfirmed')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def validate_status(value):
    if (type(value) is not dict or set(value)!={'attempted','header_called','header_exported','stage','gap'}
            or any(type(value[k]) is not bool for k in ('attempted','header_called','header_exported'))
            or type(value['stage']) is not str or value['stage'] not in STAGES
            or value['gap'] not in GAPS or value['gap'] is not None and type(value['gap']) is not str
            or value['header_exported'] and not value['header_called']
            or value['header_called'] and not value['attempted']
            or value['stage']=='exported' and not value['header_exported']):
        raise ValueError('SGLANG_READER_WORKER_STATUS_UNVERIFIED')


def _worker(module,read_source):
    if type(module) is not types.ModuleType or type(vars(module).get('__file__')) is not str or not callable(read_source):
        raise ValueError('SGLANG_READER_WORKER_STATUS_SOURCE_UNVERIFIED')
    source=read_source(module.__file__,WORKER_SOURCE)
    if type(source) is not bytes or sha(source)!=WORKER_SOURCE:raise ValueError('SGLANG_READER_WORKER_STATUS_SOURCE_UNVERIFIED')
    names=('_functions','_context_function','hash_value','integer','canonical','sha','create_worker_header_sink')
    snapshots=[]
    for name in names:
        fn=vars(module).get(name)
        if type(fn) is not types.FunctionType or fn.__globals__ is not vars(module):
            raise ValueError('SGLANG_READER_WORKER_STATUS_BODY_UNVERIFIED')
        compiled=compile(source,fn.__code__.co_filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)
        matches=[c for c in compiled.co_consts if type(c) is types.CodeType and c.co_name==name]
        if len(matches)!=1 or matches[0]!=fn.__code__:raise ValueError('SGLANG_READER_WORKER_STATUS_BODY_UNVERIFIED')
        snapshots.append((name,fn,fn.__code__))
    return snapshots


def create_status_exporting_header_sink(config,*,worker_module,on_status,dependency_config_sha256,
        expected_model_source_sha256,reader_module,sensor_module,context_reader,read_source,code_digest,
        dependency_sink,header_sink):
    if not callable(on_status):raise ValueError('SGLANG_READER_WORKER_STATUS_SINK_REQUIRED')
    callbacks=_worker(worker_module,read_source)
    primary=worker_module.create_worker_header_sink(config,dependency_config_sha256=dependency_config_sha256,
        expected_model_source_sha256=expected_model_source_sha256,reader_module=reader_module,sensor_module=sensor_module,
        context_reader=context_reader,read_source=read_source,code_digest=code_digest,
        dependency_sink=dependency_sink,header_sink=header_sink)
    frozen=json.loads(canonical(config));pid=os.getpid();lock=threading.RLock()
    context_code=context_reader.__code__;context_globals=context_reader.__globals__
    validator=reader_module._current_context;validator_code=validator.__code__
    status={'attempted_records':0,'callback_returned_records':0,'last_gap':None,'status_bound_reached':False,
        'status_callback_return_is_durability':False,'producer_authenticated':False,'whole_check_verified':False}

    def context_snapshot():
        try:
            if (context_reader.__code__ is not context_code or context_reader.__globals__ is not context_globals
                    or context_globals.get('_context') is not context_reader
                    or reader_module._current_context is not validator or validator.__code__ is not validator_code):return None
            return validator(context_reader)
        except BaseException:return None

    def publish(original,raised,started,finished,before,after):
        with lock:
            if os.getpid()!=pid:status['last_gap']='inherited_status_export_inactive';return
            if status['attempted_records']>=MAX_RECORDS:
                status['status_bound_reached']=True;status['last_gap']='status_detail_bound_reached';return
            status['attempted_records']+=1
            try:
                if any(vars(worker_module).get(n) is not f or f.__code__ is not c for n,f,c in callbacks):
                    raise ValueError
                snapshot=dict(primary.reader_trial_status);validate_status(snapshot)
                value={'schema':'guard-sglang-worker-reader-status-export/1',
                    **{k:frozen[k] for k in ('version','session','environment_ref','target_sha256','binding_sha256','attempt_sha256','input_kind')},
                    'header_config_sha256':sha(canonical(frozen)),'dependency_config_sha256':dependency_config_sha256,
                    'worker_source_sha256':WORKER_SOURCE,'pid':pid,'sequence':status['attempted_records'],
                    'started_ns':started,'finished_ns':finished,'original_callback_raised':raised,
                    'context_before':before,'context_after':after,
                    'original_dependency_export_sha256':sha(original) if type(original) is bytes and len(original)<=4194304 else None,
                    'header_status':snapshot,'status_callback_return_is_durability':False,
                    'writer_authenticated':False,'whole_check_verified':False}
                raw=canonical(value)+b'\n'
                if len(raw)>16384:raise ValueError
                returned=on_status(raw)
                if returned is not None and (type(returned) is not int or returned!=len(raw)):raise ValueError
                status['callback_returned_records']+=1
            except BaseException:status['last_gap']='status_private_export_unconfirmed'

    def sink(original):
        started=time.monotonic_ns();before=context_snapshot();raised=False
        try:return primary(original)
        except BaseException:
            raised=True;raise
        finally:
            after=context_snapshot();publish(original,raised,started,time.monotonic_ns(),before,after)
    sink.reader_trial_status=primary.reader_trial_status
    sink.reader_status_export_status=status
    return sink
