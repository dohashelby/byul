"""Reuse unchanged bounded B54 readers from ONE actual worker trigger.

This is the primary reader's private sink callback, not a new engine hook.
No import/discovery/engine/device call or helper/sensor replacement is added.
Main owns the original protected sinks and authentic selected-worker bootstrap.
"""
import hashlib
import json
import os
import threading
import time
import types

DEPENDENCY_SHA256='fb4c1339254f57ad527068403895a1b80fa469e77cfd0763b34d1cefaf31fa3a'
MAX_GROUPS=16
MAX_BATCH_BYTES=2147483648
SCOPE=('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind',
    'expected_context','expected_mount_namespace','image_proof_sha256')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def validate_configs(configs,dependency_module,total_file_bytes):
    if (type(configs) is not list or not 1<=len(configs)<=MAX_GROUPS or type(total_file_bytes) is not int
            or not 1<=total_file_bytes<=MAX_BATCH_BYTES):raise ValueError('SGLANG_DEPENDENCY_BATCH_INPUT_UNVERIFIED')
    seen=set();scope=None;budget=0
    for config in configs:
        dependency_module.dependencies(config);c=config['artifact_config']
        current={key:c[key] for key in SCOPE}
        if scope is not None and current!=scope:raise ValueError('SGLANG_DEPENDENCY_BATCH_SCOPE_UNVERIFIED')
        scope=current;budget+=c['total_file_bytes']
        for row in config['module_bindings']:
            if row['module'] in seen:raise ValueError('SGLANG_DEPENDENCY_BATCH_DUPLICATE_MODULE')
            seen.add(row['module'])
    # Each original reader's full configured budget is reserved. This is a
    # conservative batch limit, not a larger per-file/reader limit or a claim
    # that a declared byte budget was physically consumed.
    if budget>total_file_bytes:raise ValueError('SGLANG_DEPENDENCY_BATCH_BYTE_BUDGET_UNVERIFIED')


def create_current_worker_batch_sink(configs,*,dependency_module,dependency_source,code_digest,
        on_primary_record,on_additional_record,on_status,total_file_bytes):
    """Keep primary export semantics; report extra gaps independently.

    A source call/body/trigger is shared, never counted as multiple loads.
    The callback and all additional readers are one-shot and fork inactive.
    on_status must be protected like the exports; returning is not durability.
    """
    if (type(dependency_module) is not types.ModuleType or type(dependency_source) is not bytes
            or sha(dependency_source)!=DEPENDENCY_SHA256 or not all(callable(fn) for fn in
                (code_digest,on_primary_record,on_additional_record,on_status))):
        raise ValueError('SGLANG_DEPENDENCY_BATCH_INSTALL_UNVERIFIED')
    factory=vars(dependency_module).get('create_current_worker_collector')
    if type(factory) is not types.FunctionType or factory.__globals__ is not vars(dependency_module):
        raise ValueError('SGLANG_DEPENDENCY_BATCH_FACTORY_UNVERIFIED')
    code=compile(dependency_source,factory.__code__.co_filename,'exec',dont_inherit=True,optimize=0)
    expected=[c for c in code.co_consts if type(c) is types.CodeType and c.co_name=='create_current_worker_collector']
    if len(expected)!=1 or code_digest(factory.__code__)!=code_digest(expected[0]):
        raise ValueError('SGLANG_DEPENDENCY_BATCH_FACTORY_UNVERIFIED')
    validate_configs(configs,dependency_module,total_file_bytes)
    frozen=json.loads(canonical(configs));hashes=[sha(dependency_module.canonical(c)) for c in frozen]
    config_hash=sha(canonical({'config_sha256':hashes,'total_file_bytes':total_file_bytes}))
    pid=os.getpid();lock=threading.Lock();factory_code=factory.__code__
    state={'schema':'guard-sglang-worker-dependency-batch-status/1','config_sha256':hashes,'input_sha256':config_hash,
        'attempted':False,'primary_export_callback_returned':False,'additional_callback_returned':[],
        'started_ns':None,'finished_ns':None,'gaps':[],'status_callback_returned':False,
        'shared_trigger_is_one_load':True,'whole_scope_complete':False}
    collectors=[]
    for index,config in enumerate(frozen[1:],1):
        def sink(raw,index=index):return on_additional_record(index,raw)
        collectors.append(factory(config,sink))

    def publish():
        raw=canonical(state)+b'\n'
        try:
            result=on_status(raw)
            if result is not None and (type(result) is not int or result!=len(raw)):raise OSError
            state['status_callback_returned']=True
        except BaseException:
            state['status_callback_returned']=False
            if 'batch_status_private_export_unconfirmed' not in state['gaps']:state['gaps'].append('batch_status_private_export_unconfirmed')

    def consume(primary_raw):
        with lock:
            if os.getpid()!=pid:
                if 'inherited_dependency_batch_inactive' not in state['gaps']:state['gaps'].append('inherited_dependency_batch_inactive')
                return None
            if state['attempted']:return None
            state['attempted']=True;state['started_ns']=time.monotonic_ns()
        # Forward original primary bytes before any optional additional read.
        # A primary callback exception keeps its original identity/semantics.
        primary_result=None
        try:
            primary_result=on_primary_record(primary_raw)
            if primary_result is not None and (type(primary_result) is not int or primary_result!=len(primary_raw)):
                raise OSError('SGLANG_DEPENDENCY_BATCH_PRIMARY_EXPORT_SHORT')
            state['primary_export_callback_returned']=True
            if type(primary_raw) is not bytes or not 0<len(primary_raw)<=4194304 or not primary_raw.endswith(b'\n'):
                raise ValueError
            def unique(pairs):
                value=dict(pairs)
                if len(value)!=len(pairs):raise ValueError
                return value
            export=json.loads(primary_raw,object_pairs_hook=unique)
            if (type(export) is not dict or set(export)!={'schema','input_sha256','collector_thread_id','trigger','packet'}
                    or dependency_module.canonical(export)+b'\n'!=primary_raw
                    or export['schema']!='guard-sglang-worker-dependency-export/1' or export['input_sha256']!=hashes[0]
                    or type(export['collector_thread_id']) is not int or export['collector_thread_id']!=threading.get_ident()
                    or type(export['packet']) is not dict or export['packet'].get('input_sha256')!=hashes[0]
                    or export['packet'].get('context_before')!=frozen[0]['artifact_config']['expected_context']
                    or export['packet'].get('context_after')!=frozen[0]['artifact_config']['expected_context']):raise ValueError
            if (vars(dependency_module).get('create_current_worker_collector') is not factory or factory.__code__ is not factory_code):
                state['gaps'].append('dependency_batch_factory_changed');return primary_result
            publish()
            for index,collector in enumerate(collectors,1):
                try:
                    # Existing one-shot callback reads only current modules and
                    # approved files. Same original trigger, no second load.
                    collector(json.loads(canonical(export['trigger'])))
                    state['additional_callback_returned'].append(index)
                except BaseException:state['gaps'].append('additional_dependency_group_'+str(index)+'_unconfirmed')
                publish()
            return primary_result
        except BaseException:
            if state['primary_export_callback_returned']:
                state['gaps'].append('primary_export_packet_unverified');return primary_result
            state['gaps'].append('primary_export_callback_unconfirmed');raise
        finally:
            state['finished_ns']=time.monotonic_ns();publish()
    consume.status=state
    return consume
