"""Current worker module identities around the existing selected-file reader.

No import discovery/execution, module mutation, hook replacement or device
query. Presence in sys.modules is distinct from execution and authorization.
The actual complete byte/map reader is reused with its original budgets.
"""
import base64
import hashlib
import json
import os
import re
import stat
import sys
import threading
import time
import types

SCHEMA = 'guard-sglang-loaded-selected-dependencies/1'
PINS = {'artifacts':'5948f425967b28f40e24ac29f2b10aaa07a91928b8a7fa6f046595e9bed035ed',
    'installation':'d3918f2553dea438169303b53990b697c4ad8f791d2c818ebf9de7685e336b37',
    'process':'1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'}


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()


def sha(raw): return hashlib.sha256(raw).hexdigest()


def dependencies(config):
    if type(config) is not dict or set(config) != {'schema','artifact_config','module_bindings','sources'}:
        raise ValueError('SGLANG_LOADED_DEPENDENCY_INPUT_UNVERIFIED')
    if config['schema'] != 'guard-sglang-loaded-dependency-input/1' or type(config['sources']) is not dict or set(config['sources']) != set(PINS):
        raise ValueError('SGLANG_LOADED_DEPENDENCY_SOURCE_UNVERIFIED')
    sources={}
    for key,pin in PINS.items():
        value=config['sources'][key]
        if type(value) is not str or len(value)>131072:raise ValueError('SGLANG_LOADED_DEPENDENCY_SOURCE_UNVERIFIED')
        try:source=base64.b64decode(value,validate=True)
        except ValueError:raise ValueError('SGLANG_LOADED_DEPENDENCY_SOURCE_UNVERIFIED') from None
        if sha(source)!=pin:raise ValueError('SGLANG_LOADED_DEPENDENCY_SOURCE_UNVERIFIED')
        sources[key]=source
    module=types.ModuleType('_guard_sglang_loaded_dependency_artifacts')
    exec(compile(sources['artifacts'],'<pinned-selected-artifact-reader>','exec',dont_inherit=True,optimize=0),vars(module))
    module.validate_input(config['artifact_config'])
    helper=module.installation_module(sources['installation']);process=helper.process_module(sources['process'])
    if not process._context(config['artifact_config']['expected_context']):raise ValueError('SGLANG_LOADED_DEPENDENCY_ACTOR_UNVERIFIED')
    bindings=config['module_bindings'];seen=set()
    if type(bindings) is not list or not 1<=len(bindings)<=64:raise ValueError('SGLANG_LOADED_DEPENDENCY_BINDINGS_UNVERIFIED')
    for row in bindings:
        if (type(row) is not dict or set(row)!={'module','artifact_index'} or type(row['module']) is not str
                or len(row['module'])>256 or re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*',row['module']) is None
                or row['module'] in seen or type(row['artifact_index']) is not int
                or not 0<=row['artifact_index']<len(config['artifact_config']['artifacts'])):
            raise ValueError('SGLANG_LOADED_DEPENDENCY_BINDINGS_UNVERIFIED')
        seen.add(row['module'])
    if len(canonical(config))>524288:raise ValueError('SGLANG_LOADED_DEPENDENCY_INPUT_BOUND')
    return module,process,sources


def stamp(info):
    return [info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_nlink]


def _snapshot(table,row,artifact_config):
    item=artifact_config['artifacts'][row['artifact_index']]
    path=artifact_config['roots'][item['root']]+'/'+item['relative']
    module=table.get(row['module']);identity=None;matches=False;gap=None
    if type(module) is not types.ModuleType:gap='selected_dependency_module_absent_or_foreign'
    else:
        values=vars(module);filename=values.get('__file__')
        matches=type(filename) is str and filename==path and values.get('__name__')==row['module']
        if not matches:gap='selected_dependency_current_path_mismatch'
        else:
            try:
                info=os.stat(path,follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_mode&0o022:
                    raise ValueError
                identity=stamp(info)
            except (OSError,ValueError):gap='selected_dependency_file_identity_unverified'
    return module,{'module':row['module'],'artifact_index':row['artifact_index'],'selected_path_sha256':sha(path.encode()),
        'module_present':type(module) is types.ModuleType,'selected_path_matches':matches,'file_identity':identity,'gap':gap}


def observe(config,*,module_table=None):
    """Invoke once INSIDE the actual worker from a pinned selected callback.

    A fresh exec/Pod reader has a different sys.modules table and is not an
    alternative. Explicit tables are only labeled EXAMPLE calibration.
    """
    reader,process,sources=dependencies(config);c=config['artifact_config']
    table=sys.modules if module_table is None else module_table
    if type(table) is not dict or module_table is not None and c['input_kind']!='EXAMPLE':
        raise ValueError('SGLANG_LOADED_DEPENDENCY_MODULE_TABLE_UNVERIFIED')
    packet={'schema':SCHEMA,'input_sha256':sha(canonical(config)),'started_ns':time.monotonic_ns(),'finished_ns':None,
        'module_table_scope':'current_worker_sys_modules' if module_table is None else 'EXAMPLE_explicit_module_table',
        'context_before':None,'context_after':None,'before_finished_ns':None,'after_started_ns':None,
        'modules':[],'artifact_packet':None,'gaps':[], 'actual_module_body_execution_verified':False,
        'original_import_open_inode_verified':False,'active_dependency_scope_authorized':False,'whole_scope_complete':False}
    try:
        current=process.inspect_process(os.getpid());packet['context_before']=current['context']
        if current['context']!=c['expected_context']:raise ValueError('selected_dependency_current_worker_unverified')
        initial=[_snapshot(table,row,c) for row in config['module_bindings']]
        packet['before_finished_ns']=time.monotonic_ns()
        packet['artifact_packet']=reader.collect_artifacts(c,installation_source=sources['installation'],process_source=sources['process'])
        packet['after_started_ns']=time.monotonic_ns()
        for row,(module,before) in zip(config['module_bindings'],initial):
            latest,after=_snapshot(table,row,c)
            packet['modules'].append({'before':before,'after':after,
                'same_module_object':type(module) is types.ModuleType and module is latest,
                'same_file_identity':before['file_identity'] is not None and before['file_identity']==after['file_identity']})
        packet['context_after']=process.inspect_process(os.getpid())['context']
        if packet['context_after']!=c['expected_context']:raise ValueError('selected_dependency_current_worker_unverified')
    except (OSError,ValueError):
        packet['gaps'].append('selected_dependency_current_worker_or_collection_unverified')
    finally:packet['finished_ns']=time.monotonic_ns()
    return packet


def create_current_worker_collector(config,on_record):
    """One-shot private export, not an engine hook or control permission.

    Main owns the protected sink and actual current actor/config construction.
    Callback failures consume this instance; it must not retry inside a load.
    A spawned interpreter requires its own verified installation/config.
    """
    dependencies(config)
    if not callable(on_record):raise ValueError('SGLANG_LOADED_DEPENDENCY_SINK_UNVERIFIED')
    frozen=json.loads(canonical(config));pid=os.getpid();lock=threading.Lock()
    status={'attempted':False,'export_callback_returned':False,'gap':None}
    def collect_once(trigger=None):
        with lock:
            if os.getpid()!=pid:
                status['gap']='inherited_dependency_collector_inactive';return None
            if status['attempted']:return None
            status['attempted']=True
        try:
            packet=observe(frozen)
            export={'schema':'guard-sglang-worker-dependency-export/1','input_sha256':sha(canonical(frozen)),
                'collector_thread_id':threading.get_ident(),'trigger':trigger,'packet':packet}
            original=canonical(export)+b'\n'
            returned=on_record(original)
            if returned is not None and (type(returned) is not int or returned!=len(original)):
                raise OSError('SGLANG_LOADED_DEPENDENCY_EXPORT_SHORT')
            status['export_callback_returned']=True
            return packet
        except Exception:
            status['gap']='dependency_collection_or_private_export_unconfirmed'
            raise
    collect_once.status=status
    return collect_once
