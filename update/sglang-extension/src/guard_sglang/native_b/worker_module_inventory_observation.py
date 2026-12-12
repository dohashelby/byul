"""One current-worker module-table metadata inventory; stdlib only.

No imports/discovery, file reads, module getattr/repr, device queries or policy
decisions. A declared __file__/spec is not an import-open inode or approval.
The selected existing primary callback retains its return/exception behavior.
"""
import hashlib
import json
import os
import re
import sys
import threading
import time
import types

PROCESS_SHA256='1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'
MAX_MODULES=2048
MAX_BYTES=1048576
SCOPE=('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','image_proof_sha256')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(value):return hashlib.sha256(value).hexdigest()
def digest(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def validate_input(config):
    keys={'schema',*SCOPE,'input_kind','expected_context','expected_mount_namespace'}
    if (type(config) is not dict or set(config)!=keys or config['schema']!='guard-sglang-worker-module-inventory-input/1'
            or type(config['version']) is not str or config['version'] not in ('0.5.22','0.5.23')
            or any(not digest(config[k]) for k in SCOPE if k!='version')
            or type(config['input_kind']) is not str or config['input_kind'] not in ('EXAMPLE','FIELD')
            or type(config['expected_context']) is not dict or type(config['expected_mount_namespace']) is not int
            or config['expected_mount_namespace']<=0):raise ValueError('SGLANG_MODULE_INVENTORY_INPUT_UNVERIFIED')
    c=config['expected_context']
    if (set(c)!={'pid','start_ticks','uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'}
            or any(type(c[k]) is not int or not (0 if k=='uid' else 1)<=c[k]<2**63 for k in
                ('pid','start_ticks','uid','pid_namespace','time_namespace'))
            or any(not digest(c[k]) for k in ('boot_sha256','time_offsets_sha256'))):
        raise ValueError('SGLANG_MODULE_INVENTORY_CONTEXT_UNVERIFIED')


def snapshot(table):
    if type(table) is not dict:raise ValueError('SGLANG_MODULE_INVENTORY_TABLE_UNVERIFIED')
    total=len(table)
    # A table too large is incomplete, not a sliced complete inventory.
    if total>MAX_MODULES:return {'total':total,'rows':[],'omitted':total,'malformed_names':0},{}
    copied=table.copy();rows=[];objects={};malformed=0
    for name,module in copied.items():
        if type(name) is not str or len(name)>256 or re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*',name) is None:
            malformed+=1;continue
        data=vars(module) if type(module) is types.ModuleType else {}
        path=data.get('__file__');path_hash=None
        if type(path) is str and 0<len(path)<=4096 and '\0' not in path:path_hash=sha(path.encode('utf8','surrogatepass'))
        # Read only the exact stdlib ModuleSpec instance dictionary; never a
        # subclass property or loader property. These remain declarations.
        spec=data.get('__spec__');origin=None
        if type(spec) is _SPEC_TYPE:origin=vars(spec).get('origin')
        kind=('file' if path_hash is not None else 'builtin_declared' if type(origin) is str and origin=='built-in'
            else 'frozen_declared' if type(origin) is str and origin=='frozen' else 'unresolved')
        rows.append({'module':name,'path_sha256':path_hash,'origin_kind':kind,'plain_module_object':type(module) is types.ModuleType})
        objects[name]=module
    rows.sort(key=lambda r:r['module'])
    return {'total':total,'rows':rows,'omitted':malformed,'malformed_names':malformed},objects


# ModuleSpec is already available as a stdlib type; no selected module is
# imported. The type's normal plain dictionary is the only inspected surface.
_SPEC_TYPE=type(sys.__spec__)


def _mount_namespace():return os.stat('/proc/self/ns/mnt').st_ino


def observe(config,*,process_module,module_table=None):
    validate_input(config)
    if module_table is not None and config['input_kind']!='EXAMPLE':
        raise ValueError('SGLANG_MODULE_INVENTORY_EXPLICIT_TABLE_UNVERIFIED')
    result={'schema':'guard-sglang-worker-module-inventory/1','input_sha256':sha(canonical(config)),
        'started_ns':time.monotonic_ns(),'finished_ns':None,'context_before':None,'context_after':None,
        'mount_before':None,'mount_after':None,'snapshot_before':None,'snapshot_after':None,
        'table_scope':'EXAMPLE_explicit_module_table' if module_table is not None else 'current_worker_sys_modules',
        'module_mapping_stable':False,'gaps':[],'actual_import_open_inode_verified':False,
        'module_body_execution_verified':False,'approval_origin_authenticated':False,'whole_check_verified':False}
    try:
        result['context_before']=process_module.inspect_process(os.getpid())['context']
        result['mount_before']=_mount_namespace()
        if result['context_before']!=config['expected_context'] or result['mount_before']!=config['expected_mount_namespace']:raise ValueError
        table=sys.modules if module_table is None else module_table
        before,first=snapshot(table);after,second=snapshot(table)
        result.update(snapshot_before=before,snapshot_after=after)
        result['module_mapping_stable']=bool(not before['omitted'] and not after['omitted'] and before==after and set(first)==set(second)
            and all(first[k] is second[k] for k in first))
        result['context_after']=process_module.inspect_process(os.getpid())['context']
        result['mount_after']=_mount_namespace()
        if result['context_after']!=config['expected_context'] or result['mount_after']!=config['expected_mount_namespace']:raise ValueError
        if before['omitted'] or after['omitted']:result['gaps'].append('module_inventory_details_omitted')
        if not result['module_mapping_stable']:result['gaps'].append('module_inventory_mapping_unverified')
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):result['gaps'].append('module_inventory_current_actor_mount_or_snapshot_unverified')
    finally:result['finished_ns']=time.monotonic_ns()
    return result


def create_inventory_sink(config,*,process_module,process_source,code_digest,on_primary_record,on_inventory):
    validate_input(config)
    if (type(process_module) is not types.ModuleType or type(process_source) is not bytes or sha(process_source)!=PROCESS_SHA256
            or not all(callable(f) for f in (code_digest,on_primary_record,on_inventory))):
        raise ValueError('SGLANG_MODULE_INVENTORY_INSTALL_UNVERIFIED')
    fn=vars(process_module).get('inspect_process')
    if type(fn) is not types.FunctionType or fn.__globals__ is not vars(process_module):raise ValueError('SGLANG_MODULE_INVENTORY_PROCESS_UNVERIFIED')
    code=compile(process_source,fn.__code__.co_filename,'exec',dont_inherit=True,optimize=0)
    expected=[c for c in code.co_consts if type(c) is types.CodeType and c.co_name=='inspect_process']
    if len(expected)!=1 or code_digest(fn.__code__)!=code_digest(expected[0]):raise ValueError('SGLANG_MODULE_INVENTORY_PROCESS_UNVERIFIED')
    frozen=json.loads(canonical(config));pid=os.getpid();lock=threading.Lock();used=False;original_code=fn.__code__
    inventory_fn=observe;inventory_code=inventory_fn.__code__
    state={'attempted':False,'export_returned':False,'last_gap':None,'whole_check_verified':False}
    def sink(original):
        nonlocal used
        # Deliver the original first, unchanged. Its exception and return are
        # never replaced by inventory failure or a new primary retry.
        value=on_primary_record(original)
        if os.getpid()!=pid:state['last_gap']='inherited_module_inventory_inactive';return value
        with lock:
            if used:return value
            used=True;state['attempted']=True
        try:
            if (vars(process_module).get('inspect_process') is not fn or fn.__code__ is not original_code
                    or observe is not inventory_fn or inventory_fn.__code__ is not inventory_code):raise ValueError
            if type(original) is not bytes or not 0<len(original)<=1048576:raise ValueError
            packet=inventory_fn(frozen,process_module=process_module)
            encoded=canonical({'schema':'guard-sglang-worker-module-inventory-export/1',
                'primary_export_sha256':sha(original),'packet':packet})+b'\n'
            if len(encoded)>MAX_BYTES:raise ValueError
            returned=on_inventory(encoded)
            if returned is not None and (type(returned) is not int or returned!=len(encoded)):raise ValueError
            state['export_returned']=True
        except BaseException:state['last_gap']='module_inventory_observe_or_export_unconfirmed'
        return value
    sink.status=state
    return sink
