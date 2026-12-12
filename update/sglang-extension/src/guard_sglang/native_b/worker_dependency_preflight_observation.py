"""Resolve only current worker identity/mount for an already approved policy.

No vendor import, helper installation, selected dependency reads, observer
registration, process control, file write or GPU call. Never inherit a parent
PID as the worker. Main still authenticates target/image/PLAN/approval origin.
"""
import base64
import hashlib
import json
import os
import time
import types

OBSERVER_SHA256='fb4c1339254f57ad527068403895a1b80fa469e77cfd0763b34d1cefaf31fa3a'
PROCESS_SHA256='1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'
FIELDS=('context','source_process_context','namespace_pid_chain','executable_link_sha256',
    'executable_device','executable_inode','network_namespace')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def load_source(encoded,pin,name):
    if type(encoded) is not str or len(encoded)>131072:raise ValueError('SGLANG_WORKER_PREFLIGHT_SOURCE_UNVERIFIED')
    try:source=base64.b64decode(encoded,validate=True)
    except ValueError:raise ValueError('SGLANG_WORKER_PREFLIGHT_SOURCE_UNVERIFIED') from None
    if sha(source)!=pin:raise ValueError('SGLANG_WORKER_PREFLIGHT_SOURCE_UNVERIFIED')
    module=types.ModuleType(name)
    exec(compile(source,'<'+name+'>','exec',dont_inherit=True,optimize=0),vars(module))
    return module


def dependencies(template):
    if (type(template) is not dict or set(template)!={'schema','artifact_policy','module_bindings','sources','observer_source_base64'}
            or template['schema']!='guard-sglang-current-worker-dependency-template/1'
            or type(template['artifact_policy']) is not dict or type(template['sources']) is not dict
            or 'expected_context' in template['artifact_policy'] or 'expected_mount_namespace' in template['artifact_policy']
            or type(template['module_bindings']) is not list or len(canonical(template))>524288):
        raise ValueError('SGLANG_WORKER_PREFLIGHT_TEMPLATE_UNVERIFIED')
    observer=load_source(template['observer_source_base64'],OBSERVER_SHA256,'_guard_sglang_worker_preflight_dependency')
    process=load_source(template['sources'].get('process'),PROCESS_SHA256,'_guard_sglang_worker_preflight_process')
    return observer,process


def prepare(template):
    observer,process=dependencies(template)
    result={'schema':'guard-sglang-current-worker-dependency-preflight/1','template_sha256':sha(canonical(template)),
        'started_ns':time.monotonic_ns(),'finished_ns':None,'actor_before':None,'actor_after':None,
        'mount_before':None,'mount_after':None,'runtime_config':None,'runtime_config_sha256':None,'gaps':[],
        'last_stage':'actor_before',
        'dependency_observer_installed':False,'approved_policy_origin_authenticated':False,'whole_check_verified':False}
    try:
        before=process.inspect_process(os.getpid());result['actor_before']=before
        if before['context']['pid']!=os.getpid():raise ValueError
        result['last_stage']='mount_before'
        result['mount_before']=os.stat('/proc/self/ns/mnt').st_ino
        config={'schema':'guard-sglang-loaded-dependency-input/1',
            'artifact_config':{**template['artifact_policy'],'expected_context':before['context'],
                'expected_mount_namespace':result['mount_before']},
            'module_bindings':template['module_bindings'],'sources':template['sources']}
        # Original byte/mapping reader validates the complete resolved input;
        # it does not collect files or import any selected vendor package here.
        result['last_stage']='resolved_input_validation';observer.dependencies(config)
        result['last_stage']='actor_after'
        after=process.inspect_process(os.getpid());result['actor_after']=after
        result['last_stage']='mount_after'
        result['mount_after']=os.stat('/proc/self/ns/mnt').st_ino
        if (any(before[k]!=after[k] for k in FIELDS) or result['mount_before']!=result['mount_after']
                or any(a['process_state'] in ('Z','X','x') for a in (before,after))):raise ValueError
        result['runtime_config']=json.loads(canonical(config));result['runtime_config_sha256']=sha(canonical(config))
        result['last_stage']='ready'
    except (OSError,ValueError,KeyError,TypeError):
        result['gaps'].append('current_worker_identity_mount_or_resolved_input_unverified')
    finally:result['finished_ns']=time.monotonic_ns()
    return result
