"""Strict selected-process metadata consumer; permission effects remain separate."""
import json,re
from pathlib import Path
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from . import platform_probe

HASH=re.compile('[0-9a-f]{64}')


def review_platform_metadata(raw,prepared,parameters):
    if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-owned-platform-probe-preparation/1'
            or type(parameters) is not dict or prepared['assets']['sglang-platform-probe.py']['sha256']!=sha256_hex(Path(platform_probe.__file__).read_bytes())):
        raise ValueError('SGLANG_PLATFORM_PREPARED_SOURCE_REQUIRED')
    from guard.models import canonical_json
    if prepared['assets']['sglang-platform-inputs.json']['sha256']!=sha256_hex(canonical_json(parameters)):
        raise ValueError('SGLANG_PLATFORM_INPUT_SCOPE_CHANGED')
    value=strict_json(raw,limit=2*1024**2)
    keys={'schema','pid','start_ticks','uids','gids','groups','capabilities','no_new_privs','seccomp','namespaces',
        'status_sha256','mountinfo_sha256','selected_mounts','selected_devices','selected_channels',
        'selected_environment_name_sha256','environment_scope','cgroup_sha256','boot_sha256','clock_source',
        'target_clock_synchrony_verified','clock','physical_worker_role_verified','access_control_effect_verified',
        'trust_group_is_independent_user_boundary','whole_check_verified','producer_authenticated'}
    number=lambda x:type(x) is int and 0<=x<2**64
    digest=lambda x:type(x) is str and HASH.fullmatch(x) is not None
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-owned-process-metadata/1'
            or type(value['pid']) is not int or type(value['start_ticks']) is not int or value['pid']!=parameters['pid'] or value['start_ticks']!=parameters['expected_start_ticks']
            or type(value['uids']) is not list or len(value['uids'])!=4 or value['uids'][0]!=parameters['expected_uid']
            or type(value['gids']) is not list or len(value['gids'])!=4
            or type(value['groups']) is not list or len(value['groups'])>256
            or any(not number(x) for x in value['uids']+value['gids']+value['groups'])
            or type(value['capabilities']) is not dict or not set(value['capabilities'])<={'CapInh','CapPrm','CapEff','CapBnd','CapAmb'}
            or any(not number(x) for x in value['capabilities'].values())
            or type(value['no_new_privs']) is not int or value['no_new_privs'] not in (0,1)
            or value['seccomp'] is not None and (type(value['seccomp']) is not int or value['seccomp'] not in (0,1,2))
            or any(not digest(value[k]) for k in ('status_sha256','mountinfo_sha256','cgroup_sha256','boot_sha256'))
            or any(value[k] is not False for k in ('target_clock_synchrony_verified','physical_worker_role_verified',
                'access_control_effect_verified','trust_group_is_independent_user_boundary','whole_check_verified','producer_authenticated'))):
        raise ValueError('SGLANG_PLATFORM_METADATA_SCOPE_INVALID')
    ns=value['namespaces']
    if type(ns) is not dict or set(ns)!={'pid','mnt','user','net','ipc','uts','time'}:
        raise ValueError('SGLANG_PLATFORM_NAMESPACE_INVALID')
    for row in ns.values():
        if type(row) is not dict or set(row)!={'inode','link_sha256'} or not number(row['inode']) or row['inode']==0 or not digest(row['link_sha256']):
            raise ValueError('SGLANG_PLATFORM_NAMESPACE_INVALID')
    for key,path_key in (('selected_devices','device_paths'),('selected_channels','channel_paths')):
        rows=value[key]
        if type(rows) is not list or len(rows)!=len(parameters[path_key]):raise ValueError('SGLANG_PLATFORM_PATH_COVERAGE_INVALID')
        for row,path in zip(rows,parameters[path_key],strict=True):
            if type(row) is not dict or row.get('path_sha256')!=sha256_hex(path.encode()) or type(row.get('metadata_observed')) is not bool:
                raise ValueError('SGLANG_PLATFORM_PATH_BINDING_INVALID')
            if row['metadata_observed'] is False:
                if set(row)!={'path_sha256','metadata_observed','state'} or row['state']!='ABSENT_AT_SELECTED_PROCESS_PATH':raise ValueError('SGLANG_PLATFORM_PATH_STATE_INVALID')
            else:
                fields={'path_sha256','metadata_observed','uid','gid','mode','inode','device','kind'}
                if row.get('kind')=='char':fields|={'major','minor'}
                if (set(row)!=fields or row.get('kind') not in {'char','socket','symlink','file','other'}
                        or any(not number(row[k]) for k in fields-{'path_sha256','metadata_observed','kind'})):
                    raise ValueError('SGLANG_PLATFORM_PATH_METADATA_INVALID')
    mounts=value['selected_mounts']
    if type(mounts) is not list or len(mounts)>1024:raise ValueError('SGLANG_PLATFORM_MOUNT_BOUND')
    for row in mounts:
        if (type(row) is not dict or set(row)!={'mount_id','parent_id','mountpoint_sha256','filesystem','read_only','optional_fields_sha256'}
                or not number(row['mount_id']) or not number(row['parent_id'])
                or not digest(row['mountpoint_sha256']) or not digest(row['optional_fields_sha256'])
                or type(row['filesystem']) is not str or re.fullmatch('[A-Za-z0-9_.-]{1,128}',row['filesystem']) is None
                or type(row['read_only']) is not bool):raise ValueError('SGLANG_PLATFORM_MOUNT_METADATA_INVALID')
    names=value['selected_environment_name_sha256']
    if names is not None and (type(names) is not list or len(names)>len(parameters['environment_names']) or any(not digest(x) for x in names) or names!=sorted(set(names))
            or not set(names)<={sha256_hex(x.encode()) for x in parameters['environment_names']}):
        raise ValueError('SGLANG_PLATFORM_ENVIRONMENT_NAMES_INVALID')
    if value['environment_scope'] not in {'approved names in self only','in-process capture required'}:
        raise ValueError('SGLANG_PLATFORM_ENVIRONMENT_SCOPE_INVALID')
    clock=value['clock']
    if (type(clock) is not dict or set(clock)!={'epoch_ns','monotonic_ns'}
            or any(type(v) is not list or len(v)!=2 or any(not number(t) for t in v) for v in clock.values())
            or clock['monotonic_ns'][1]<clock['monotonic_ns'][0]
            or value['clock_source']!='collector-local wall/monotonic samples'):
        raise ValueError('SGLANG_PLATFORM_CLOCK_INVALID')
    return {'schema':'guard-sglang-platform-metadata-review/1','environment_ref':prepared['environment_ref'],
        'decision_sha256':prepared['decision_sha256'],'original_sha256':sha256_hex(raw),'source_and_input_pin_checked':True,
        'selected_process_generation_and_metadata_shape_consistent':True,'facts':value,
        'actual_worker_role_authenticated':False,'actual_access_effect_verified':False,
        'all_channel_or_device_coverage_verified':False,'whole_check_verified':False,
        'required_next':['actual capture/source/target role and namespace authority','approved allowlist and effect originals',
            'in-process inherited provider ancestry and protocol/independent receipt evidence where required']}
