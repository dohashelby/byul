"""C process/channel producer preparation and strict metadata consumer."""
from pathlib import Path
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .trial_scope import _scope
from . import permission_effects_agent
from .channel_inventory_agent import checked_context


def prepare_channel_inventory(*,env,context,network_namespace,session,target_sha256,plan_sha256,attempt_sha256):
    _scope(env)
    checked_context(context)
    from guard.adapters import vllm_worker_security_sensor as helper
    raw=Path(helper.__file__).read_bytes()
    if (type(context) is not dict or set(context)!=permission_effects_agent.CONTEXT
            or type(network_namespace) is not int or network_namespace<=0
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or any(type(x) is not str or re.fullmatch('[0-9a-f]{64}',x) is None for x in (target_sha256,plan_sha256,attempt_sha256))):
        raise ValueError('C_CHANNEL_SCOPE_INPUT_REQUIRED')
    config={'schema':'guard-sglang-channel-input/1','session':session,'context':context,
        'network_namespace':network_namespace,'helper_sha256':sha256_hex(raw)}
    assets={'guard_os_security_helpers.py':raw,'permission_effects_loader.py':Path(permission_effects_agent.__file__).read_bytes(),
        'channel_inventory_agent.py':Path(__file__).with_name('channel_inventory_agent.py').read_bytes(),'channel-inputs.json':canonical_json(config)}
    return assets,{'schema':'guard-sglang-channel-preparation/1','environment_ref':env.ref().model_dump(mode='json'),
        'target_sha256':target_sha256,'plan_sha256':plan_sha256,'attempt_sha256':attempt_sha256,'input':config,
        'assets':{n:{'sha256':sha256_hex(v),'bytes':len(v)} for n,v in assets.items()},
        'entrypoint':'Private loader.load_helpers + channel.inventory(config,helper) in the existing selected process; no install/probe or network operation',
        'actual_role_or_transport_authenticated':False,'whole_check_verified':False}


def review_channel_inventory(raw,prepared,*,env):
    try:
        _,expected=prepare_channel_inventory(env=env,context=prepared['input']['context'],network_namespace=prepared['input']['network_namespace'],
            session=prepared['input']['session'],target_sha256=prepared['target_sha256'],plan_sha256=prepared['plan_sha256'],attempt_sha256=prepared['attempt_sha256'])
    except (KeyError,TypeError):raise ValueError('C_CHANNEL_PREPARATION_REQUIRED') from None
    if prepared!=expected:raise ValueError('C_CHANNEL_PREPARATION_CHANGED')
    value=strict_json(raw,limit=2*1024**2);config=prepared['input']
    fields={'schema','session','context','network_namespace','input_sha256','source_sha256','helper_sha256',
        'started_monotonic_ns','finished_monotonic_ns','original_metadata_sha256','socket_fd_map_stable','unmatched_socket_fd_count',
        'sockets','shared_memory_maps','scope','peer_UID_or_TLS_verified','connection_or_consumption_effect_verified',
        'flow_policy_or_independent_receipt_verified','actual_worker_role_verified','whole_check_verified'}
    digest=lambda x:type(x) is str and re.fullmatch('[0-9a-f]{64}',x) is not None
    integer=lambda x:type(x) is int and 0<=x<2**64
    if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-sglang-current-channel-inventory/1'
            or any(value[k]!=config[k] for k in ('session','context','network_namespace','helper_sha256'))
            or value['input_sha256']!=sha256_hex(canonical_json(config))
            or value['source_sha256']!=prepared['assets']['channel_inventory_agent.py']['sha256']
            or any(value[k] is not False for k in ('peer_UID_or_TLS_verified','connection_or_consumption_effect_verified',
                'flow_policy_or_independent_receipt_verified','actual_worker_role_verified','whole_check_verified'))
            or type(value['socket_fd_map_stable']) is not bool or not integer(value['unmatched_socket_fd_count'])
            or any(not integer(value[k]) for k in ('started_monotonic_ns','finished_monotonic_ns'))
            or value['started_monotonic_ns']>value['finished_monotonic_ns']
            or type(value['original_metadata_sha256']) is not dict or set(value['original_metadata_sha256'])!={'unix','tcp','tcp6','maps'}
            or any(not digest(h) for h in value['original_metadata_sha256'].values())
            or value['scope']!='selected current process fd/network namespace and mapped SHM metadata'
            or any(type(value[k]) is not list or len(value[k])>4096 for k in ('sockets','shared_memory_maps'))):
        raise ValueError('C_CHANNEL_ORIGINAL_SCOPE_INVALID')
    seen=set()
    for row in value['sockets']:
        if (type(row) is not dict or row.get('kind') not in {'unix','tcp','tcp6'} or not integer(row.get('inode')) or row['inode']==0
                or (row['kind'],row['inode']) in seen or type(row.get('fds')) is not list or not row['fds']
                or any(not integer(fd) or fd>=2**31 for fd in row['fds']) or row['fds']!=sorted(set(row['fds'])) or not integer(row.get('state'))):
            raise ValueError('C_CHANNEL_SOCKET_METADATA_INVALID')
        seen.add((row['kind'],row['inode']))
        if row['kind']=='unix':
            if (set(row)!={'kind','inode','fds','socket_type','socket_kind','state','path_sha256','path_class'}
                    or not integer(row['socket_type'])
                    or row['socket_kind'] not in {'stream','dgram','seqpacket','unknown'}
                    or row['path_sha256'] is not None and not digest(row['path_sha256'])
                    or row['path_class'] not in {'pathname','abstract','unnamed'}
                    or (row['path_class']=='unnamed')!=(row['path_sha256'] is None)):raise ValueError('C_CHANNEL_SOCKET_METADATA_INVALID')
        else:
            if set(row)!={'kind','inode','fds','state','local','peer'}:raise ValueError('C_CHANNEL_SOCKET_METADATA_INVALID')
            for key in ('local','peer'):
                e=row[key]
                if type(e) is not dict or set(e)!={'endpoint_sha256','port'} or not digest(e['endpoint_sha256']) or not integer(e['port']) or e['port']>65535:
                    raise ValueError('C_CHANNEL_SOCKET_METADATA_INVALID')
    for row in value['shared_memory_maps']:
        if (type(row) is not dict or set(row)!={'path_sha256','inode','mapping_bytes','mapping_permissions'}
                or not digest(row['path_sha256']) or not integer(row['inode']) or not integer(row['mapping_bytes'])
                or type(row['mapping_permissions']) is not str or re.fullmatch('[r-][w-][x-][ps]',row['mapping_permissions']) is None):
            raise ValueError('C_CHANNEL_SHM_METADATA_INVALID')
    return {'schema':'guard-sglang-channel-review/1','original_sha256':sha256_hex(raw),'inventory':value,
        'current_process_metadata_read':True,'whole_channel_inventory_complete':False,
        'requires':['actual source/role and complete channel roster','existing IPC protocol/approved peer access and consumption originals',
            'each real TLS hop/termination and independent receipt','actual flow channel/policy revision/loss and endpoint hash match'],
        'whole_check_verified':False}
