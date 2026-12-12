"""Selected current Unix FD credential snapshots; no connect/payload/flags IO.

SO_PEERCRED is a kernel credential snapshot, including socketpair/connection
creation semantics. It does not authenticate the current logical protocol peer.
Path owner metadata, endpoint class and policy-subject classification are added
for already selected FDs only. The raw policy paths never enter the recording;
the agent stores hashes and metadata. No other PID's environment, command line,
memory or descriptor contents are read.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys
import time
import types

INPUT='guard-sglang-selected-channel-peer-input/2'
RECORD='guard-sglang-selected-channel-peer-recording/2'
HASH=re.compile('[0-9a-f]{64}')


def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(value): return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def _load(path, expected):
    path = Path(path)
    if (type(expected) is not str or re.fullmatch('[0-9a-f]{64}', expected) is None
            or not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents))):
        raise ValueError('C_PEER_IMMUTABLE_SOURCE_REQUIRED')
    identity = lambda s: tuple(getattr(s, 'st_' + k) for k in ('dev', 'ino', 'mode', 'uid', 'gid', 'size', 'mtime_ns', 'ctime_ns'))
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 2 * 1024**2:
        raise ValueError('C_PEER_IMMUTABLE_SOURCE_REQUIRED')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        first = os.fstat(stream.fileno())
        if identity(first) != identity(before): raise ValueError('C_PEER_SOURCE_CHANGED')
        raw = stream.read(2 * 1024**2 + 1)
        after = os.fstat(stream.fileno())
    if (identity(first) != identity(after) or identity(before) != identity(path.lstat())
            or len(raw) != before.st_size or sha(raw) != expected):
        raise ValueError('C_PEER_SOURCE_CHANGED')
    module = types.ModuleType('_sglang_private_' + path.stem); module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(module))
    return module


def validate(parameters):
    if (type(parameters) is not dict or set(parameters) != {'schema', 'channel_input', 'selected_fds',
            'inventory_source_sha256', 'policy'}
            or parameters['schema'] != INPUT
            or type(parameters['channel_input']) is not dict or type(parameters['selected_fds']) is not list
            or not 1 <= len(parameters['selected_fds']) <= 32
            or any(type(fd) is not int or not 0 <= fd < 2**31 for fd in parameters['selected_fds'])
            or parameters['selected_fds'] != sorted(set(parameters['selected_fds']))
            or type(parameters['inventory_source_sha256']) is not str
            or re.fullmatch('[0-9a-f]{64}', parameters['inventory_source_sha256']) is None):
        raise ValueError('C_PEER_SELECTED_INPUT_REQUIRED')
    policy = parameters['policy']
    if (type(policy) is not dict or set(policy) != {'protected_paths_sha256', 'allowed_ipc_uids'}
            or type(policy['protected_paths_sha256']) is not list or len(policy['protected_paths_sha256']) > 8
            or policy['protected_paths_sha256'] != sorted(set(policy['protected_paths_sha256']))
            or any(type(v) is not str or HASH.fullmatch(v) is None for v in policy['protected_paths_sha256'])
            or type(policy['allowed_ipc_uids']) is not list or len(policy['allowed_ipc_uids']) > 16
            or policy['allowed_ipc_uids'] != sorted(set(policy['allowed_ipc_uids']))
            or any(type(v) is not int or not 0 <= v < 2**31 for v in policy['allowed_ipc_uids'])):
        raise ValueError('C_PEER_POLICY_SCOPE_REQUIRED')
    return parameters


def _unix_paths():
    with open('/proc/self/net/unix', 'rb') as stream:
        raw = stream.read(2 * 1024**2 + 1)
    if len(raw) > 2 * 1024**2:
        raise ValueError('C_PEER_NATIVE_TABLE_BOUND')
    lines = raw.decode('utf-8', errors='surrogateescape').splitlines()
    if not lines or lines[0].split() != ['Num', 'RefCount', 'Protocol', 'Flags', 'Type', 'St', 'Inode', 'Path']:
        raise ValueError('C_PEER_NATIVE_UNIX_HEADER_REQUIRED')
    result = {}
    for line in lines[1:]:
        parts = line.split(None, 7)
        if len(parts) < 7:
            raise ValueError('C_PEER_NATIVE_UNIX_ROW_INVALID')
        result[int(parts[6])] = parts[7] if len(parts) == 8 else None
    return result


def _owner(path):
    if path is None or path.startswith('@'):
        return None, 'not_applicable'
    try:
        before = os.lstat(path)
        if not stat.S_ISSOCK(before.st_mode) or stat.S_ISLNK(before.st_mode):
            return None, 'unavailable'
        after = os.lstat(path)
    except OSError:
        return None, 'unavailable'
    identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_ctime_ns)
    if identity(before) != identity(after):
        return None, 'unavailable'
    return {'uid': before.st_uid, 'gid': before.st_gid, 'mode': stat.S_IMODE(before.st_mode),
        'device': before.st_dev, 'inode': before.st_ino}, 'present'


def _subject(uid, allowed):
    return 'allowed' if uid in allowed else 'denied'


def collect(parameters, *, inventory_path, helper_path):
    validate(parameters)
    if (sys.platform != 'linux' or os.name != 'posix' or ctypes.sizeof(ctypes.c_int) != 4
            or socket.SOL_SOCKET != 1 or getattr(socket, 'SO_PEERCRED', None) != 17):
        raise ValueError('C_PEER_LINUX_UCRED_ABI_REQUIRED')
    config = parameters['channel_input']
    inventory_agent = _load(inventory_path, parameters['inventory_source_sha256'])
    helper = _load(helper_path, config.get('helper_sha256'))
    started = time.monotonic_ns()
    inventory = inventory_agent.inventory(config, helper)
    if len(canonical(inventory)) > 2 * 1024**2:
        raise ValueError('C_PEER_INVENTORY_BOUND')
    policy = parameters['policy']
    protected = set(policy['protected_paths_sha256'])
    allowed = set(policy['allowed_ipc_uids'])
    paths = _unix_paths()
    class UCred(ctypes.Structure):
        _fields_ = [('pid', ctypes.c_int), ('uid', ctypes.c_uint), ('gid', ctypes.c_uint)]
    if ctypes.sizeof(UCred) != 12: raise ValueError('C_PEER_LINUX_UCRED_ABI_REQUIRED')
    libc = ctypes.CDLL(None, use_errno=True)
    get = libc.getsockopt
    get.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint)]
    get.restype = ctypes.c_int
    rows = []
    for fd in parameters['selected_fds']:
        lo = time.monotonic_ns(); matches = [r for r in inventory['sockets'] if r['kind'] == 'unix' and fd in r['fds']]
        row = {'fd': fd, 'inode': matches[0]['inode'] if len(matches) == 1 else None,
            'read_state': 'FD_NOT_IN_UNIX_INVENTORY', 'peer': None}
        if len(matches) == 1:
            match = matches[0]
            raw_path = paths.get(match['inode'])
            if match['path_sha256'] is not None and (raw_path is None
                    or sha(raw_path.encode('utf-8', errors='surrogateescape')) != match['path_sha256']):
                raise ValueError('C_PEER_CHANNEL_PATH_CHANGED')
            owner, owner_state = _owner(raw_path)
            row['channel'] = {'kind': 'unix', 'socket_type': match['socket_type'],
                'socket_kind': match['socket_kind'], 'state': match['state'],
                'path_sha256': match['path_sha256'], 'path_class': match['path_class'],
                'protected': match['path_sha256'] in protected if match['path_sha256'] is not None else False}
            row['owner'] = owner; row['owner_state'] = owner_state
            try:
                before = os.fstat(fd)
                if not stat.S_ISSOCK(before.st_mode) or before.st_ino != row['inode']:
                    raise OSError
                value = UCred(); size = ctypes.c_uint(ctypes.sizeof(value))
                status = get(fd, socket.SOL_SOCKET, socket.SO_PEERCRED, ctypes.byref(value), ctypes.byref(size))
                after = os.fstat(fd)
                if (before.st_dev, before.st_ino, before.st_mode) != (after.st_dev, after.st_ino, after.st_mode):
                    raise OSError
                row['read_state'] = 'KERNEL_PEER_UNAVAILABLE'
                if status == 0 and size.value == 12 and value.pid > 0 and value.uid < 2**32 - 1 and value.gid < 2**32 - 1:
                    row.update(read_state='KERNEL_PEER_RETURNED', peer={'pid': value.pid, 'uid': value.uid, 'gid': value.gid})
            except OSError:
                row.update(read_state='FD_CHANGED_OR_UNAVAILABLE', peer=None)
        else:
            row['channel'] = None; row['owner'] = None; row['owner_state'] = 'unavailable'
        row['namespace'] = {'network': config['network_namespace'],
            'mount': config['context']['mount_namespace_inode']}
        row['subjects'] = {'role': ('peer' if row['read_state'] == 'KERNEL_PEER_RETURNED'
                and row['channel'] and row['channel']['state'] == 3 else
                'creator' if row['read_state'] == 'KERNEL_PEER_RETURNED' else 'none'),
            'peer': (_subject(row['peer']['uid'], allowed)
                if type(row['peer']) is dict else 'not_applicable' if row['read_state'] == 'KERNEL_PEER_UNAVAILABLE'
                else 'unknown'),
            'owner': (_subject(row['owner']['uid'], allowed) if type(row['owner']) is dict
                else 'not_applicable' if row['owner_state'] == 'not_applicable' else 'unknown'),
            'policy': ('protected' if row['channel'] and row['channel']['protected']
                else 'unprotected' if row['channel'] is not None else 'unknown')}
        rows.append({**row, 'interval_ns': [lo, time.monotonic_ns()]})
    if helper.context() != config['context'] or os.stat('/proc/self/ns/net').st_ino != config['network_namespace']:
        raise ValueError('C_PEER_PROCESS_SCOPE_CHANGED')
    return {'schema': RECORD, 'input_sha256': sha(canonical(parameters)),
        'peer_source_sha256': sha(Path(__file__).read_bytes()), 'inventory': inventory, 'rows': rows,
        'started_ns': started, 'finished_ns': time.monotonic_ns(), 'producer_authenticated': False,
        'worker_role_authenticated': False, 'logical_protocol_peer_verified': False,
        'authorization_or_consumption_effect_verified': False, 'whole_check_verified': False}
