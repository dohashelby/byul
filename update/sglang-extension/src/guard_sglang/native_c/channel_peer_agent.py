"""Selected current Unix FD credential snapshots; no connect/payload/flags IO.

SO_PEERCRED is a kernel credential snapshot, including socketpair/connection
creation semantics. It does not authenticate the current logical protocol peer.
This opt-in deployment asset uses only Python's standard library.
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
    if (type(parameters) is not dict or set(parameters) != {'schema', 'channel_input', 'selected_fds', 'inventory_source_sha256'}
            or parameters['schema'] != 'guard-sglang-selected-channel-peer-input/1'
            or type(parameters['channel_input']) is not dict or type(parameters['selected_fds']) is not list
            or not 1 <= len(parameters['selected_fds']) <= 32
            or any(type(fd) is not int or not 0 <= fd < 2**31 for fd in parameters['selected_fds'])
            or parameters['selected_fds'] != sorted(set(parameters['selected_fds']))
            or type(parameters['inventory_source_sha256']) is not str
            or re.fullmatch('[0-9a-f]{64}', parameters['inventory_source_sha256']) is None):
        raise ValueError('C_PEER_SELECTED_INPUT_REQUIRED')
    return parameters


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
        rows.append({**row, 'interval_ns': [lo, time.monotonic_ns()]})
    if helper.context() != config['context'] or os.stat('/proc/self/ns/net').st_ino != config['network_namespace']:
        raise ValueError('C_PEER_PROCESS_SCOPE_CHANGED')
    return {'schema': 'guard-sglang-selected-channel-peer-recording/1', 'input_sha256': sha(canonical(parameters)),
        'peer_source_sha256': sha(Path(__file__).read_bytes()), 'inventory': inventory, 'rows': rows,
        'started_ns': started, 'finished_ns': time.monotonic_ns(), 'producer_authenticated': False,
        'logical_protocol_peer_verified': False, 'authorization_or_consumption_effect_verified': False,
        'whole_check_verified': False}
