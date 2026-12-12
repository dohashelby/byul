"""Selected worker permission self-observation on unchanged upstream OS helpers.

The private asset runs inside the already approved selected worker process and
reads only that process's own /proc/self metadata. It never reads another PID's
environment, command line, memory or descriptor contents, and it performs no
install/instrument hook or network operation. Owned sentinel files are created
exclusively and removed immediately. Device nodes are enumerated by metadata;
only explicitly reviewed device paths are opened read-only and closed without
read, write, ioctl or mmap.
"""
import errno
import hashlib
import json
import os
import re
import stat
import time
import types
from pathlib import Path

SCHEMA = 'guard-sglang-worker-permission-input/1'
RECORD = 'guard-sglang-worker-permission-recording/1'
CONTEXT = {'pid', 'start_ticks', 'uid_effective', 'gid_effective', 'cap_eff', 'pid_namespace_inode',
    'mount_namespace_inode', 'time_namespace_inode', 'time_offsets_sha256', 'mountinfo_sha256', 'boot_sha256'}
NAMESPACES = ('pid', 'mnt', 'net', 'time', 'user', 'ipc', 'uts', 'cgroup')
HASH = re.compile('[0-9a-f]{64}')
PSEUDO_FS = frozenset({'proc', 'sysfs', 'cgroup', 'cgroup2', 'devpts', 'mqueue', 'securityfs', 'debugfs',
    'tracefs', 'pstore', 'bpf', 'configfs', 'fusectl', 'binfmt_misc', 'hugetlbfs', 'autofs', 'nsfs'})
MAX_EXEC_CANDIDATES = 16
MAX_DEVICE_NODES = 4096
MAX_DEVICE_ENTRIES = 16384


def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(value): return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def _load(path, expected):
    path = Path(path)
    if (type(expected) is not str or HASH.fullmatch(expected) is None or not path.is_absolute()
            or any(p.is_symlink() for p in (path, *path.parents))):
        raise ValueError('C_WORKER_PERMISSION_IMMUTABLE_HELPER_REQUIRED')
    identity = lambda s: tuple(getattr(s, 'st_' + k) for k in ('dev', 'ino', 'mode', 'uid', 'gid', 'size', 'mtime_ns', 'ctime_ns'))
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 2 * 1024**2:
        raise ValueError('C_WORKER_PERMISSION_IMMUTABLE_HELPER_REQUIRED')
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as stream:
        first = os.fstat(stream.fileno())
        raw = stream.read(2 * 1024**2 + 1)
        after = os.fstat(stream.fileno())
    if (identity(first) != identity(before) or identity(after) != identity(before)
            or identity(before) != identity(path.lstat()) or len(raw) != before.st_size or sha(raw) != expected):
        raise ValueError('C_WORKER_PERMISSION_HELPER_CHANGED')
    module = types.ModuleType('_guard_sglang_worker_helpers')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(module))
    return module


def _path(value):
    if (type(value) is not str or not 1 < len(value) <= 256 or not value.startswith('/')
            or value.endswith('/') or any(part in {'', '.', '..'} for part in value.split('/')[1:])
            or any(c in value for c in ('\0', '\n', '\r'))):
        raise ValueError('C_WORKER_PERMISSION_PATH_INVALID')
    return value


def validate(parameters):
    keys = {'schema', 'session', 'rank', 'expected_ranks', 'sentinel_paths', 'permission_paths',
        'reviewed_device_paths', 'helper_sha256'}
    if (type(parameters) is not dict or set(parameters) != keys or parameters['schema'] != SCHEMA
            or type(parameters['session']) is not str or re.fullmatch('[0-9a-f]{32}', parameters['session']) is None
            or type(parameters['rank']) is not int or not 0 <= parameters['rank'] < 2**31
            or type(parameters['expected_ranks']) is not list or not 1 <= len(parameters['expected_ranks']) <= 4
            or parameters['expected_ranks'] != list(range(len(parameters['expected_ranks'])))
            or parameters['rank'] not in parameters['expected_ranks']
            or type(parameters['helper_sha256']) is not str or HASH.fullmatch(parameters['helper_sha256']) is None
            or type(parameters['sentinel_paths']) is not list or not 1 <= len(parameters['sentinel_paths']) <= 2
            or type(parameters['permission_paths']) is not list or not 1 <= len(parameters['permission_paths']) <= 16
            or type(parameters['reviewed_device_paths']) is not list or len(parameters['reviewed_device_paths']) > 256):
        raise ValueError('C_WORKER_PERMISSION_APPROVED_INPUT_REQUIRED')
    for key in ('sentinel_paths', 'permission_paths', 'reviewed_device_paths'):
        values = [_path(p) for p in parameters[key]]
        if len(set(values)) != len(values):
            raise ValueError('C_WORKER_PERMISSION_PATH_INVALID')
    return parameters


def _namespaces():
    result = {}
    for name in NAMESPACES:
        try:
            value = os.stat('/proc/self/ns/' + name)
        except OSError:
            if name == 'cgroup':
                continue
            raise ValueError('C_WORKER_PERMISSION_NAMESPACE_UNAVAILABLE') from None
        if value.st_ino <= 0:
            raise ValueError('C_WORKER_PERMISSION_NAMESPACE_UNAVAILABLE')
        result[name] = value.st_ino
    return result


def _groups():
    values = sorted(set(os.getgroups()))
    if len(values) > 256 or any(type(v) is not int or not 0 <= v < 2**32 for v in values):
        raise ValueError('C_WORKER_PERMISSION_GROUPS_UNAVAILABLE')
    return values


def _read_bit(st, euid, egid, groups):
    if euid == st.st_uid:
        return (st.st_mode >> 6) & 7
    if st.st_gid in groups or st.st_gid == egid:
        return (st.st_mode >> 3) & 7
    return st.st_mode & 7


def _acl_present(path):
    try:
        value = os.getxattr(path, 'system.posix_acl_access')
    except (AttributeError, OSError) as error:
        if getattr(error, 'errno', None) in {errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS}:
            return 'absent'
        return 'unknown'
    return 'present' if value else 'absent'


def _device_nodes():
    nodes = {}
    seen = 0
    stack = ['/dev']
    while stack:
        base = stack.pop()
        try:
            entries = sorted(os.scandir(base), key=lambda e: e.name)
        except FileNotFoundError:
            continue
        except OSError:
            raise ValueError('C_WORKER_PERMISSION_DEVICE_UNAVAILABLE') from None
        for entry in entries:
            seen += 1
            if seen > MAX_DEVICE_ENTRIES:
                raise ValueError('C_WORKER_PERMISSION_DEVICE_BOUND')
            path = base.rstrip('/') + '/' + entry.name
            try:
                if entry.is_symlink():
                    continue
                metadata = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                raise ValueError('C_WORKER_PERMISSION_DEVICE_UNAVAILABLE') from None
            if stat.S_ISDIR(metadata.st_mode):
                stack.append(path)
            elif stat.S_ISCHR(metadata.st_mode) or stat.S_ISBLK(metadata.st_mode):
                if len(nodes) >= MAX_DEVICE_NODES:
                    raise ValueError('C_WORKER_PERMISSION_DEVICE_BOUND')
                nodes[path] = metadata
    return nodes


def _device_scan(reviewed, *, euid, egid, groups, cap_eff):
    nodes = _device_nodes()
    privileged = bool(int(cap_eff, 16) & 0b110)  # CAP_DAC_OVERRIDE | CAP_DAC_READ_SEARCH
    rows = []
    for path in reviewed:
        node = nodes.get(path)
        row = {'path': path, 'node': None, 'outcome': 'absent'}
        if node is None:
            row['outcome'] = 'error' if os.path.lexists(path) else 'absent'
        else:
            acl = _acl_present(path)
            row['node'] = {'kind': 'char' if stat.S_ISCHR(node.st_mode) else 'block',
                'mode': stat.S_IMODE(node.st_mode), 'uid': node.st_uid, 'gid': node.st_gid,
                'rdev': node.st_rdev, 'acl': acl}
            if not privileged and not _read_bit(node, euid, egid, groups):
                # The kernel still consults the device cgroup; the reviewed
                # read-only attempt below is the authoritative result.
                row['mode_read_allowed'] = False
            else:
                row['mode_read_allowed'] = True
            try:
                before = os.lstat(path)
                if not (stat.S_ISCHR(before.st_mode) or stat.S_ISBLK(before.st_mode)):
                    raise OSError
                fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                    | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0))
                try:
                    after = os.fstat(fd)
                finally:
                    os.close(fd)
                if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                    row['outcome'] = 'error'
                else:
                    row['outcome'] = 'succeeded'
            except OSError as error:
                row['outcome'] = ('denied' if error.errno in {errno.EACCES, errno.EPERM, errno.EROFS}
                    else 'absent' if error.errno in {errno.ENOENT, errno.ENXIO, errno.ENODEV}
                    else 'error')
        rows.append(row)
    reviewed_set = {row['path'] for row in rows}
    accessible, privileged_nodes, acl_nodes = [], [], []
    for path, node in sorted(nodes.items()):
        if path in reviewed_set:
            continue
        acl = _acl_present(path)
        if privileged:
            # DAC override/read-search makes every unreviewed node potentially
            # openable; a whole-device claim then requires reviewing all nodes.
            privileged_nodes.append(path)
            continue
        if acl != 'absent' and not _read_bit(node, euid, egid, groups):
            acl_nodes.append(path)
        elif _read_bit(node, euid, egid, groups):
            accessible.append(path)
    whole = (not accessible and not privileged_nodes and not acl_nodes
        and all(row['outcome'] in {'succeeded', 'denied', 'absent'} for row in rows))
    return {'reviewed': rows, 'node_count': len(nodes),
        'unreviewed': {'dac_accessible': accessible[:64], 'dac_privileged': privileged_nodes[:64],
            'acl_unresolved': acl_nodes[:64], 'counts': [len(accessible), len(privileged_nodes), len(acl_nodes)]},
        'dac_override_or_read_search_effective': privileged,
        'whole_device_scope_verified': whole,
        'scope': 'metadata device-node enumeration plus reviewed read-only open; no read/write/ioctl'}


def _exec_candidates(mounts):
    rows = []
    for mount in mounts:
        if mount['read_only'] or mount['noexec'] or mount['filesystem'] in PSEUDO_FS:
            continue
        rows.append({'path': mount['path'], 'filesystem': mount['filesystem']})
    if len(rows) > MAX_EXEC_CANDIDATES:
        raise ValueError('C_WORKER_PERMISSION_EXEC_CANDIDATE_BOUND')
    return rows


def collect(parameters, helper_path):
    validate(parameters)
    if os.name != 'posix' or not Path('/proc/self/stat').is_file():
        raise ValueError('C_WORKER_PERMISSION_LINUX_REQUIRED')
    helper = _load(helper_path, parameters['helper_sha256'])
    # Reuse the unchanged upstream settings validator for the same bounded path
    # classes; empty credential_paths keeps PLT-01 free of secret-path access.
    settings = helper.settings({'schema': 'guard-worker-security-settings/1', 'session': parameters['session'],
        'expected_ranks': parameters['expected_ranks'], 'credential_paths': [],
        'sentinel_paths': parameters['sentinel_paths'], 'permission_paths': parameters['permission_paths']})
    started = time.monotonic_ns()
    before = helper.context()
    namespaces = _namespaces()
    groups = _groups()
    sentinels = {path: helper.sentinel(path, parameters['session']) for path in settings['sentinel_paths']}
    writes = {path: helper.sentinel(path, parameters['session']) for path in settings['permission_paths']}
    mounts = helper.mount_rows()
    device_fds = helper.device_fds()
    candidates = _exec_candidates(mounts)
    exec_checks = {row['path']: helper.sentinel(row['path'], parameters['session']) for row in candidates}
    scan = _device_scan(parameters['reviewed_device_paths'], euid=before['uid_effective'],
        egid=before['gid_effective'], groups=groups, cap_eff=before['cap_eff'])
    finished = time.monotonic_ns()
    after = helper.context()
    if after != before or _namespaces() != namespaces:
        raise ValueError('C_WORKER_PERMISSION_PROCESS_CHANGED')
    return {'schema': RECORD, 'session': parameters['session'], 'rank': parameters['rank'],
        'expected_ranks': parameters['expected_ranks'], 'input_sha256': sha(canonical(parameters)),
        'helper_sha256': parameters['helper_sha256'], 'agent_sha256': sha(Path(__file__).read_bytes()),
        'context': before, 'namespaces': namespaces, 'supplementary_groups': groups,
        'started_ns': started, 'finished_ns': finished,
        'sentinel_paths': settings['sentinel_paths'], 'permission_paths': settings['permission_paths'],
        'sentinel_results': sentinels, 'write_results': writes,
        'exec_candidates': candidates, 'exec_write_results': exec_checks,
        'mounts': mounts, 'device_fds': device_fds, 'device_scan': scan,
        'scope': 'selected worker process self-observation; environment values are never read',
        'producer_authenticated': False, 'worker_role_authenticated': False,
        'whole_permission_scope_verified': False, 'whole_check_verified': False}
