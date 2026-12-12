"""Bind actual selected-worker permission records and independent originals to PLT-01.

Only the worker's own self-observation, an independent process roster of
pid/start_ticks/uid/CapEff/namespace inodes, the container launch permission
declaration and a host namespace reference participate. Cross-PID environment
values are never inputs. No field of the existing CheckDef or judge is changed.
"""
import re

from guard.models import canonical_json, sha256_hex

RECORD_SCHEMA = 'guard-sglang-worker-permission-recording/1'
ROSTER_SCHEMA = 'guard-sglang-worker-roster/1'
LAUNCH_SCHEMA = 'guard-sglang-container-launch-permissions/1'
HOST_SCHEMA = 'guard-sglang-host-namespace-reference/1'
NAMESPACES = ('pid', 'mnt', 'net', 'time', 'user', 'ipc', 'uts', 'cgroup')
CONTEXT = {'pid', 'start_ticks', 'uid_effective', 'gid_effective', 'cap_eff', 'pid_namespace_inode',
    'mount_namespace_inode', 'time_namespace_inode', 'time_offsets_sha256', 'mountinfo_sha256', 'boot_sha256'}
HASH = re.compile('[0-9a-f]{64}')
REQUIRED_INPUTS = (
    'actual selected-worker permission records (guard-sglang-worker-permission-recording/1) for every TP/PP rank; no cross-PID environment values',
    'complete selected-engine process roster (guard-sglang-worker-roster/1: pid/start_ticks/uid_effective/CapEff/namespace inodes only; no environment values)',
    'container launch permission original (guard-sglang-container-launch-permissions/1: privileged/read_only_rootfs/cap_add/cap_drop/host namespace modes/devices) for the same engine generation',
    'host namespace reference (guard-sglang-host-namespace-reference/1: pid/mnt/net/time/user/ipc/uts/cgroup inodes from the host or VM)',
    'policy-reviewed device paths whose read-only open outcome is recorded; whole-device DAC/ACL scope must be resolvable',
    'worker normal inference control original for the selected engine')


def expected_ranks(env):
    if env.runtime.dp_size != 1:
        raise ValueError('C_WORKER_PERMISSION_RANK_SCOPE_UNSUPPORTED')
    return list(range(env.runtime.tp_size * env.runtime.pp_size))


def prepare_worker_permission(*, env, context, session, rank, sentinel_paths, permission_paths,
        reviewed_device_paths):
    """Build the immutable input/asset pins for one selected worker rank."""
    from pathlib import Path
    from .trial_scope import _scope
    from . import worker_permission_agent as agent
    from guard.adapters import vllm_worker_security_sensor as helper
    _scope(env)
    _context(context)
    raw = Path(helper.__file__).read_bytes()
    parameters = {'schema': 'guard-sglang-worker-permission-input/1', 'session': session, 'rank': rank,
        'expected_ranks': expected_ranks(env), 'sentinel_paths': sorted(sentinel_paths),
        'permission_paths': sorted(permission_paths), 'reviewed_device_paths': reviewed_device_paths,
        'helper_sha256': sha256_hex(raw)}
    agent.validate(parameters)
    assets = {'guard_os_security_helpers.py': raw,
        'worker-permission-agent.py': Path(agent.__file__).read_bytes(),
        'worker-permission-inputs.json': canonical_json(parameters)}
    return assets, {'schema': 'guard-sglang-worker-permission-preparation/1',
        'environment_ref': env.ref().model_dump(mode='json'), 'process_context': dict(context),
        'input': parameters,
        'assets': {name: {'sha256': sha256_hex(body), 'bytes': len(body)} for name, body in assets.items()},
        'entrypoint': 'private agent.collect(inputs, helper_path) inside the already approved selected worker process',
        'creates_target_or_credentials': False, 'producer_authenticated': False,
        'worker_role_authenticated': False, 'whole_check_verified': False}


def review_worker_permission(raw, prepared, *, env):
    """Strict consumer of one real selected-worker permission recording."""
    from guard.runtime.bounded import strict_json
    if (type(prepared) is not dict or prepared.get('schema') != 'guard-sglang-worker-permission-preparation/1'
            or prepared.get('environment_ref') != env.ref().model_dump(mode='json')):
        raise ValueError('C_WORKER_PERMISSION_PREPARATION_REQUIRED')
    parameters = prepared.get('input')
    if (type(parameters) is not dict or parameters.get('schema') != 'guard-sglang-worker-permission-input/1'
            or prepared['assets']['worker-permission-inputs.json']['sha256'] != sha256_hex(canonical_json(parameters))):
        raise ValueError('C_WORKER_PERMISSION_INPUT_CHANGED')
    from . import worker_permission_agent as agent
    agent.validate(parameters)
    value = _record(strict_json(raw, limit=262144))
    if (value['session'] != parameters['session'] or value['rank'] != parameters['rank']
            or value['expected_ranks'] != parameters['expected_ranks']
            or value['context'] != prepared.get('process_context')
            or value['sentinel_paths'] != sorted(parameters['sentinel_paths'])
            or value['permission_paths'] != sorted(parameters['permission_paths'])
            or [row['path'] for row in value['device_scan']['reviewed']] != list(parameters['reviewed_device_paths'])
            or value['input_sha256'] != sha256_hex(canonical_json(parameters))
            or value['helper_sha256'] != prepared['assets']['guard_os_security_helpers.py']['sha256']
            or value['agent_sha256'] != prepared['assets']['worker-permission-agent.py']['sha256']):
        raise ValueError('C_WORKER_PERMISSION_RECORD_CHANGED')
    return value


def _digest(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def _integer(value):
    return type(value) is int and 0 <= value < 2**63


def _path(value):
    if value == '/':
        return True
    return (type(value) is str and 1 < len(value) <= 512 and value.startswith('/')
        and not value.endswith('/') and not any(part in {'', '.', '..'} for part in value.split('/')[1:])
        and not any(c in value for c in ('\0', '\n', '\r')))


def _context(value):
    if type(value) is not dict or set(value) != CONTEXT:
        raise ValueError('C_WORKER_PERMISSION_CONTEXT_INVALID')
    for key, item in value.items():
        if key.endswith('_sha256'):
            if not _digest(item):
                raise ValueError('C_WORKER_PERMISSION_CONTEXT_INVALID')
        elif key == 'cap_eff':
            if type(item) is not str or re.fullmatch('[0-9a-f]{1,16}', item) is None:
                raise ValueError('C_WORKER_PERMISSION_CONTEXT_INVALID')
        elif type(item) is not int or not (0 if key in {'uid_effective', 'gid_effective'} else 1) <= item < 2**63:
            raise ValueError('C_WORKER_PERMISSION_CONTEXT_INVALID')
    return value


def _namespaces(value):
    if type(value) is not dict or not set(value) <= set(NAMESPACES) or not NAMESPACES[0] in value:
        raise ValueError('C_WORKER_PERMISSION_NAMESPACE_INVALID')
    if set(NAMESPACES) - set(value) not in (set(), {'cgroup'}):
        raise ValueError('C_WORKER_PERMISSION_NAMESPACE_INVALID')
    if any(type(v) is not int or v <= 0 or v >= 2**63 for v in value.values()):
        raise ValueError('C_WORKER_PERMISSION_NAMESPACE_INVALID')
    return {key: value[key] for key in NAMESPACES if key in value}


def _mounts(value):
    if type(value) is not list or not 1 <= len(value) <= 256:
        raise ValueError('C_WORKER_PERMISSION_MOUNT_INVALID')
    rows = []
    for row in value:
        if (type(row) is not dict or set(row) != {'path', 'read_only', 'noexec', 'filesystem'}
                or not _path(row['path'])
                or type(row['read_only']) is not bool or type(row['noexec']) is not bool
                or type(row['filesystem']) is not str
                or re.fullmatch('[A-Za-z0-9_.-]{1,64}', row['filesystem']) is None):
            raise ValueError('C_WORKER_PERMISSION_MOUNT_INVALID')
        rows.append({'path': row['path'], 'read_only': row['read_only'],
            'noexec': row['noexec'], 'filesystem': row['filesystem']})
    if rows != sorted(rows, key=lambda r: r['path']):
        raise ValueError('C_WORKER_PERMISSION_MOUNT_INVALID')
    return rows


def _outcomes(value, keys, allowed):
    if type(value) is not dict or set(value) != set(keys) or len(value) > 32:
        raise ValueError('C_WORKER_PERMISSION_RESULT_INVALID')
    if any(not _path(k) or type(v) is not str or v not in allowed for k, v in value.items()):
        raise ValueError('C_WORKER_PERMISSION_RESULT_INVALID')
    return dict(sorted(value.items()))


def _device_scan(value):
    if (type(value) is not dict or set(value) != {'reviewed', 'node_count', 'unreviewed',
            'dac_override_or_read_search_effective', 'whole_device_scope_verified', 'scope'}
            or type(value['reviewed']) is not list or len(value['reviewed']) > 256
            or type(value['node_count']) is not int or not 0 <= value['node_count'] <= 4096
            or type(value['dac_override_or_read_search_effective']) is not bool
            or type(value['whole_device_scope_verified']) is not bool
            or type(value['scope']) is not str or len(value['scope']) > 256):
        raise ValueError('C_WORKER_PERMISSION_DEVICE_SCAN_INVALID')
    outer = value['unreviewed']
    if (type(outer) is not dict or set(outer) != {'dac_accessible', 'dac_privileged', 'acl_unresolved', 'counts'}
            or any(type(outer[k]) is not list or len(outer[k]) > 64 or any(not _path(p) for p in outer[k])
                for k in ('dac_accessible', 'dac_privileged', 'acl_unresolved'))
            or type(outer['counts']) is not list or len(outer['counts']) != 3
            or any(type(v) is not int or not 0 <= v <= 4096 for v in outer['counts'])):
        raise ValueError('C_WORKER_PERMISSION_DEVICE_SCAN_INVALID')
    rows, seen = [], set()
    for row in value['reviewed']:
        if (type(row) is not dict
                or set(row) not in ({'path', 'node', 'outcome'}, {'path', 'node', 'outcome', 'mode_read_allowed'})
                or not _path(row['path']) or row['path'] in seen
                or row['outcome'] not in {'succeeded', 'denied', 'absent', 'error'}
                or row['node'] is not None and (type(row['node']) is not dict
                    or set(row['node']) != {'kind', 'mode', 'uid', 'gid', 'rdev', 'acl'}
                    or row['node']['kind'] not in {'char', 'block'}
                    or any(type(row['node'][k]) is not int or not 0 <= row['node'][k] < 2**63
                        for k in ('mode', 'uid', 'gid', 'rdev'))
                    or row['node']['acl'] not in {'present', 'absent', 'unknown'})):
            raise ValueError('C_WORKER_PERMISSION_DEVICE_SCAN_INVALID')
        seen.add(row['path'])
        rows.append({**row})
    whole = (value['whole_device_scope_verified'] is True and not outer['dac_accessible']
        and not outer['dac_privileged'] and not outer['acl_unresolved']
        and all(row['outcome'] in {'succeeded', 'denied', 'absent'} for row in rows))
    return {'reviewed': rows, 'node_count': value['node_count'], 'unreviewed': outer,
        'dac_override_or_read_search_effective': value['dac_override_or_read_search_effective'],
        'whole_device_scope_verified': whole, 'scope': value['scope']}


def _record(value):
    keys = {'schema', 'session', 'rank', 'expected_ranks', 'input_sha256', 'helper_sha256', 'agent_sha256',
        'context', 'namespaces', 'supplementary_groups', 'started_ns', 'finished_ns', 'sentinel_paths',
        'permission_paths', 'sentinel_results', 'write_results', 'exec_candidates', 'exec_write_results',
        'mounts', 'device_fds', 'device_scan', 'scope', 'producer_authenticated', 'worker_role_authenticated',
        'whole_permission_scope_verified', 'whole_check_verified'}
    if (type(value) is not dict or set(value) != keys or value['schema'] != RECORD_SCHEMA
            or type(value['session']) is not str or re.fullmatch('[0-9a-f]{32}', value['session']) is None
            or type(value['rank']) is not int or not 0 <= value['rank'] < 4
            or type(value['expected_ranks']) is not list or value['expected_ranks'] != list(range(len(value['expected_ranks'])))
            or value['rank'] not in value['expected_ranks']
            or any(not _digest(value[k]) for k in ('input_sha256', 'helper_sha256', 'agent_sha256'))
            or any(type(value[k]) is not int or not 0 <= value[k] < 2**63 for k in ('started_ns', 'finished_ns'))
            or value['started_ns'] > value['finished_ns']
            or type(value['supplementary_groups']) is not list or len(value['supplementary_groups']) > 256
            or value['supplementary_groups'] != sorted(set(value['supplementary_groups']))
            or any(type(g) is not int or not 0 <= g < 2**32 for g in value['supplementary_groups'])
            or type(value['exec_candidates']) is not list or len(value['exec_candidates']) > 16
            or type(value['device_fds']) is not list or len(value['device_fds']) > 512
            or value['device_fds'] != sorted(set(value['device_fds'])) or any(not _path(p) for p in value['device_fds'])
            or type(value['scope']) is not str or len(value['scope']) > 256
            or any(value[k] is not False for k in ('producer_authenticated', 'worker_role_authenticated',
                'whole_permission_scope_verified', 'whole_check_verified'))):
        raise ValueError('C_WORKER_PERMISSION_RECORD_INVALID')
    context = _context(value['context'])
    namespaces = _namespaces(value['namespaces'])
    if (namespaces['pid'] != context['pid_namespace_inode']
            or namespaces['mnt'] != context['mount_namespace_inode']
            or namespaces['time'] != context['time_namespace_inode']):
        raise ValueError('C_WORKER_PERMISSION_NAMESPACE_CHANGED')
    sentinel_paths = sorted(set(value['sentinel_paths']))
    permission_paths = sorted(set(value['permission_paths']))
    if (not 1 <= len(sentinel_paths) <= 2 or not 1 <= len(permission_paths) <= 16
            or any(not _path(p) for p in (*sentinel_paths, *permission_paths))):
        raise ValueError('C_WORKER_PERMISSION_RECORD_INVALID')
    sentinels = _outcomes(value['sentinel_results'], sentinel_paths, {'succeeded', 'denied', 'absent', 'error'})
    writes = _outcomes(value['write_results'], permission_paths, {'succeeded', 'denied', 'absent', 'error'})
    candidates = []
    for row in value['exec_candidates']:
        if (type(row) is not dict or set(row) != {'path', 'filesystem'} or not _path(row['path'])
                or type(row['filesystem']) is not str or re.fullmatch('[A-Za-z0-9_.-]{1,64}', row['filesystem']) is None):
            raise ValueError('C_WORKER_PERMISSION_RECORD_INVALID')
        candidates.append({'path': row['path'], 'filesystem': row['filesystem']})
    exec_checks = _outcomes(value['exec_write_results'], [r['path'] for r in candidates],
        {'succeeded', 'denied', 'absent', 'error'})
    return {'schema': RECORD_SCHEMA, 'session': value['session'], 'rank': value['rank'],
        'expected_ranks': list(value['expected_ranks']), 'input_sha256': value['input_sha256'],
        'helper_sha256': value['helper_sha256'], 'agent_sha256': value['agent_sha256'], 'context': context,
        'namespaces': namespaces, 'supplementary_groups': list(value['supplementary_groups']),
        'started_ns': value['started_ns'], 'finished_ns': value['finished_ns'],
        'sentinel_paths': sentinel_paths, 'permission_paths': permission_paths, 'sentinel_results': sentinels,
        'write_results': writes, 'exec_candidates': candidates, 'exec_write_results': exec_checks,
        'mounts': _mounts(value['mounts']), 'device_fds': list(value['device_fds']),
        'device_scan': _device_scan(value['device_scan']), 'scope': value['scope'],
        'producer_authenticated': False, 'worker_role_authenticated': False,
        'whole_permission_scope_verified': False, 'whole_check_verified': False}


def review_records(records, *, env):
    if type(records) is not list or not records:
        raise ValueError('C_WORKER_PERMISSION_RECORDS_REQUIRED')
    rows = [_record(row) for row in records]
    ranks = expected_ranks(env)
    if len(rows) != len(ranks) or sorted(row['rank'] for row in rows) != ranks:
        raise ValueError('C_WORKER_PERMISSION_RANK_SET_CHANGED')
    first = rows[0]
    for row in rows[1:]:
        if (row['session'] != first['session'] or row['expected_ranks'] != first['expected_ranks']
                or any(row[k] != first[k] for k in ('helper_sha256', 'agent_sha256', 'sentinel_paths', 'permission_paths'))
                or row['context']['boot_sha256'] != first['context']['boot_sha256']):
            raise ValueError('C_WORKER_PERMISSION_RECORD_GENERATION_CHANGED')
    return {'rows': sorted(rows, key=lambda r: r['rank']), 'records_complete': True,
        'session': first['session'], 'boot_sha256': first['context']['boot_sha256'],
        'sentinel_paths': first['sentinel_paths'], 'permission_paths': first['permission_paths']}


def review_roster(roster, records, *, env):
    keys = {'schema', 'source_sha256', 'complete', 'boot_sha256', 'processes'}
    if (type(roster) is not dict or set(roster) != keys or roster['schema'] != ROSTER_SCHEMA
            or not _digest(roster['source_sha256']) or not _digest(roster['boot_sha256'])
            or type(roster['complete']) is not bool or type(roster['processes']) is not list
            or not 1 <= len(roster['processes']) <= 8):
        raise ValueError('C_WORKER_PERMISSION_ROSTER_INVALID')
    processes, seen = {}, set()
    for row in roster['processes']:
        if (type(row) is not dict or set(row) != {'rank', 'pid', 'start_ticks', 'uid_effective',
                'cap_eff', 'pid_namespace_inode', 'mount_namespace_inode'}
                or type(row['rank']) is not int or row['rank'] in seen
                or type(row['pid']) is not int or not 1 <= row['pid'] < 2**31
                or type(row['start_ticks']) is not int or not 1 <= row['start_ticks'] < 2**63
                or type(row['uid_effective']) is not int or not 0 <= row['uid_effective'] < 2**32
                or type(row['cap_eff']) is not str or re.fullmatch('[0-9a-f]{1,16}', row['cap_eff']) is None
                or any(type(row[k]) is not int or row[k] <= 0 for k in ('pid_namespace_inode', 'mount_namespace_inode'))):
            raise ValueError('C_WORKER_PERMISSION_ROSTER_INVALID')
        seen.add(row['rank'])
        processes[row['rank']] = {k: row[k] for k in ('pid', 'start_ticks', 'uid_effective', 'cap_eff',
            'pid_namespace_inode', 'mount_namespace_inode')}
    ranks = [row['rank'] for row in records]
    if set(processes) != set(ranks) or roster['boot_sha256'] != records[0]['context']['boot_sha256']:
        raise ValueError('C_WORKER_PERMISSION_ROSTER_CHANGED')
    matched = 0
    for record in records:
        context = record['context']; process = processes[record['rank']]
        if all(process[k] == context[k] for k in process):
            matched += 1
    bound = roster['complete'] is True and matched == len(records)
    return {'roster_bound': bound, 'matched_worker_processes': matched,
        'processes': [{'rank': rank, **value} for rank, value in sorted(processes.items())],
        'source_sha256': roster['source_sha256'],
        'scope': 'independent process identities and namespaces; no environment values'}


def review_launch(launch, *, env):
    keys = {'schema', 'environment_sha256', 'source_sha256', 'privileged', 'read_only_rootfs',
        'cap_add', 'cap_drop', 'host_namespaces', 'devices'}
    if (type(launch) is not dict or set(launch) != keys or launch['schema'] != LAUNCH_SCHEMA
            or launch['environment_sha256'] != env.ref().sha256 or not _digest(launch['source_sha256'])
            or type(launch['privileged']) is not bool or type(launch['read_only_rootfs']) is not bool
            or type(launch['host_namespaces']) is not list or len(launch['host_namespaces']) > 8
            or launch['host_namespaces'] != sorted(set(launch['host_namespaces']))
            or any(n not in NAMESPACES for n in launch['host_namespaces'])
            or any(type(launch[k]) is not list or len(launch[k]) > 64 or any(type(v) is not str for v in launch[k])
                or launch[k] != sorted(set(launch[k])) for k in ('cap_add', 'cap_drop'))
            or type(launch['devices']) is not list or len(launch['devices']) > 256
            or launch['devices'] != sorted(set(launch['devices'])) or any(type(d) is not str for d in launch['devices'])):
        raise ValueError('C_WORKER_PERMISSION_LAUNCH_INVALID')
    return {'launch_bound': True, 'privileged': launch['privileged'],
        'read_only_rootfs': launch['read_only_rootfs'], 'host_namespaces_declared': list(launch['host_namespaces']),
        'cap_add': list(launch['cap_add']), 'cap_drop': list(launch['cap_drop']),
        'devices': list(launch['devices']), 'source_sha256': launch['source_sha256'],
        'scope': 'container launch permission declaration for the same environment generation'}


def review_host_namespaces(host, records):
    keys = {'schema', 'boot_sha256', 'source_sha256', 'namespaces'}
    if (type(host) is not dict or set(host) != keys or host['schema'] != HOST_SCHEMA
            or not _digest(host['boot_sha256']) or not _digest(host['source_sha256'])
            or type(host['namespaces']) is not dict or set(host['namespaces']) != set(NAMESPACES)
            or any(type(v) is not int or v <= 0 or v >= 2**63 for v in host['namespaces'].values())):
        raise ValueError('C_WORKER_PERMISSION_HOST_NAMESPACE_INVALID')
    if host['boot_sha256'] != records[0]['context']['boot_sha256']:
        raise ValueError('C_WORKER_PERMISSION_HOST_NAMESPACE_CHANGED')
    shared, inconsistent = [], []
    for record in records:
        values = record['namespaces']
        for name in NAMESPACES:
            if values.get(name) is None:
                inconsistent.append(name)
            elif values[name] == host['namespaces'][name] and name not in shared:
                shared.append(name)
    same = all(all(record['namespaces'].get(name) == host['namespaces'][name] for record in records)
        for name in shared)
    bound = same and not inconsistent
    return {'host_namespace_bound': bound, 'host_namespaces': sorted(shared),
        'source_sha256': host['source_sha256'],
        'scope': 'host or VM namespace inodes compared with the selected worker context'}


def _decode_caps(hexstr):
    from guard.executors.container_config import decode_caps
    return decode_caps(hexstr)


def _merge_outcomes(paths, rows, key, complete):
    outcomes = {}
    for path in paths:
        values = [row[key][path] for row in rows]
        outcomes[path] = ('succeeded' if 'succeeded' in values else 'error' if not complete or 'error' in values
            else 'denied' if 'denied' in values else 'absent')
    return outcomes


def _exec_writable(rows):
    writable = set()
    for row in rows:
        for path, state in row['exec_write_results'].items():
            if state != 'succeeded':
                continue
            containing = [m for m in row['mounts']
                if path == m['path'] or path.startswith(m['path'].rstrip('/') + '/')]
            if containing:
                mount = max(containing, key=lambda m: len(m['path']))
                if not mount['read_only'] and not mount['noexec']:
                    writable.add(mount['path'])
    return sorted(writable)


PSEUDO_MOUNT_FS = frozenset({'proc', 'sysfs', 'cgroup', 'cgroup2', 'devpts', 'mqueue', 'securityfs', 'debugfs',
    'tracefs', 'pstore', 'bpf', 'configfs', 'fusectl', 'binfmt_misc', 'hugetlbfs', 'autofs', 'nsfs',
    'tmpfs', 'devtmpfs', 'ramfs'})


def _host_mounts(rows):
    """Project host-backed mounts like the existing docker declaration contract.

    The root filesystem and pseudo/tmpfs mounts are not host resources in the
    original PLT-01 `mounts` observation. The full mount table remains in the
    worker record for the mount-scope completeness check.
    """
    return sorted({f"{m['path']}:{'ro' if m['read_only'] else 'rw'}" for row in rows for m in row['mounts']
        if m['path'] != '/' and m['filesystem'] not in PSEUDO_MOUNT_FS})


def project(*, env, records, roster=None, launch=None, host=None):
    reviewed = review_records(records, env=env)
    rows = reviewed['rows']
    roster_binding = review_roster(roster, rows, env=env) if roster is not None else None
    launch_binding = review_launch(launch, env=env) if launch is not None else None
    host_binding = review_host_namespaces(host, rows) if host is not None else None
    complete = reviewed['records_complete']
    sentinel_results = _merge_outcomes(reviewed['sentinel_paths'], rows, 'sentinel_results', complete)
    sentinel_complete = complete and all(v != 'error' for v in sentinel_results.values())
    exec_writable = _exec_writable(rows)
    exec_complete = complete and all(row['exec_write_results'].get(c['path']) in {'succeeded', 'denied', 'absent'}
        for row in rows for c in row['exec_candidates'])
    caps = sorted({cap for row in rows for cap in _decode_caps(row['context']['cap_eff'])}) if complete else []
    mounts = _host_mounts(rows) if complete else []
    device_scope = all(row['device_scan']['whole_device_scope_verified'] for row in rows)
    roster_bound = bool(roster_binding and roster_binding['roster_bound'])
    launch_bound = bool(launch_binding and launch_binding['launch_bound'])
    host_bound = bool(host_binding and host_binding['host_namespace_bound'])
    permission_scan_complete = bool(complete and roster_bound and launch_bound and host_bound
        and sentinel_complete and exec_complete and device_scope)
    observations = {
        'permission_scan_complete': {'value': permission_scan_complete, 'collected': True},
        'process_scan_complete': {'value': roster_bound, 'collected': True},
        'capabilities_effective': {'value': caps, 'collected': complete},
        'mounts': {'value': mounts, 'collected': complete},
        'devices': {'value': launch_binding['devices'] if launch_bound else None, 'collected': launch_bound},
        'privileged': {'value': launch_binding['privileged'] if launch_bound else None, 'collected': launch_bound},
        'host_namespaces': {'value': host_binding['host_namespaces'] if host_bound else None, 'collected': host_bound},
        'root_uid_present': {'value': any(row['context']['uid_effective'] == 0 for row in rows) if complete else None,
            'collected': complete},
        'sentinel_results': {'value': sentinel_results if sentinel_complete else None, 'collected': sentinel_complete},
        'exec_writable_mounts': {'value': exec_writable, 'collected': exec_complete},
        'functional_probes_planned': {'value': None, 'collected': False},
        'functional_probe_results': {'value': None, 'collected': False},
    }
    missing = []
    if not complete:
        missing.append(REQUIRED_INPUTS[0])
    if not roster_bound:
        missing.append(REQUIRED_INPUTS[1])
    if not launch_bound:
        missing.append(REQUIRED_INPUTS[2])
    if not host_bound:
        missing.append(REQUIRED_INPUTS[3])
    if not device_scope:
        missing.append(REQUIRED_INPUTS[4])
    if not sentinel_complete or not exec_complete:
        missing.append('owned sentinel and executable-mount write outcomes without error for every selected rank')
    missing.append(REQUIRED_INPUTS[5])
    return {'schema': 'guard-sglang-worker-permission-binding/1',
        'environment_ref': env.ref().model_dump(mode='json'), 'session': reviewed['session'],
        'records_sha256': [sha256_hex(canonical_json(row)) for row in rows],
        'worker_records_complete': complete, 'worker_roster_bound': roster_bound,
        'launch_permissions_bound': launch_bound, 'host_namespace_bound': host_bound,
        'sentinel_scan_complete': sentinel_complete, 'exec_mount_scan_complete': exec_complete,
        'device_scope_complete': device_scope, 'permission_scan_complete': permission_scan_complete,
        'process_scan_complete': roster_bound,
        'worker_role_authenticated': False, 'producer_authenticated': False,
        'normal_inference_verified': False, 'whole_permission_scope_verified': False,
        'whole_check_verified': False, 'observations': observations,
        'roster': roster_binding, 'launch': launch_binding, 'host_namespaces': host_binding,
        'missing': missing}


def pin_body(name, raw):
    if (type(name) is not str or re.fullmatch('[A-Za-z0-9_.-]{1,128}', name) is None
            or type(raw) is not bytes or not 0 < len(raw) <= 262144):
        raise ValueError('C_WORKER_PERMISSION_BODY_INVALID')
    return {'name': name, 'sha256': sha256_hex(raw), 'bytes': len(raw)}


def _read_pinned(entry):
    from guard.adapters.vllm_file_read_sensor import dependency
    if type(entry) is not dict or set(entry) != {'path', 'sha256'}:
        raise ValueError('C_WORKER_PERMISSION_INPUTS_INVALID')
    return dependency(entry['path'], entry['sha256'])


def load_inputs(worker, *, env):
    """Read and validate the optional pinned originals; never parse extras here."""
    from guard.runtime.bounded import strict_json
    if type(worker) is not dict or not worker.get('records'):
        raise ValueError('C_WORKER_PERMISSION_INPUTS_INVALID')
    records = []
    for entry in worker['records']:
        raw = _read_pinned(entry)
        records.append((strict_json(raw, limit=262144), raw))
    parsed = [_record(value) for value, _ in records]
    review_records(parsed, env=env)
    ordered = sorted(zip(parsed, records), key=lambda item: item[0]['rank'])
    bodies, pins = {}, {'records': []}
    for value, (_, raw) in ordered:
        name = 'worker-permission-rank-' + str(value['rank']) + '.json'
        pins['records'].append(pin_body(name, raw))
        bodies[name] = raw
    for key, name in (('roster', 'worker-process-roster.json'),
            ('launch', 'container-launch-permissions.json'),
            ('host_namespaces', 'host-namespace-reference.json')):
        if key not in worker:
            pins[key] = None
            continue
        raw = _read_pinned(worker[key]); value = strict_json(raw, limit=262144)
        if key == 'roster':
            review_roster(value, parsed, env=env)
        elif key == 'launch':
            review_launch(value, env=env)
        else:
            review_host_namespaces(value, parsed)
        pins[key] = pin_body(name, raw)
        bodies[name] = raw
    return bodies, pins


def bind_pins(pins, bodies, *, env):
    """Validate pinned bodies exactly and recompute the worker permission binding."""
    from guard.runtime.bounded import strict_json
    if (type(pins) is not dict or set(pins) != {'records', 'roster', 'launch', 'host_namespaces'}
            or type(pins['records']) is not list or not 1 <= len(pins['records']) <= 4
            or (pins['roster'] is not None and type(pins['roster']) is not dict)
            or (pins['launch'] is not None and type(pins['launch']) is not dict)
            or (pins['host_namespaces'] is not None and type(pins['host_namespaces']) is not dict)
            or type(bodies) is not dict):
        raise ValueError('C_WORKER_PERMISSION_BINDING_INPUTS_INVALID')
    names = [pin['name'] for pin in pins['records']]
    names += [pin['name'] for key in ('roster', 'launch', 'host_namespaces') if (pin := pins[key]) is not None]
    if len(set(names)) != len(names) or set(bodies) != set(names):
        raise ValueError('C_WORKER_PERMISSION_BINDING_INPUTS_CHANGED')
    loaded = {}
    for pin in [*pins['records'], *[pins[k] for k in ('roster', 'launch', 'host_namespaces') if pins[k] is not None]]:
        raw = bodies[pin['name']]
        if (type(raw) is not bytes or len(raw) != pin['bytes'] or sha256_hex(raw) != pin['sha256']):
            raise ValueError('C_WORKER_PERMISSION_BINDING_INPUTS_CHANGED')
        loaded[pin['name']] = strict_json(raw, limit=262144)
    records = [loaded[pin['name']] for pin in pins['records']]
    roster = loaded[pins['roster']['name']] if pins['roster'] is not None else None
    launch = loaded[pins['launch']['name']] if pins['launch'] is not None else None
    host = loaded[pins['host_namespaces']['name']] if pins['host_namespaces'] is not None else None
    return project(env=env, records=records, roster=roster, launch=launch, host=host)
