"""SUP-04 execution-code scope of the running engine Pod: evidence only (stage 1, pack 39).

Pure functions over the raw engine Pod the existing transport already reads. The
guard sensor overlay is excluded only where it matches the closed list exactly
(2026-12-03 user-delegated rule); every other mount stays visible as a candidate.
This is an API declaration, not the kernel mount table or the process view, so the
scope is never complete and no judgment observation is derived from it.
"""
from __future__ import annotations

from pathlib import PurePosixPath

from guard.collectors import sensor_chain
from guard.models import canonical_json, sha256_hex

SCHEMA = 'guard-sup04-execution-scope/1'
SENSOR_MOUNTS_SCHEMA = 'guard-sensor-mounts/1'
# Environment names that change where code is found or loaded from.
CODE_PATH_ENV = frozenset({'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'PYTHONUSERBASE', 'PYTHONNOUSERSITE',
                           'PYTHONPLATLIBDIR', 'PYTHONEXECUTABLE', 'PATH', 'LD_PRELOAD', 'LD_LIBRARY_PATH',
                           'LD_AUDIT'})
NOT_OBSERVED = ('package_inventory', 'native_libraries', 'runtime_installs', 'user_site_on_writable_mount',
                'worker_mount_namespace', 'image_env', 'rootfs_upper_layer')
_MOUNT_FIELDS = {'name', 'mountPath', 'readOnly'}


def _row(mount, volume, *, sensor):
    host = volume.get('hostPath') if type(volume) is dict else None
    kinds = sorted(set(volume) - {'name'}) if type(volume) is dict else []
    return {'name': mount.get('name'), 'mountPath': mount.get('mountPath'),
            'readOnly': mount.get('readOnly', False),
            # Host paths only for exact guard-owned sensor directories; other host paths
            # (e.g. the model directory) stay transient declarations.
            'host_path': host.get('path') if sensor and type(host) is dict else None,
            # Only the volume kind and extra mount field names, never their contents.
            'volume_kind': kinds[0] if len(kinds) == 1 else None,
            'extra_fields': sorted(set(mount) - _MOUNT_FIELDS)}


def declared_sensor_mounts(target):
    """The campaign's separate mount declaration, or None for targets without one (closed check)."""
    declared = target.get('guard_sensor_mounts')
    if declared is None:
        return None
    try:
        if type(declared) is not dict or set(declared) != {'schema', 'mounts', 'volumes'} \
                or declared['schema'] != SENSOR_MOUNTS_SCHEMA:
            raise ValueError
        mounts, volumes = declared['mounts'], declared['volumes']
        if type(mounts) is not list or type(volumes) is not list or not mounts:
            raise ValueError
        names = []
        for row in mounts:
            if (type(row) is not dict or set(row) != _MOUNT_FIELDS or type(row['readOnly']) is not bool
                    or row['name'] not in sensor_chain.OVERLAY_MOUNTS
                    or sensor_chain.OVERLAY_MOUNTS[row['name']] != (row['mountPath'], row['readOnly'])):
                raise ValueError
            names.append(row['name'])
        order = list(sensor_chain.OVERLAY_MOUNTS)
        if len(set(names)) != len(names) or names != sorted(names, key=order.index):
            raise ValueError
        for row in volumes:
            host = row.get('hostPath') if type(row) is dict else None
            if (type(row) is not dict or set(row) != {'name', 'hostPath'} or type(host) is not dict
                    or set(host) != {'path', 'type'} or host['type'] != 'Directory'
                    or type(host['path']) is not str or not host['path'].startswith('/')):
                raise ValueError
        if [row['name'] for row in volumes] != names:
            raise ValueError
        return ({row['name']: row for row in mounts}, {row['name']: row for row in volumes})
    except (KeyError, TypeError, ValueError):
        raise ValueError('SUP04_SENSOR_MOUNTS_UNQUALIFIED') from None


def _overlay_parts(overlay_env):
    # The overlay env names the chain parts that need mounts; native-input is not visible there.
    parts = set()
    if 'GUARD_LIFECYCLE_CONFIG' in overlay_env:
        parts.add('lifecycle')
    if overlay_env.get('PYTHONPATH') == sensor_chain.pythonpath({'engine_callbacks': None}):
        parts.add('engine_callbacks')
    return parts


def classify_mounts(container, volumes, overlay_env, declared):
    """Split the engine container's mounts into the excluded guard sensor overlay and candidates.

    `overlay_env` is the qualified overlay env (None when the target declares no overlay or
    it is invalid): then nothing is excluded. `declared` is `declared_sensor_mounts(target)`.
    """
    volumes_by_name = {}
    for volume in volumes if type(volumes) is list else []:
        if type(volume) is dict:
            volumes_by_name.setdefault(volume.get('name'), []).append(volume)
    rows = [row for row in container.get('volumeMounts', []) if type(row) is dict] \
        if type(container.get('volumeMounts', [])) is list else []
    excluded, candidates, seen, codes = [], [], set(), []
    for mount in rows:
        name = mount.get('name')
        same = volumes_by_name.get(name, [])
        volume = same[0] if len(same) == 1 else None
        expected = sensor_chain.OVERLAY_MOUNTS.get(name)
        exact = (overlay_env is not None and expected is not None and name not in seen
                 and set(mount) <= _MOUNT_FIELDS and type(mount.get('readOnly', False)) is bool
                 and (mount.get('mountPath'), mount.get('readOnly', False)) == expected
                 and volume is not None and set(volume) == {'name', 'hostPath'}
                 and type(volume['hostPath']) is dict and volume['hostPath'].get('type') == 'Directory'
                 and set(volume['hostPath']) == {'path', 'type'})
        if exact and declared is not None:
            exact = (name in declared[0] and declared[0][name]['mountPath'] == mount['mountPath']
                     and declared[0][name]['readOnly'] == mount.get('readOnly', False)
                     and declared[1][name] == volume)
        (excluded if exact else candidates).append(_row(mount, volume or {}, sensor=exact))
        if exact:
            seen.add(name)
    if excluded:
        needed = set(sensor_chain.REQUIRED_MOUNTS).union(
            *(sensor_chain.PART_MOUNTS[part] for part in _overlay_parts(overlay_env or {})))
        if not needed <= seen:
            # An incomplete overlay is not the declared one: nothing is excluded.
            codes.append('SUP04_SENSOR_OVERLAY_INCOMPLETE')
            candidates = [*({**row, 'host_path': None} for row in excluded), *candidates]
            excluded = []
    declared_not_observed = [] if declared is None else [
        {'name': name, 'mountPath': row['mountPath'], 'readOnly': row['readOnly']}
        for name, row in declared[0].items() if name not in {item['name'] for item in excluded}]
    if declared_not_observed:
        codes.append('SUP04_SENSOR_MOUNTS_DECLARED_NOT_OBSERVED')
    return {'excluded': excluded, 'candidates': candidates,
            'declared_not_observed': declared_not_observed, 'diagnostic_codes': codes}


def _overlaps(left, right):
    left, right = PurePosixPath(left), PurePosixPath(right)
    return left.is_relative_to(right) or right.is_relative_to(left)


def classify_code_surface(target, container, overlay_env, overlay_args, candidates):
    """Launch command, args and code-path environment against the campaign launch plus the overlay.

    Values outside the overlay constants are kept only as SHA-256 (code-path env) or not at all.
    """
    reasons, excluded_env, unexplained_env = [], [], []
    overlay_env = overlay_env or {}
    used = set()
    env = container.get('env', [])
    for row in env if type(env) is list else []:
        name = row.get('name') if type(row) is dict else None
        if name in overlay_env:
            if row.get('value') == overlay_env[name] and 'valueFrom' not in row and name not in used:
                excluded_env.append({'name': name, 'value': overlay_env[name]})
                used.add(name)
                continue
            reasons.append('SUP04_OVERLAY_ENV_CHANGED')
        if name in CODE_PATH_ENV:
            value = row.get('value')
            unexplained_env.append({'name': name, 'value_from': 'valueFrom' in row,
                                    'value_sha256': sha256_hex(value.encode()) if type(value) is str else None})
            reasons.append('SUP04_UNDECLARED_CODE_ENV')
    if set(overlay_env) - used:
        reasons.append('SUP04_OVERLAY_ENV_MISSING')
    if container.get('envFrom'):
        reasons.append('SUP04_ENV_FROM_UNRESOLVED')
    launch = target.get('comparison_config', {}).get('launch', {}) if type(target.get('comparison_config')) is dict else {}
    command = target.get('engine', {}).get('command') if type(target.get('engine')) is dict else None
    argv = launch.get('argv') if type(launch) is dict else None
    if type(command) is not list or type(argv) is not list:
        reasons.append('SUP04_LAUNCH_UNDECLARED')
    else:
        if container.get('command') != command:
            reasons.append('SUP04_COMMAND_CHANGED')
        if container.get('args') != [*argv, *overlay_args]:
            reasons.append('SUP04_ARGS_CHANGED')
    # Overlay args are excluded only when the running args end with exactly them (as env above).
    args = container.get('args')
    excluded_args = list(overlay_args) if overlay_args and type(args) is list \
        and args[-len(overlay_args):] == list(overlay_args) else []
    paths = [entry for row in (env if type(env) is list else []) if type(row) is dict
             and row.get('name') == 'PYTHONPATH' and type(row.get('value')) is str
             for entry in row['value'].split(':') if entry.startswith('/')]
    on_code_path = sorted({row['mountPath'] for row in candidates if type(row.get('mountPath')) is str
                           and row['mountPath'].startswith('/')
                           and any(_overlaps(row['mountPath'], path) for path in paths)})
    if on_code_path:
        reasons.append('SUP04_CANDIDATE_MOUNT_ON_CODE_PATH')
    return {'excluded_env': excluded_env, 'excluded_args': excluded_args, 'unexplained_code_env': unexplained_env,
            'candidate_mounts_on_code_path': on_code_path, 'reasons': sorted(set(reasons))}


def analyze(target, pod, container_name):
    """Evidence document for one raw engine Pod; never raises for malformed Pod content."""
    from .kubernetes_normal_startup_load import sensor_overlay
    codes = []
    try:
        overlay_env, overlay_args = sensor_overlay(target)
        overlay = overlay_env if 'guard_sensor_overlay' in target else None
    except ValueError as error:
        codes.append(str(error))
        overlay, overlay_env, overlay_args = None, {}, []
    try:
        declared = declared_sensor_mounts(target)
    except ValueError as error:
        codes.append(str(error))
        declared, overlay = None, None
    spec = pod.get('spec', {}) if type(pod) is dict else {}
    containers = [row for row in spec.get('containers', []) if type(row) is dict and row.get('name') == container_name] \
        if type(spec) is dict and type(spec.get('containers')) is list else []
    if len(containers) != 1:
        return unavailable('SUP04_EXECUTION_SCOPE_CONTAINER_UNAVAILABLE', codes)
    container = containers[0]
    mounts = classify_mounts(container, spec.get('volumes', []), overlay, declared)
    surface = classify_code_surface(target, container, overlay_env if overlay is not None else {},
                                    overlay_args if overlay is not None else [], mounts['candidates'])
    return {'schema': SCHEMA, 'complete': False, 'collected': True,
            'guard_sensor_overlay': {
                'declared': 'guard_sensor_overlay' in target,
                'mounts_declared': declared is not None,
                'excluded': {'env': surface['excluded_env'], 'args': surface['excluded_args'],
                             'mounts': mounts['excluded']},
                'declared_not_observed': mounts['declared_not_observed']},
            'candidates': {'mounts': mounts['candidates'], 'code_env': surface['unexplained_code_env'],
                           'mounts_on_code_path': surface['candidate_mounts_on_code_path']},
            'reasons': surface['reasons'],
            'pod_spec_sha256': sha256_hex(canonical_json(spec)),
            'not_observed': list(NOT_OBSERVED),
            'diagnostic_codes': sorted(set(codes + mounts['diagnostic_codes']))}


def unavailable(code, codes=()):
    return {'schema': SCHEMA, 'complete': False, 'collected': False, 'guard_sensor_overlay': None,
            'candidates': None, 'reasons': [], 'not_observed': list(NOT_OBSERVED),
            'diagnostic_codes': sorted({*codes, code})}
