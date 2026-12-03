"""Stock engine target carrying exactly its declared guard sensor overlay (2026-12-03 user decision D1).

A `lab: false` target is not an owned lab target. When its hashed declaration names
the guard sensor overlay (env, args, mounts) and the running engine Pod shows exactly
that overlay on top of the recorded original container (mounts, volumes, environment
names and value hashes, command and argv), guard may read its own sensor records
there, including the exec of the fixed stdlib reader programs. Nothing else: state
changes (seal, profiler control, owned objects, engine env) still need `lab: true`
(DECISIONS 2026-11-25 kept).

This is an API declaration check, not producer authentication: evidence read under it
stays DECLARED at most (decision D2) and the reader keeps `producer_authenticated: False`.
The SUP-04 functions in `execution_scope` are reused as an admission check here; their
own evidence-only meaning there is unchanged.
"""
from __future__ import annotations

from copy import deepcopy

from guard.collectors import sensor_chain
from guard.models import canonical_json, sha256_hex
from . import execution_scope

SCHEMA = 'guard-sensor-overlay-target/1'
STOCK_CONTAINER_SCHEMA = 'guard-stock-container/1'
TARGET_CLASS = 'stock_sensor_overlay'
UNQUALIFIED = 'SENSOR_OVERLAY_TARGET_UNQUALIFIED'
RECHECK_UNVERIFIED = 'SENSOR_OVERLAY_TARGET_RECHECK_UNVERIFIED'
# The lifecycle sensor records are what the readers read.
READER_PARTS = frozenset({'lifecycle'})
POD_CONTAINER_KEYS = ('initContainers', 'containers', 'ephemeralContainers')
_RECORD_KEYS = {'schema', 'container', 'pod_containers', 'mounts', 'volumes', 'env'}
_ENV_KEYS = {'name', 'value_sha256', 'value_from_sha256'}


class SensorOverlayTargetError(ValueError):
    """Not qualified; `codes` says why (sorted, code-shaped only)."""

    def __init__(self, codes):
        super().__init__(UNQUALIFIED)
        self.codes = sorted(set(codes))


def _env_row(row):
    # Names only in clear; values (and valueFrom references) only as SHA-256.
    value = row.get('value') if type(row) is dict else None
    source = row.get('valueFrom') if type(row) is dict else None
    return {'name': row.get('name') if type(row) is dict else None,
            'value_sha256': sha256_hex(value.encode()) if type(value) is str else None,
            'value_from_sha256': sha256_hex(canonical_json(source)) if source is not None else None}


def stock_container_record(pod, container_name):
    """The original (pre-overlay) engine container facts a stock target records (decision D5).

    `pod` is the API Pod with the declared overlay already removed. Mounts and volumes are
    kept as the API declares them; environment values only as SHA-256, never raw.
    """
    spec = pod['spec']
    container, = [row for row in spec['containers'] if row.get('name') == container_name]
    return {'schema': STOCK_CONTAINER_SCHEMA, 'container': container_name,
            'pod_containers': {key: [row.get('name') for row in spec.get(key) or []] for key in POD_CONTAINER_KEYS},
            'mounts': deepcopy(container.get('volumeMounts') or []),
            'volumes': deepcopy(spec.get('volumes') or []),
            'env': [_env_row(row) for row in container.get('env') or []]}


def _valid_record(record):
    return (type(record) is dict and set(record) == _RECORD_KEYS and record['schema'] == STOCK_CONTAINER_SCHEMA
            and type(record['container']) is str and type(record['pod_containers']) is dict
            and set(record['pod_containers']) == set(POD_CONTAINER_KEYS)
            and all(type(v) is list and all(type(n) is str for n in v) for v in record['pod_containers'].values())
            and type(record['mounts']) is list and all(type(row) is dict for row in record['mounts'])
            and type(record['volumes']) is list and all(type(row) is dict for row in record['volumes'])
            and type(record['env']) is list
            and all(type(row) is dict and set(row) == _ENV_KEYS and type(row['name']) is str for row in record['env']))


def declaration(target, parts=READER_PARTS):
    """Static part (no Pod read): stock target, valid overlay with `parts`, mount declaration, original record.

    Returns (overlay env, overlay args, declared mounts, original record); raises
    `SensorOverlayTargetError` otherwise.
    """
    from .kubernetes_normal_startup_load import sensor_overlay
    if type(target) is not dict or target.get('lab') is not False:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_TARGET_NOT_STOCK'])
    if 'guard_sensor_overlay' not in target:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_UNDECLARED'])
    try:
        overlay_env, overlay_args = sensor_overlay(target)
    except ValueError:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_DECLARATION_INVALID']) from None
    # Only the env names the parts: `lifecycle-data` comes with the callback part as well.
    declared_parts = execution_scope._overlay_parts(overlay_env)
    if not set(parts) <= declared_parts:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_PART_UNDECLARED'])
    try:
        mounts = execution_scope.declared_sensor_mounts(target)
    except ValueError:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_MOUNTS_INVALID']) from None
    if mounts is None:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_MOUNTS_UNDECLARED'])
    needed = set(sensor_chain.REQUIRED_MOUNTS).union(*(sensor_chain.PART_MOUNTS[part] for part in declared_parts))
    if not needed <= set(mounts[0]):
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_MOUNTS_INCOMPLETE'])
    record = target.get('guard_stock_container')
    if not _valid_record(record):
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_STOCK_CONTAINER_UNRECORDED'])
    return overlay_env, overlay_args, mounts, record


def statically_declared(target, parts=READER_PARTS):
    """True when `declaration` accepts the target (the pre-access gate; the Pod is checked later)."""
    try:
        declaration(target, parts)
    except SensorOverlayTargetError:
        return False
    return True


def qualify(target, raw_pod, container_name, *, parts=READER_PARTS):
    """The qualification document for one raw engine Pod, or `SensorOverlayTargetError`.

    Every condition must hold: the static declaration; the declared mounts excluded exactly
    with no SUP-04 diagnostic; no SUP-04 code-surface reason (command, argv + overlay args,
    overlay env, envFrom, code-path env, candidate mounts on the code path); and the Pod
    without the overlay equal to the recorded original container (mounts, volumes,
    environment names and value hashes, container names).
    """
    overlay_env, overlay_args, declared, record = declaration(target, parts)
    codes = []
    spec = raw_pod.get('spec') if type(raw_pod) is dict else None
    containers = [row for row in spec.get('containers', []) if type(row) is dict and row.get('name') == container_name] \
        if type(spec) is dict and type(spec.get('containers')) is list else []
    if len(containers) != 1 or record['container'] != container_name:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_TARGET_CONTAINER_UNAVAILABLE'])
    container = containers[0]
    mounts = execution_scope.classify_mounts(container, spec.get('volumes', []), overlay_env, declared)
    codes.extend(mounts['diagnostic_codes'])
    excluded = {row['name'] for row in mounts['excluded']}
    needed = set(sensor_chain.REQUIRED_MOUNTS).union(
        *(sensor_chain.PART_MOUNTS[part] for part in execution_scope._overlay_parts(overlay_env)))
    if not needed <= excluded or excluded != set(declared[0]):
        codes.append('SENSOR_OVERLAY_MOUNTS_NOT_EXCLUDED')
    surface = execution_scope.classify_code_surface(target, container, overlay_env, overlay_args,
                                                    mounts['candidates'])
    # Every reason counts, not only the unexplained code env: command, args and overlay env
    # changes appear only there.
    codes.extend(surface['reasons'])
    names = set(declared[0])
    # Each overlay volume is mounted exactly once, as the excluded row: a second mount of an
    # overlay (or other guard overlay) volume, e.g. with a subPath onto the engine code, is a
    # candidate `classify_mounts` does not flag, and the name filter below would hide it.
    overlay_names = names | set(sensor_chain.OVERLAY_MOUNTS)
    raw_mounts = [row for row in container.get('volumeMounts') or [] if type(row) is dict]
    if (sum(row.get('name') in overlay_names for row in raw_mounts) != len(names)
            or any(row.get('name') in overlay_names for row in mounts['candidates'])
            or sum(type(row) is dict and row.get('name') in overlay_names for row in spec.get('volumes') or [])
            != len(names)):
        codes.append('SENSOR_OVERLAY_MOUNTS_DUPLICATED')
    live_mounts = [row for row in raw_mounts if row.get('name') not in names]
    if live_mounts != record['mounts']:
        codes.append('SENSOR_OVERLAY_STOCK_MOUNTS_CHANGED')
    live_volumes = [row for row in spec.get('volumes') or [] if type(row) is dict and row.get('name') not in names]
    if live_volumes != record['volumes']:
        codes.append('SENSOR_OVERLAY_STOCK_VOLUMES_CHANGED')
    environment = container.get('env') or []
    live_env = [row for row in environment if type(row) is dict and row.get('name') not in overlay_env] \
        if type(environment) is list else None
    if live_env is None or [_env_row(row) for row in live_env] != record['env']:
        codes.append('SENSOR_OVERLAY_STOCK_ENV_CHANGED')
    if {key: [row.get('name') for row in spec.get(key) or [] if type(row) is dict] for key in POD_CONTAINER_KEYS} \
            != record['pod_containers']:
        codes.append('SENSOR_OVERLAY_POD_CONTAINERS_CHANGED')
    if codes:
        raise SensorOverlayTargetError(codes)
    metadata = raw_pod.get('metadata') if type(raw_pod.get('metadata')) is dict else {}
    return {'schema': SCHEMA, 'target_sha256': sha256_hex(canonical_json(target)),
            'overlay_sha256': sha256_hex(canonical_json(target['guard_sensor_overlay'])),
            'stock_container_sha256': sha256_hex(canonical_json(record)),
            'pod_uid': metadata.get('uid'), 'excluded_mounts': sorted(excluded)}


def valid_qualification(value, pod_uid):
    """Shape of a `qualify` result bound to the reader's engine Pod UID."""
    return (type(value) is dict
            and set(value) == {'schema', 'target_sha256', 'overlay_sha256', 'stock_container_sha256',
                               'pod_uid', 'excluded_mounts'}
            and value['schema'] == SCHEMA and type(pod_uid) is str and value['pod_uid'] == pod_uid
            and all(type(value[key]) is str and len(value[key]) == 64
                    for key in ('target_sha256', 'overlay_sha256', 'stock_container_sha256'))
            and type(value['excluded_mounts']) is list)


def _raw_engine_pod(transport):
    # The existing bound transport read (SUP-04 precedent): namespace UIDs, owned Pod identity
    # and Ready are checked there; no new kubectl verb, no report row.
    return transport._verify()['engine']


def for_reader(target, transport, summary):
    """None for a lab target (unchanged path); the qualification for a stock target, or None with codes.

    On failure `SENSOR_OVERLAY_TARGET_UNQUALIFIED` and the detail codes go into `summary`;
    the reader then refuses the stock target as before (`KUBERNETES_CAPTURE_TARGET_INVALID`).
    """
    if type(target) is dict and target.get('lab') is True:
        return None
    detail = {'schema': SCHEMA, 'qualified': False, 'diagnostic_codes': []}
    summary['sensor_overlay_target'] = detail
    try:
        # The static declaration first: a target without it is refused with its own code
        # and no Kubernetes read.
        declaration(target)
        value = qualify(target, _raw_engine_pod(transport), transport.binding['engine']['container'])
        if value['pod_uid'] != transport.binding['engine']['pod_uid']:
            raise SensorOverlayTargetError(['SENSOR_OVERLAY_TARGET_POD_CHANGED'])
    except SensorOverlayTargetError as error:
        detail['diagnostic_codes'] = error.codes
    except Exception:
        detail['diagnostic_codes'] = ['SENSOR_OVERLAY_TARGET_POD_UNAVAILABLE']
    else:
        detail.update(qualified=True, qualification_sha256=sha256_hex(canonical_json(value)))
        return value
    summary['diagnostic_codes'].append(UNQUALIFIED)
    return None


def recheck(qualification, target, transport, summary):
    """After the reads: the same Pod still qualifies with the same document (TOCTOU bound).

    Pod command, args, env and mounts are immutable after creation, and every reader exec
    already re-verifies the owned Pod identity before and after; this closes the window
    for the declaration itself. A failed recheck is a gap code, never a verdict change.
    """
    if qualification is None:
        return True
    try:
        ok = qualify(target, _raw_engine_pod(transport), transport.binding['engine']['container']) == qualification
    except Exception:
        ok = False
    summary['sensor_overlay_target']['recheck_verified'] = ok
    if not ok:
        summary['diagnostic_codes'].append(RECHECK_UNVERIFIED)
    return ok
