"""Stock engine target carrying exactly its declared guard sensor overlay (2026-12-03 user decision D1).

A `lab: false` target is not an owned lab target. When its hashed declaration names
the guard sensor overlay (env, args, mounts) and the running engine Pod shows exactly
that overlay on top of the recorded original container (mounts, volumes, environment
names and value hashes, command and argv), guard may read its own sensor records
there, including the exec of the fixed stdlib reader programs. The args part is the
closed LIF-01 set (`kubernetes_normal_startup_load.sensor_overlay`): none, the lifecycle
ASGI middleware alone (2026-12-04 user decision) or that middleware with the LIF-14
profiler config. Readers use `for_reader`; nothing else is admitted that way.

`admit` (2026-12-04 user decision "lab 전용 점검을 기본 대상에서 연다") opens the
initialization (LIF-07), profiler control (LIF-14) and owned stored Responses (REQ-06)
transports on the same qualified stock target. A state-changing caller (profiler
control requests, owned Response creation and cancellation) is admitted only when
every bound role namespace still carries the ownership marker `byul.lab/owned=true`
with the bound UID (2026-11-02 decision kept). Sealing a session, engine env changes
and engine file writes (the owned trace fault) stay lab-only.

A caller that reads no sensor record (`parts` empty, REQ-06) also accepts a stock target
without any guard overlay when the engine release's provider says that release's stock
campaign attaches none (`overlay_free_release`, 2026-12-13: an SGLang row with a
`stock_campaign` admission; every vLLM release answers no, so its checks are unchanged).
Such a target carries no `guard_sensor_overlay`, `guard_sensor_mounts` or
`guard_overlay_code` key; the live engine Pod then carries no guard overlay mount, volume or
sensor-chain env, passes the same code-surface rules (declared command and argv, no
undeclared code-path env), equals `guard_stock_container` when the target records one and,
for a state change, sits in the same owned namespaces. Every caller with a sensor part still
needs the declared overlay.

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


def overlay_free_release(engine_name, version, executor):
    """Whether this engine release runs `executor` on a stock target that carries no guard overlay at all.

    Provider release data (`EngineProvider.stock_overlay_free`; SGLang: the release row's
    `stock_campaign` admission, 2026-12-13), never the target's shape or an engine-name compare.
    Every vLLM release answers False, so its overlay checks are unchanged.
    """
    from guard.adapters.engine_provider import get_provider
    if type(engine_name) is not str or type(version) is not str or type(executor) is not str:
        return False
    try:
        return get_provider(engine_name).stock_overlay_free(version, executor) is True
    except (AttributeError, ValueError):
        return False


_OVERLAY_KEYS = ('guard_sensor_overlay', 'guard_sensor_mounts', 'guard_overlay_code')


def declaration(target, parts=READER_PARTS, *, overlay_free=False):
    """Static part (no Pod read): stock target, valid overlay with `parts`, mount declaration, original record.

    Returns (overlay env, overlay args, declared mounts, original record); raises
    `SensorOverlayTargetError` otherwise. `overlay_free` (the release's provider decision,
    `overlay_free_release`) admits, for a caller that reads no sensor record (`parts` empty),
    a stock target without any guard overlay key: then the declared mounts are None and the
    original record is optional.
    """
    from .kubernetes_normal_startup_load import sensor_overlay
    if type(target) is not dict or target.get('lab') is not False:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_TARGET_NOT_STOCK'])
    if 'guard_sensor_overlay' not in target:
        # 2026-12-13 (SGLang stock campaign: no guard sensor is attached to an SGLang release whose row
        # carries a stock-campaign admission). A sensorless caller (REQ-06's owned Responses) runs on that
        # stock target as the same qualification with an empty overlay: no guard overlay key at all, a
        # recorded original container compared when present, and the live Pod checked in `qualify`.
        if overlay_free is True and not parts and not any(key in target for key in _OVERLAY_KEYS):
            record = target.get('guard_stock_container')
            if record is not None and not _valid_record(record):
                raise SensorOverlayTargetError(['SENSOR_OVERLAY_STOCK_CONTAINER_UNRECORDED'])
            return {}, [], None, record
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_UNDECLARED'])
    try:
        overlay_env, overlay_args = sensor_overlay(target)
    except ValueError:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_DECLARATION_INVALID']) from None
    # The env names the env-visible parts: `lifecycle-data` comes with the callback part as well.
    declared_parts = execution_scope._overlay_parts(overlay_env)
    try:
        mounts = execution_scope.declared_sensor_mounts(target)
    except ValueError:
        mounts = False
    # A part the env never names (native input, owned worker probe) is declared only by every
    # one of its mounts in the hashed mount declaration.
    if mounts:
        declared_parts |= {part for part in sensor_chain.MOUNT_DECLARED_PARTS
                           if sensor_chain.PART_MOUNTS[part] <= set(mounts[0])}
    if not set(parts) <= declared_parts:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_PART_UNDECLARED'])
    if mounts is False:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_MOUNTS_INVALID'])
    if mounts is None:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_MOUNTS_UNDECLARED'])
    needed = set(sensor_chain.REQUIRED_MOUNTS).union(*(sensor_chain.PART_MOUNTS[part] for part in declared_parts))
    if not needed <= set(mounts[0]):
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_MOUNTS_INCOMPLETE'])
    record = target.get('guard_stock_container')
    if not _valid_record(record):
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_STOCK_CONTAINER_UNRECORDED'])
    return overlay_env, overlay_args, mounts, record


def statically_declared(target, parts=READER_PARTS, *, overlay_free=False):
    """True when `declaration` accepts the target (the pre-access gate; the Pod is checked later)."""
    try:
        declaration(target, parts, overlay_free=overlay_free)
    except SensorOverlayTargetError:
        return False
    return True


def qualify(target, raw_pod, container_name, *, parts=READER_PARTS, overlay_free=False):
    """The qualification document for one raw engine Pod, or `SensorOverlayTargetError`.

    Every condition must hold: the static declaration; the declared mounts excluded exactly
    with no SUP-04 diagnostic; no SUP-04 code-surface reason (command, argv + overlay args,
    overlay env, envFrom, code-path env, candidate mounts on the code path); and the Pod
    without the overlay equal to the recorded original container (mounts, volumes,
    environment names and value hashes, container names). Without any overlay (`overlay_free`
    release, sensorless caller) the Pod must carry no guard overlay mount, volume or env at all
    and, when the target records its original container, equal that record.
    """
    overlay_env, overlay_args, declared, record = declaration(target, parts, overlay_free=overlay_free)
    codes = []
    spec = raw_pod.get('spec') if type(raw_pod) is dict else None
    containers = [row for row in spec.get('containers', []) if type(row) is dict and row.get('name') == container_name] \
        if type(spec) is dict and type(spec.get('containers')) is list else []
    if len(containers) != 1 or record is not None and record['container'] != container_name:
        raise SensorOverlayTargetError(['SENSOR_OVERLAY_TARGET_CONTAINER_UNAVAILABLE'])
    container = containers[0]
    # No overlay (`declared` None, sensorless callers only): nothing is excluded and every mount stays a candidate.
    no_overlay = declared is None
    mounts = execution_scope.classify_mounts(container, spec.get('volumes', []), None if no_overlay else overlay_env,
                                             declared)
    codes.extend(mounts['diagnostic_codes'])
    excluded = {row['name'] for row in mounts['excluded']}
    needed = set() if no_overlay else set(sensor_chain.REQUIRED_MOUNTS).union(
        *(sensor_chain.PART_MOUNTS[part] for part in execution_scope._overlay_parts(overlay_env)))
    if not needed <= excluded or excluded != (set() if no_overlay else set(declared[0])):
        codes.append('SENSOR_OVERLAY_MOUNTS_NOT_EXCLUDED')
    surface = execution_scope.classify_code_surface(target, container, overlay_env, overlay_args,
                                                    mounts['candidates'])
    # Every reason counts, not only the unexplained code env: command, args and overlay env
    # changes appear only there.
    codes.extend(surface['reasons'])
    environment = container.get('env') or []
    if no_overlay and (type(environment) is not list or any(
            type(row) is dict and row.get('name') in {'PYTHONPATH', 'GUARD_LIFECYCLE_CONFIG'} for row in environment)):
        # An overlay-free target carries no sensor-chain environment (PYTHONPATH is also a code-path reason).
        codes.append('SENSOR_OVERLAY_ENV_UNDECLARED')
    names = set() if no_overlay else set(declared[0])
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
    # The recorded original container (always on an overlay target; optional without overlay).
    if record is not None:
        live_mounts = [row for row in raw_mounts if row.get('name') not in names]
        if live_mounts != record['mounts']:
            codes.append('SENSOR_OVERLAY_STOCK_MOUNTS_CHANGED')
        live_volumes = [row for row in spec.get('volumes') or [] if type(row) is dict and row.get('name') not in names]
        if live_volumes != record['volumes']:
            codes.append('SENSOR_OVERLAY_STOCK_VOLUMES_CHANGED')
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
            # A stock target without overlay hashes the absent declaration as null.
            'overlay_sha256': sha256_hex(canonical_json(target.get('guard_sensor_overlay'))),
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


def for_reader(target, transport, summary, *, parts=READER_PARTS):
    """None for a lab target (unchanged path); the qualification for a stock target, or None with codes.

    On failure `SENSOR_OVERLAY_TARGET_UNQUALIFIED` and the detail codes go into `summary`;
    the reader then refuses the stock target as before (`KUBERNETES_CAPTURE_TARGET_INVALID`).
    `parts` names the sensor records the reader reads (default: the lifecycle records).
    """
    if type(target) is dict and target.get('lab') is True:
        return None
    detail = {'schema': SCHEMA, 'qualified': False, 'diagnostic_codes': []}
    summary['sensor_overlay_target'] = detail
    try:
        # The static declaration first: a target without it is refused with its own code
        # and no Kubernetes read.
        declaration(target, parts)
        value = qualify(target, _raw_engine_pod(transport), transport.binding['engine']['container'], parts=parts)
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


def recheck(qualification, target, transport, summary, *, parts=READER_PARTS):
    """After the reads: the same Pod still qualifies with the same document (TOCTOU bound).

    Pod command, args, env and mounts are immutable after creation, and every reader exec
    already re-verifies the owned Pod identity before and after; this closes the window
    for the declaration itself. A failed recheck is a gap code, never a verdict change.
    """
    if qualification is None:
        return True
    try:
        ok = qualify(target, _raw_engine_pod(transport), transport.binding['engine']['container'],
                     parts=parts) == qualification
    except Exception:
        ok = False
    summary['sensor_overlay_target']['recheck_verified'] = ok
    if not ok:
        summary['diagnostic_codes'].append(RECHECK_UNVERIFIED)
    return ok


ADMISSION_SCHEMA = 'guard-stock-overlay-admission/1'
NAMESPACE_NOT_OWNED = 'STOCK_OVERLAY_NAMESPACE_NOT_OWNED'
OWNED_LABEL = 'byul.lab/owned'
# Binding roles whose namespaces a state-changing admission requires to be owned.
OWNED_ROLES = ('engine', 'probe', 'external_probe', 'gateway')
_ADMISSION_KEYS = {'schema', 'qualification', 'qualification_sha256', 'parts', 'state_change', 'owned_namespaces'}


def _owned_namespaces(transport, binding):
    """[{name, uid}] of every bound role namespace, or `SensorOverlayTargetError(NAMESPACE_NOT_OWNED)`.

    One existing bound API read (`get namespaces`, as `engine_startup_binding` reads them).
    Each namespace keeps its bound UID, is not terminating and carries `byul.lab/owned=true`.
    """
    expected = {}
    for role in OWNED_ROLES:
        if role in binding:
            row = binding[role]
            if expected.setdefault(row['namespace'], row['namespace_uid']) != row['namespace_uid']:
                raise SensorOverlayTargetError([NAMESPACE_NOT_OWNED])
    names = sorted(expected)
    try:
        result = transport._call(['get', 'namespaces', *names, '-o', 'json'])
        items = result['items'] if type(result) is dict and result.get('kind') == 'List' else [result]
        if type(items) is not list or any(type(row) is not dict or row.get('kind') != 'Namespace'
                                          or type(row.get('metadata')) is not dict for row in items):
            raise ValueError
        actual = {row['metadata'].get('name'): row['metadata'] for row in items}
    except Exception:
        raise SensorOverlayTargetError(['STOCK_OVERLAY_NAMESPACE_UNAVAILABLE']) from None
    if len(actual) != len(items) or set(actual) != set(names):
        raise SensorOverlayTargetError(['STOCK_OVERLAY_NAMESPACE_UNAVAILABLE'])
    for name in names:
        metadata = actual[name]
        labels = metadata.get('labels') if type(metadata.get('labels')) is dict else {}
        if (metadata.get('uid') != expected[name] or metadata.get('deletionTimestamp')
                or labels.get(OWNED_LABEL) != 'true'):
            raise SensorOverlayTargetError([NAMESPACE_NOT_OWNED])
    return [{'name': name, 'uid': expected[name]} for name in names]


def admit(target, transport, summary, *, parts=READER_PARTS, state_change=False, binding=None, overlay_free=False):
    """None for a lab target; the stock admission document, or None with codes (2026-12-04 decision).

    In order: the static declaration (no Kubernetes read), the running engine Pod qualified
    against it (`qualify`, bound Pod UID) and, for a state-changing caller only, the owned
    namespaces of every bound role. `parts=frozenset()` is a caller that reads no sensor record.
    `binding` defaults to `transport.binding` (the routes transport adds Gateway and the
    external probe). The outcome goes into `summary['stock_overlay_admission']`.
    """
    if type(target) is dict and target.get('lab') is True:
        return None
    if type(state_change) is not bool:
        raise TypeError('state_change')
    detail = {'schema': ADMISSION_SCHEMA, 'admitted': False, 'state_change': state_change,
              'parts': sorted(parts), 'diagnostic_codes': []}
    summary['stock_overlay_admission'] = detail
    try:
        declaration(target, parts, overlay_free=overlay_free)
        binding = transport.binding if binding is None else binding
        engine = binding['engine']
        value = qualify(target, _raw_engine_pod(transport), engine['container'], parts=parts, overlay_free=overlay_free)
        if value['pod_uid'] != engine['pod_uid']:
            raise SensorOverlayTargetError(['SENSOR_OVERLAY_TARGET_POD_CHANGED'])
        owned = _owned_namespaces(transport, binding) if state_change else []
    except SensorOverlayTargetError as error:
        detail['diagnostic_codes'] = error.codes
        return None
    except Exception:
        detail['diagnostic_codes'] = ['SENSOR_OVERLAY_TARGET_POD_UNAVAILABLE']
        return None
    document = {'schema': ADMISSION_SCHEMA, 'qualification': value,
                'qualification_sha256': sha256_hex(canonical_json(value)), 'parts': sorted(parts),
                'state_change': state_change, 'owned_namespaces': owned}
    detail.update(admitted=True, qualification_sha256=document['qualification_sha256'],
                  admission_sha256=sha256_hex(canonical_json(document)), owned_namespaces=deepcopy(owned))
    return document


def valid_admission(value, pod_uid, *, state_change):
    """Shape of an `admit` result bound to the transport's engine Pod UID and its state-change class."""
    return (type(value) is dict and set(value) == _ADMISSION_KEYS and value['schema'] == ADMISSION_SCHEMA
            and valid_qualification(value['qualification'], pod_uid)
            and value['qualification_sha256'] == sha256_hex(canonical_json(value['qualification']))
            and type(value['parts']) is list and all(type(part) is str for part in value['parts'])
            and type(state_change) is bool and value['state_change'] is state_change
            and type(value['owned_namespaces']) is list
            and (not state_change or bool(value['owned_namespaces']))
            and all(type(row) is dict and set(row) == {'name', 'uid'} for row in value['owned_namespaces']))


def recheck_admission(document, target, transport, summary, *, binding=None, overlay_free=False):
    """After the requests: the same engine Pod still qualifies with the same document.

    Returns True for a lab target (no document). A failed recheck is the gap code
    `RECHECK_UNVERIFIED` in `summary['diagnostic_codes']`, never a verdict change.
    """
    if document is None:
        return True
    binding = transport.binding if binding is None else binding
    try:
        ok = qualify(target, _raw_engine_pod(transport), binding['engine']['container'],
                     parts=frozenset(document['parts']), overlay_free=overlay_free) == document['qualification']
    except Exception:
        ok = False
    summary['stock_overlay_admission']['recheck_verified'] = ok
    if not ok:
        summary.setdefault('diagnostic_codes', []).append(RECHECK_UNVERIFIED)
    return ok
