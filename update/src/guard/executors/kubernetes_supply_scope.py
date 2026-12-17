"""SUP-03 supply scope on the stock target and its GPU-less challenge roles (2026-12-04 user decision).

Runs after the existing fixed-template observation of the same dispatch, before any other
main check (the before-main window). In order:
1. stock overlay admission for the engine-callback reader (D1; DECLARED at most);
2. mount exclusivity before, the session's supply-read rows (the record is fixed here),
   in-Pod hashes, mount exclusivity after;
3. the Pod's own read-only hostPath model root hashed on the node for files the in-Pod
   reader leaves unhashed, bound to the attributed OPEN row and a pre-start change time;
4. the container args and environment for secondary sources (own observation);
5. the pinned role records of the two GPU-less role Pods (no engine GPU boot);
6. the admission recheck.
No step changes the engine. Nothing here authenticates a producer: the evidence stays
DECLARED at most, and the role steps are recorded as role Pods, not engine boots.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path, PurePosixPath

from guard.collectors import engine_callbacks
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import ENGINE_CALLBACK_PROFILE, KubernetesHTTP
from guard.runtime.kubernetes_supply_boundary import supply_mount_exclusivity
from . import supply_scope_rules as rules
from . import sensor_overlay_target, supply_window_inputs
from .node_execution_scope import surface

READER_PARTS = frozenset({'engine_callbacks'})
LIMITATIONS = [
    'Supply scope: approved scope against files the engine actually opened; the stock engine has no supply allow-list enforcement (engine_enforcement: none), so blocking is not observed.',
    'Confirmed unapproved consumption comes only from process-attributed audit-hook OPEN rows; inotify rows are unattributed and only block PASS.',
    'The approved file hashes were taken from an earlier inventory of the same bundle, so a normal PASS mainly separates secondary sources outside the model folder and changed hashes.',
    'Challenge: GPU-less role Pods over a copy of the non-weight model files in fresh processes, not an engine GPU boot; detection is a comparison against the reduced approved list.',
    'Overlay-sensor evidence on a stock target: origin DECLARED at most; producers unauthenticated.',
]


def scope_mode(check):
    return any(param.key == rules.POLICY_KEY for param in check.policy_params)


def _started_ns(value):
    return int(datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()) * 1_000_000_000


def _container(pod, name):
    rows = [row for row in pod['spec']['containers'] if row.get('name') == name]
    if len(rows) != 1:
        raise ValueError('SUP03_CONTAINER_UNAVAILABLE')
    return rows[0]


def _mount_facts(pod, container, roots):
    """{root index: read-only} and the model root's hostPath (None when not a hostPath)."""
    volumes = {row.get('name'): row for row in pod['spec'].get('volumes') or [] if type(row) is dict}
    readonly, host = {}, None
    for index, root in enumerate(roots):
        best = None
        for mount in container.get('volumeMounts') or []:
            point = mount.get('mountPath')
            if (type(point) is str and (PurePosixPath(root) == PurePosixPath(point)
                                        or PurePosixPath(root).is_relative_to(PurePosixPath(point)))
                    and (best is None or len(point) > len(best['mountPath']))):
                best = mount
        readonly[index] = best is not None and best.get('readOnly') is True
        if index == 0 and best is not None and best['mountPath'] == root:
            hostpath = (volumes.get(best.get('name')) or {}).get('hostPath')
            host = hostpath.get('path') if type(hostpath) is dict else None
    return readonly, host


def _manifest(cfg):
    path = cfg.get('callback_prepared')
    if type(path) is not str or not path:
        raise ValueError('SUP03_CALLBACK_PREPARED_UNAVAILABLE')
    manifest = engine_callbacks.load_prepared(path)
    roots = manifest.get('supply_roots')
    if (manifest.get('supply_watch') is not True or type(roots) is not list
            or len(roots) != len(rules.ROOT_NAMES)):
        raise ValueError('SUP03_SUPPLY_ROOTS_UNPREPARED')
    return manifest, roots


def collect_scope(executor, ctx, *, template_sha256, template_path, role_pins):
    """(observations, challenge rows, summary) of the scope part; never raises for collection failures."""
    summary = {'schema': rules.SCHEMA, 'limitations': list(LIMITATIONS), 'diagnostic_codes': []}
    document, roles = None, None
    admission = None
    try:
        manifest, roots = _manifest(executor.cfg)
        if roots[1] != template_path:
            raise ValueError('SUP03_TEMPLATE_ROOT_MISMATCH')
        prepared_sha256 = sha256_hex(canonical_json(manifest))
        runner = getattr(executor, '_kubectl_runner', None)
        transport = KubernetesHTTP(ctx.target, ctx.env, duration=120, binary=executor.cfg.get('kubectl_binary', 'kubectl'),
                                   runner=runner, profile=ENGINE_CALLBACK_PROFILE)
        admission = sensor_overlay_target.admit(ctx.target, transport, summary, parts=READER_PARTS)
        if ctx.target.get('lab') is not True and admission is None:
            raise ValueError('SUP03_STOCK_OVERLAY_NOT_ADMITTED')
        from guard.collectors import gpu_input_producers as producers
        from .common_consumption import supply_reads
        from .kubernetes_normal_startup_load import sensor_overlay
        mount_before = supply_mount_exclusivity(transport, roots)
        value = transport.engine_attempt_events(manifest['session'])
        processes, truncated = value['processes'], value['truncated']
        files = producers.supply_open_files(processes)
        hashes = transport.engine_supply_hashes(roots, files) if files else []
        mount_after = supply_mount_exclusivity(transport, roots)
        scope = {'environment_ref': ctx.env.ref().model_dump(mode='json'),
                 'target_sha256': sha256_hex(canonical_json(ctx.target)), 'prepared_sha256': prepared_sha256,
                 'session': manifest['session']}
        record, _ = producers.supply_read_record(processes, hashes, pod=transport.binding['engine'], truncated=truncated,
                                                 mount_before=mount_before, mount_after=mount_after, **scope)
        projection = supply_reads(record, scope)
        pod = transport._verify()['engine']
        container = _container(pod, transport.binding['engine']['container'])
        readonly, host_root = _mount_facts(pod, container, roots)
        attributed = rules._attributed_rows(processes)
        hashed = {(item['root'], item['relative']) for item in hashes if item.get('state') == 'hashed'}
        wanted = sorted(relative for (root, relative), rows in attributed.items()
                        if root == 0 and (root, relative) not in hashed and any(row.get('regular') is True for row in rows))
        node, node_codes = rules.node_hashes(host_root, wanted, attributed,
                                             _started_ns(transport.binding['engine']['started_at']),
                                             runner=runner if transport.injected else None)
        _, overlay_args = sensor_overlay(ctx.target)
        secondary, secondary_gaps = rules.secondary_sources(container, overlay_args, surface(ctx.env))
        document = rules.evaluate(processes, projection, hashes, node, ctx.policy_values[rules.POLICY_KEY],
                                  template_sha256=template_sha256, readonly=readonly, secondary=secondary,
                                  secondary_gaps=secondary_gaps + node_codes, producer=record['producer'])
        if not sensor_overlay_target.recheck_admission(admission, ctx.target, transport, summary):
            document['gaps'] = sorted({*document['gaps'], sensor_overlay_target.RECHECK_UNVERIFIED})
            document['supply_scope_complete'] = False
        summary['record_sha256'] = sha256_hex(canonical_json(record))
        summary['kubernetes_callback'] = transport.report()
    except Exception as error:  # noqa: BLE001 - every collection failure is a code, never a verdict
        code = str(error) if str(error).startswith('SUP03_') else 'SUP03_SUPPLY_SCOPE_UNAVAILABLE'
        summary['diagnostic_codes'].append(code)
    if role_pins is not None:
        try:
            pinned = supply_window_inputs.read_roles(executor.cfg, role_pins)
            records = {role: rules.validate_role_record(pinned[role]['prepared'], role=role,
                                                        target_sha256=pinned[role]['target_sha256'],
                                                        producer_sha256=role_pins['record_producer'])
                       for role in ('normal', 'challenge')}
            roles = rules.evaluate_roles(records['normal'], records['challenge'], ctx.policy_values[rules.POLICY_KEY])
            roles['producer_registered'] = rules.role_producer_registered(records['normal'], records['challenge'])
            roles['record_sha256'] = {role: sha256_hex(canonical_json(records[role])) for role in records}
        except (KeyError, TypeError, ValueError) as error:
            summary['diagnostic_codes'].append(str(error) if str(error).startswith(('SUP03_', 'SUPPLY_WINDOW_'))
                                               else 'SUP03_ROLE_RECORD_INVALID')
    else:
        summary['diagnostic_codes'].append('SUP03_ROLE_INPUTS_UNAVAILABLE')
    summary['scope'] = document
    summary['roles'] = roles
    requalified = document is not None and document['requalified_producer']
    challenge_collected = bool(roles and roles['producer_registered'])
    observations = {
        'template_consumer_verified': {'value': bool(document and document['template_consumer_verified']),
                                       'collected': True},
        'supply_scope_complete': {'value': bool(document and document['supply_scope_complete']), 'collected': True},
        'consumed_supply_unapproved': {'value': document['consumed_supply_unapproved'] if requalified else None,
                                       'collected': requalified},
        'supply_exclusion_challenge_detected': {
            # Any role record gap (unwatched native reads, an unhashed approved file, a producer gap) leaves
            # the detection unproved: it never reads as detected.
            'value': bool(roles['normal_clean'] and roles['detected'] and not roles['gaps']) if challenge_collected else None,
            'collected': challenge_collected},
    }
    if roles is not None and not roles['producer_registered']:
        summary['diagnostic_codes'].append('SUP03_ROLE_PRODUCER_NOT_REGISTERED')
    scope_note = {'profile': rules.SCHEMA, 'engine_gpu_boot': False, 'engine_enforcement': 'none',
                  'detection': 'reduced approved-list comparison'}
    challenges = [
        {'step': None, 'attempted': requalified,
         'observations': {**scope_note, 'scope': 'running engine supply-read record (stock overlay, DECLARED)'}},
        {'step': None, 'attempted': bool(challenge_collected and roles['bundle_verified'] and roles['executed']['normal']),
         'observations': {**scope_note, 'scope': 'reduced approved list over the role copy (GPU-less role Pod)'}},
        {'step': None, 'attempted': bool(challenge_collected and roles['executed']['challenge'] and roles['bundle_verified']),
         'observations': {**scope_note, 'scope': 'fresh CPU process in the challenge role Pod, not an engine GPU boot'}},
    ]
    summary['diagnostic_codes'] = sorted(set(summary['diagnostic_codes']))
    return observations, challenges, summary
