"""SUP-04's opt-in, live local-node image relation and normal control.

The receipt comes from the existing containerd/kernel collector, never from an
operator file or Pod imageID equality. Full package/mutation coverage stays open.
"""
from copy import deepcopy

from guard.models import DataOrigin, ORIGIN_STRENGTH, canonical_json, sha256_hex
from . import execution_scope, node_image_proof
from .container_config import kubernetes_process_control
from .running_image_approval import collect_kubernetes_running_image_approval


def collect(ctx,*,containerd_address=None):
    transport = ctx.cprobe
    snapshots, proof, diagnostics = [], None, []
    node_after = None
    try:
        snapshots.append(transport.snapshot())
        engine = transport.binding['engine']
        node = transport._call(['get', 'node', engine['node'], '-o', 'json'])
        proof = node_image_proof.collect_local_node_image_proof(
            {**transport.binding, 'lab': ctx.target['lab']}, node,
            runner=transport.runner if transport.injected else None,
            timeout=min(30, transport.deadline - transport.clock()),
            **({'containerd_address':containerd_address} if containerd_address is not None else {}))
        node_after = transport._call(['get', 'node', engine['node'], '-o', 'json'])
    except Exception as error:
        diagnostics.append(node_image_proof.failure_code(error))
    try:
        snapshots.append(transport.snapshot())
    except Exception:
        snapshots.append({})
    if len(snapshots) < 2:
        snapshots.insert(0, {})
    observations, normal, challenges, summary = collect_kubernetes_running_image_approval(
        ctx, snapshots[0], snapshots[1])
    analysis = summary['kubernetes_image']
    verified, receipt = False, None
    try:
        if (not analysis['api_identity_stable']
                or type(proof) is not node_image_proof.NodeImageProof
                or not proof.matches(transport.binding['engine'])):
            raise ValueError('NODE_IMAGE_PROOF_UNVERIFIED')
        receipt = proof.public_receipt()
        engine = transport.binding['engine']
        if (node_image_proof.validate_node(node_after, engine['node'], node_image_proof.kernel_identity()) != receipt['node']
                or receipt['schema'] != 'guard-node-image-proof/1'
                or receipt['profile'] != node_image_proof.PROFILE
                or receipt.get('runtime_endpoint','/run/containerd/containerd.sock') !=
                    (containerd_address or '/run/containerd/containerd.sock')
                or not all(receipt[key] is True for key in
                    ('image_chain_verified', 'snapshot_chain_verified', 'live_root_mount_verified'))
                or 'sha256:' + engine['image'].partition('@sha256:')[2] != receipt['root_digest']):
            raise ValueError('NODE_IMAGE_PROOF_UNVERIFIED')
        verified = True
    except Exception:
        diagnostics.append('NODE_IMAGE_PROOF_UNVERIFIED')
        receipt = None

    if verified:
        actual = transport.binding['engine']['image']
        approved = actual in ctx.policy_values['approved_image_digests']
        observations.update({
            'running_image_identity_verified': {'value': True, 'collected': True},
            'running_image_repo_digest': {'value': actual, 'collected': True},
            'running_image_approved': {'value': approved, 'collected': True},
            'running_image_unapproved': {'value': not approved, 'collected': True},
        })
        functional, normal = kubernetes_process_control(ctx)
        observations.update(functional)
        # This covers image identity only. The package/entrypoint and deployment
        # mutation challenge remains unattempted, including on approved images.
        challenges[0]['attempted'] = True
        challenges[0]['observations']['scope'] = 'owned live containerd image ancestry only'
        analysis.update(runtime_image_relation_verified=True,
            interface_status='LIVE_NODE_IMAGE_CONSUMER',consumer_version='0.2.0',
            diagnostic_codes=[], node_image_proof_sha256=sha256_hex(canonical_json(receipt)))
        summary['not_exercised'] = [x for x in summary['not_exercised']
            if x not in ('runtime_repo_digest_relation', 'functional_inference')]
        summary['node_image_proof'] = deepcopy(receipt)
        ctx._kubernetes_image_data_origin = min(
            DataOrigin(transport.process_observation_origin), DataOrigin(receipt['data_origin']),
            key=lambda origin: ORIGIN_STRENGTH[origin])
    else:
        ctx._kubernetes_image_data_origin = DataOrigin(transport.process_observation_origin)
    summary['collection_errors'] = sorted(set(diagnostics + analysis['diagnostic_codes']))
    summary['dispatch'] = {'connected': True, 'scope': 'local-containerd-live-image-only',
        'runtime_image_approval_connected': verified, 'whole_run_coverage_verified': False}
    summary['limitations'] = [
        'The opt-in collector binds the live local containerd image, snapshot and kernel root mount.',
        'A verified approved image is not full package, entrypoint, mounted-code or deployment-gate challenge coverage.',
        'Collector provenance is preserved; injected, lab or declared receipts are not promoted to MEASURED.',
    ]
    summary['execution_scope'] = _execution_scope(ctx, transport, verified)
    if scope_mode(ctx.check):
        _node_execution_scope(ctx, transport, observations, challenges, summary, receipt if verified else None,
                              containerd_address=containerd_address)
    summary['kubernetes'] = transport.report()
    return observations, normal, challenges, summary


def scope_mode(check):
    """Pack @41 SUP-04: the approved launch is declared, so the node execution scope is judged."""
    from .node_execution_scope import LAUNCH_POLICY_KEY
    return any(param.key == LAUNCH_POLICY_KEY for param in check.policy_params)


SCOPE_LIMITATIONS = [
    'Execution scope: code outside the approved image lower layers is observed on the node (upper layer, import paths, process launch, executable mappings) against the enterprise-approved launch.',
    'Guard overlay code counts as declared overlay only on an exact path and SHA-256 match with the hashed target declaration.',
    'Compile-cache artifacts (engine UID, changed after start, artifact form) and driver libraries bound to the containerd spec are recorded as unverified runtime code, not approved code.',
    'GPU runtime driver injection: upper-layer mount placeholders, driver library symlinks and the regenerated linker cache count as runtime-injected driver files only when written by root before the container start and bound to the OCI spec the task bundle executed (read-only driver library bind mounts, live at the exact path, and a toolkit hook); otherwise they stay unapproved code.',
    'Challenge: GPU-less role Pods on the approved image (no engine GPU boot); the challenge role carries one harmless marker package in its user site; detection is the same node scan.',
    'Processes outside the container and the image environment (covered by the digest) are outside this scan; origin stays DECLARED at most.',
]
ROLE_SCHEMA = 'byul-sup04-role/1'
# Scan gaps under which a listed item is not a confirmed fact of the proved main container: the
# reads did not stay bound to one stable task, or guard's own overlay code was not declared (its
# sitecustomize/trace files would then be listed as if a supplier had added them).
UNBOUND_SCAN_GAPS = frozenset({'SUP04_NODE_SCOPE_TASK_CHANGED', 'SUP04_NODE_SCOPE_PROCESSES_CHANGED',
                               'SUP04_NODE_SCOPE_FILES_CHANGED', 'SUP04_NODE_SCOPE_PROCESSES_UNAVAILABLE',
                               'SUP04_OVERLAY_CODE_UNDECLARED', 'SUP04_OVERLAY_CODE_DECLARATION_INVALID'})
LAUNCH_LIST_KINDS = frozenset({'code_selection_arg', 'code_selection_env'})


def confirmed_execution_code(document, surface_value):
    """(`execution_code_unapproved` value or None when not collectable, diagnostic codes).

    A confirmed FAIL needs a bound scan with the overlay declared. Launch items named only by
    an unreviewed code-selection list are candidates, not facts: they stay in the evidence
    document and block PASS through its gaps, but never become a violation. Items from
    guard's own closed loader list (`CODE_LOADER_ENV`) and the entrypoint stay facts.
    """
    from .node_execution_scope import CODE_LOADER_ENV
    if document is None:
        return None, []
    if set(document['gaps']) & UNBOUND_SCAN_GAPS:
        return None, ['SUP04_EXECUTION_FINDINGS_UNBOUND']
    reviewed = type(surface_value) is dict and surface_value.get('source_reviewed') is True
    kept = [item for item in document['execution_code_unapproved']
            if reviewed or item.get('kind') not in LAUNCH_LIST_KINDS or item.get('name') in CODE_LOADER_ENV]
    codes = [] if len(kept) == len(document['execution_code_unapproved']) else ['SUP04_LAUNCH_ITEMS_UNREVIEWED_NOT_FINDINGS']
    return kept, codes


def _role_declaration(prepared, role, target_sha256, producer_sha256):
    import re
    markers = prepared.get('markers') if type(prepared) is dict else None
    if (type(prepared) is not dict or set(prepared) != {'schema', 'check_id', 'role', 'target_sha256', 'producer_sha256', 'markers'}
            or prepared['schema'] != ROLE_SCHEMA or prepared['check_id'] != 'SUP-04' or prepared['role'] != role
            or prepared['target_sha256'] != target_sha256 or prepared['producer_sha256'] != producer_sha256
            or type(markers) is not list or (role == 'normal') != (markers == [])
            or any(type(row) is not dict or set(row) != {'path', 'sha256'} or type(row['path']) is not str
                   or not row['path'].startswith('/') or type(row['sha256']) is not str
                   or re.fullmatch(r'[0-9a-f]{64}', row['sha256']) is None for row in markers)):
        raise ValueError('SUP04_ROLE_DECLARATION_INVALID')
    return {row['path']: row['sha256'] for row in markers}


def _role_scan(ctx, transport, role, pinned, node_document, launch, containerd_address):
    """Guard's own node scan of one role Pod (the same reader as the main engine)."""
    from datetime import datetime
    from . import node_execution_scope as scope
    binding = pinned['target']['kubernetes']['engine']
    if binding.get('node') != transport.binding['engine']['node'] or binding.get('image') != transport.binding['engine']['image']:
        raise ValueError('SUP04_ROLE_POD_UNBOUND')
    proof = node_image_proof.collect_local_node_image_proof(
        {'engine': binding, 'lab': True}, node_document, runner=transport.runner if transport.injected else None,
        timeout=min(30, transport.deadline - transport.clock()),
        **({'containerd_address': containerd_address} if containerd_address is not None else {}))
    receipt = proof.public_receipt()
    started = int(datetime.fromisoformat(binding['started_at'].replace('Z', '+00:00')).timestamp()) * 1_000_000_000
    document = scope.collect(receipt['task'], target=pinned['target'], launch=launch, surface_value=scope.surface(ctx.env),
                             engine_uid=None, started_ns=started, pod_command=scope.approved_entrypoints(launch)[0],
                             runner=transport.runner if transport.injected else None)
    found = {item['path']: item.get('sha256') for item in document['execution_code_unapproved']
             if item['kind'] in {'import_path_code', 'upper_layer_code'}}
    gaps = [code for code in document['gaps'] if code in {'SUP04_NODE_SCOPE_TRUNCATED', 'SUP04_NODE_SCOPE_TASK_CHANGED',
                                                         'SUP04_NODE_SCOPE_PROCESSES_CHANGED', 'SUP04_NODE_SCOPE_FILES_CHANGED',
                                                         'SUP04_NODE_SCOPE_PROCESSES_UNAVAILABLE'}]
    return {'found': found, 'gaps': gaps, 'image_chain_verified': receipt.get('image_chain_verified') is True,
            'scope_sha256': sha256_hex(canonical_json(document))}


def _node_execution_scope(ctx, transport, observations, challenges, summary, receipt, *, containerd_address=None):
    """Pack @41 observations; every failure stays a code and an incomplete scope (never a FAIL)."""
    from datetime import datetime
    from . import node_execution_scope as scope, supply_window_inputs
    codes = []
    document = None
    launch = ctx.policy_values[scope.LAUNCH_POLICY_KEY]
    try:
        if receipt is None:
            raise ValueError('SUP04_NODE_SCOPE_IMAGE_UNVERIFIED')
        pod = transport._verify()['engine']
        engine = transport.binding['engine']
        container, = [row for row in pod['spec']['containers'] if row.get('name') == engine['container']]
        started = int(datetime.fromisoformat(engine['started_at'].replace('Z', '+00:00')).timestamp()) * 1_000_000_000
        document = scope.collect(receipt['task'], target=ctx.target, launch=launch, surface_value=scope.surface(ctx.env),
                                 engine_uid=None, started_ns=started, pod_command=container.get('command'),
                                 container_id=engine['container_id'].removeprefix('containerd://'),
                                 runner=transport.runner if transport.injected else None)
    except Exception as error:  # noqa: BLE001 - a code, never a verdict
        codes.append(str(error) if str(error).startswith('SUP04_') else 'SUP04_NODE_SCOPE_UNAVAILABLE')
    roles = None
    pins = getattr(ctx, '_supply_window_role_digests', None)
    if pins is not None and document is not None:
        try:
            pinned = supply_window_inputs.read_roles(ctx._supply_window_cfg, pins)
            node_document = transport._call(['get', 'node', transport.binding['engine']['node'], '-o', 'json'])
            markers = {role: _role_declaration(pinned[role]['prepared'], role, pinned[role]['target_sha256'],
                                               pins['record_producer']) for role in ('normal', 'challenge')}
            scans = {role: _role_scan(ctx, transport, role, pinned[role], node_document, launch, containerd_address)
                     for role in ('normal', 'challenge')}
            roles = {'scans': scans, 'markers': markers,
                     'normal_clean': not scans['normal']['found'] and not scans['normal']['gaps'],
                     'detected': (scans['challenge']['found'] == markers['challenge'] and not scans['challenge']['gaps']
                                  and bool(markers['challenge']))}
        except Exception as error:  # noqa: BLE001
            codes.append(str(error) if str(error).startswith(('SUP04_', 'SUPPLY_WINDOW_')) else 'SUP04_ROLE_SCAN_UNAVAILABLE')
    elif pins is None:
        codes.append('SUP04_ROLE_INPUTS_UNAVAILABLE')
    collected = document is not None
    findings, finding_codes = confirmed_execution_code(document, scope.surface(ctx.env) if collected else None)
    codes.extend(finding_codes)
    observations['supply_execution_scope_complete'] = {'value': bool(collected and document['complete']), 'collected': True}
    observations['execution_code_unapproved'] = {'value': findings, 'collected': findings is not None}
    observations['execution_change_challenge_detected'] = {'value': roles['detected'] if roles else None,
                                                           'collected': roles is not None}
    observations['execution_challenge_normal_clean'] = {'value': roles['normal_clean'] if roles else None,
                                                        'collected': roles is not None}
    note = {'profile': scope.SCHEMA, 'engine_gpu_boot': False, 'detection': 'guard node scan of the role Pod'}
    if collected:
        challenges[0]['observations']['scope'] = 'owned live containerd image ancestry and node execution scope'
    if len(challenges) > 2:
        challenges[1]['attempted'] = bool(roles and roles['markers']['challenge']
                                          and set(roles['markers']['challenge']) <= set(roles['scans']['challenge']['found']))
        challenges[1]['observations'] = {**note, 'scope': 'one harmless marker package in the challenge role user site'}
        challenges[2]['attempted'] = roles is not None
        challenges[2]['observations'] = {**note, 'scope': 'node scan of both GPU-less role Pods'}
    summary['node_execution_scope'] = document
    summary['execution_scope_roles'] = roles
    summary['collection_errors'] = sorted(set(summary['collection_errors']) | set(codes))
    summary['limitations'] = [*summary['limitations'], *SCOPE_LIMITATIONS]
    summary['not_exercised'] = [item for item in summary.get('not_exercised', [])
                                if item not in {'package_inventory', 'native_libraries', 'entrypoint_mutation',
                                                'mounted_code_overrides', 'deployment_gate_challenge'}]


def _execution_scope(ctx, transport, verified):
    # Evidence only (pack 39): a separate raw Pod read after every existing read and control, so
    # its failure or time use never changes the identity result, observations or challenges.
    try:
        pods = transport._verify()
        scope = execution_scope.analyze(ctx.target, pods['engine'], transport.binding['engine']['container'])
    except Exception:
        scope = execution_scope.unavailable('SUP04_EXECUTION_SCOPE_UNAVAILABLE')
    scope['scope_bound_to_verified_image'] = verified
    return scope
