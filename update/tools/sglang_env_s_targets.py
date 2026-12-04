"""Prepare exact environment S targets from saved node and Pod observations."""
import csv
from io import StringIO
from pathlib import Path
import re
from tempfile import TemporaryDirectory

import yaml

from guard.adapters.sglang_templates import MODEL_TEMPLATE_FILES
from guard.collectors.model_mapping import validate_model_mapping
from guard.models import DataOrigin, Environment, canonical_json, new_id, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_binding import verify_owned_pod
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from guard.store.bundle import _publish_directory
from tools import sglang_env_s_workloads as workloads
from tools.gpu_a_run_inputs import _binding
from tools.sglang_campaign import startup_target


def _read(path, cap):
    with path.open('rb') as stream:
        raw = stream.read(cap + 1)
    if not 0 < len(raw) <= cap:
        raise ValueError('SGLANG_ENV_S_INPUT_FILE_SIZE_INVALID')
    return raw


def _manifest(root, side, entry, kind, suffix):
    name = f'{side}-{suffix}'
    if entry.get(kind) != name:
        raise ValueError('SGLANG_ENV_S_TARGET_MANIFEST_MISMATCH')
    raw = _read(root / name, 65536)
    if sha256_hex(raw) != entry.get(kind + '_sha256'):
        raise ValueError('SGLANG_ENV_S_TARGET_MANIFEST_MISMATCH')
    return yaml.safe_load(raw)


def _model_identity(inventory, model_lock):
    files = sorted(({key: row[key] for key in ('path', 'bytes', 'sha256')} for row in model_lock['files']),
                   key=lambda row: row['path'])
    digest = sha256_hex(canonical_json(files))
    expected = {'scope': 'all', 'file_count': len(files), 'total_bytes': sum(row['bytes'] for row in files),
                'files': files, 'inventory_sha256': digest}
    if canonical_json(inventory) != canonical_json(expected):
        raise ValueError('SGLANG_ENV_S_TARGET_MODEL_INVENTORY_MISMATCH')
    return digest


def _node_identity(node, gpu_csv):
    rows = list(csv.reader(StringIO(gpu_csv), skipinitialspace=True))
    if (node.get('kind') != 'Node' or node['metadata'].get('deletionTimestamp')
            or node['status']['nodeInfo']['architecture'] != 'amd64'
            or node['status']['allocatable'].get('nvidia.com/gpu') != '1'
            or not any(row.get('type') == 'Ready' and row.get('status') == 'True' for row in node['status']['conditions'])
            or len(rows) != 1 or len(rows[0]) != 2 or rows[0][0] not in {'NVIDIA L4', 'L4'}
            or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,3}', rows[0][1])):
        raise ValueError('SGLANG_ENV_S_TARGET_NODE_GPU_UNVERIFIED')
    return node['metadata']['name'], rows[0][1]


def _hardware_inputs(node, gpu, inventory, *, model_lock_sha256):
    originals = {key: _read(path, cap) for key, path, cap in (
        ('node', node, 2 * 1024 * 1024), ('gpu_query', gpu, 1024), ('inventory', inventory, 2 * 1024 * 1024))}
    node_name, driver = _node_identity(strict_json(originals['node'], limit=2 * 1024 * 1024),
                                       originals['gpu_query'].decode('utf-8'))
    model_lock_raw = _read(workloads.LOCKS / 'model-lock-env-s.json', 65536)
    if sha256_hex(model_lock_raw) != model_lock_sha256:
        raise ValueError('SGLANG_ENV_S_TARGET_MODEL_LOCK_CHANGED')
    model_lock = strict_json(model_lock_raw, limit=65536)
    inventory_document = strict_json(originals['inventory'], limit=2 * 1024 * 1024)
    digest = _model_identity(inventory_document, model_lock)
    return (node_name, driver, digest, inventory_document['files']), {key: sha256_hex(raw) for key, raw in originals.items()}


def _environment(image, driver, digest, origin):
    return Environment(id=new_id('ENV'), data_origin=origin,
        engine={'name': 'sglang', 'version': image['version'], 'image_digest': image['pinned_image'],
                'source_commit_status': 'UNVERIFIED'},
        runtime={'gpu_count': 1, 'gpu_model': 'NVIDIA L4', 'driver': driver, 'tp_size': 1, 'pp_size': 1, 'dp_size': 1},
        model={'id': workloads.MODEL_ID, 'revision': workloads.MODEL_REVISION, 'inventory_sha256': digest},
        facts={'gateway': {'value': True, 'origin': origin, 'source': 'environment-s workload declaration'}}).seal()


def _write_documents(out, raw_outputs):
    with TemporaryDirectory(dir=out.parent, prefix='.env-s-binding-') as temporary:
        staged = Path(temporary) / 'ready'
        staged.mkdir(mode=0o700)
        for name, raw in raw_outputs.items():
            with (staged / name).open('xb') as stream:
                stream.write(raw)
        _publish_directory(staged, out)


def prepare_environments(*, spec, node_path, gpu_path, inventory_path, example, out):
    images, locks = workloads._locks(spec)
    (node, driver, digest, _), inputs = _hardware_inputs(node_path, gpu_path, inventory_path,
                                                       model_lock_sha256=locks['model_lock_sha256'])
    origin = DataOrigin.EXAMPLE if example else DataOrigin.DECLARED
    environments = {side: _environment(image, driver, digest, origin) for side, image in images.items()}
    raw_outputs = {f'{side}-environment.json': canonical_json(env.to_dict()) for side, env in environments.items()}
    audit = {'schema': 'guard-sglang-env-s-environment-preparation/1', 'data_origin': origin.value,
             'node': node, 'inputs_sha256': inputs, **locks,
             'environments': {side: env.ref().model_dump(mode='json') for side, env in environments.items()},
             'files': {name: sha256_hex(raw) for name, raw in raw_outputs.items()},
             'pods_bound': False, 'installed_engine_version_verified': False, 'gateway_verified': False,
             'live_cluster_contacted': False, 'gpu_execution': False}
    _write_documents(out, {**raw_outputs, 'environments-preparation.json': canonical_json(audit)})
    return audit


def _container(pod_spec, name):
    container, = [row for row in pod_spec['containers'] if row['name'] == name]
    return container


def _match_mounts(actual, planned, pod_spec, rendered_spec):
    live_mounts = {row['name']: row for row in actual.get('volumeMounts', [])}
    planned_mounts = {row['name']: row for row in planned.get('volumeMounts', [])}
    if live_mounts.keys() != planned_mounts.keys() or len(live_mounts) != len(actual.get('volumeMounts', [])):
        raise ValueError('SGLANG_ENV_S_TARGET_MOUNT_MISMATCH')
    live_volumes = {row['name']: row for row in pod_spec['volumes']}
    rendered_volumes = {row['name']: row for row in rendered_spec['volumes']}
    for name, mount in planned_mounts.items():
        observed = live_mounts[name]
        if any(observed.get(key) != field for key, field in mount.items()) or any(
                observed.get(key) != mount.get(key) for key in ('subPath', 'subPathExpr', 'mountPropagation')):
            raise ValueError('SGLANG_ENV_S_TARGET_MOUNT_MISMATCH')
        if observed.get('readOnly', False) is not mount.get('readOnly', False):
            raise ValueError('SGLANG_ENV_S_TARGET_MOUNT_MISMATCH')
        for key, field in rendered_volumes[name].items():
            if live_volumes[name].get(key) != field:
                raise ValueError('SGLANG_ENV_S_TARGET_MOUNT_MISMATCH')


def _verify_pod(pod, namespace, template, *, role, run_id, node, image, acceptable_ids):
    name = 'engine' if role == 'serving-engine' else 'probe'
    mobile = _binding(pod, namespace, name, role)
    pod_spec, rendered_spec = pod['spec'], template['spec']
    observed, planned = _container(pod_spec, name), _container(rendered_spec, name)
    if (pod.get('kind') != 'Pod' or pod['metadata']['namespace'] != template['metadata']['namespace']
            or mobile['node'] != node or mobile['restart_count'] != 0 or mobile['image'] != image
            or mobile['image_id'].split('@')[-1] not in acceptable_ids
            or any(observed.get(key) != planned.get(key) for key in ('image', 'command', 'args', 'workingDir', 'imagePullPolicy'))
            or observed.get('envFrom') or observed.get('env', []) != planned.get('env', [])
            or {row['name'] for row in pod_spec['containers']} != {row['name'] for row in rendered_spec['containers']}
            or pod_spec.get('initContainers') or pod_spec.get('ephemeralContainers')
            or pod_spec.get('runtimeClassName') != rendered_spec.get('runtimeClassName')
            or any(pod_spec.get('securityContext', {}).get(key) != rendered_spec['securityContext'][key]
                   for key in ('runAsUser', 'runAsGroup', 'runAsNonRoot'))
            or pod_spec.get('automountServiceAccountToken') is not False):
        raise ValueError('SGLANG_ENV_S_TARGET_POD_MISMATCH:' + name)
    if name == 'probe' and mobile['pod'] != template['metadata']['name']:
        raise ValueError('SGLANG_ENV_S_TARGET_POD_MISMATCH:probe')
    if any(observed.get('resources', {}).get(section, {}).get('nvidia.com/gpu') !=
           planned['resources'].get(section, {}).get('nvidia.com/gpu') for section in ('requests', 'limits')):
        raise ValueError('SGLANG_ENV_S_TARGET_GPU_REQUEST_MISMATCH:' + name)
    _match_mounts(observed, planned, pod_spec, rendered_spec)
    verify_owned_pod(pod, namespace['metadata'], mobile, run_id, require_ready=name == 'probe')
    return mobile, observed


def prepare(*, spec, workload_path, side, environment_path, namespace_path, engine_path, probe_path, node_path,
            gpu_path, inventory_path, context, example, out, cilium_paths=None):
    index_raw = _read(workload_path, 65536)
    index = strict_json(index_raw, limit=65536)
    images, locks = workloads._locks(spec)
    entry, image = index['sides'][side], images[side]
    if (index.get('schema') != 'guard-sglang-env-s-workloads/1' or index.get('model_id') != workloads.MODEL_ID
            or index.get('model_revision') != workloads.MODEL_REVISION or any(index.get(k) != v for k, v in locks.items())
            or entry.get('version') != image['version'] or entry.get('image') != image['pinned_image']):
        raise ValueError('SGLANG_ENV_S_TARGET_WORKLOAD_SCOPE_INVALID')
    deployment = _manifest(workload_path.parent, side, entry, 'deployment', 'engine.deployment.yaml')
    probe_manifest = _manifest(workload_path.parent, side, entry, 'probe', 'probe.pod.yaml')
    pod_template = deployment['spec']['template']
    pod_spec = pod_template['spec']
    trace_root = entry['node_root'] + '/' + workloads.PROFILER_TRACE_DIR
    if (entry.get('profiler_trace_root') != trace_root
            or workloads._volume('guard-profiler-traces', trace_root) not in pod_spec['volumes']
            or {'name': 'guard-profiler-traces', 'mountPath': workloads.PROFILER_TRACE_MOUNT}
            not in _container(pod_spec, 'engine')['volumeMounts']):
        raise ValueError('SGLANG_ENV_S_TARGET_PROFILER_TRACE_MOUNT_UNVERIFIED')
    # Namespace belongs to the deployment; the template only carries labels.
    pod_template['metadata']['namespace'] = deployment['metadata']['namespace']
    paths = {'namespace': namespace_path, 'engine': engine_path, 'probe': probe_path}
    originals = {key: _read(path, 2 * 1024 * 1024) for key, path in paths.items()}
    namespace, engine_pod, probe_pod = (strict_json(raw, limit=2 * 1024 * 1024) for raw in originals.values())
    (node_name, driver, digest, model_files), hardware_inputs = _hardware_inputs(
        node_path, gpu_path, inventory_path, model_lock_sha256=locks['model_lock_sha256'])
    env_raw = _read(environment_path, 65536)
    env = Environment.model_validate(strict_json(env_raw, limit=65536))
    origin = DataOrigin.EXAMPLE if example else DataOrigin.DECLARED
    expected = _environment(image, driver, digest, origin)
    if not env.hash_ok() or any(getattr(env, key) != getattr(expected, key)
            for key in ('engine', 'runtime', 'model', 'adapter', 'facts', 'data_origin')):
        raise ValueError('SGLANG_ENV_S_TARGET_ENVIRONMENT_MISMATCH')
    run_id = entry['run_id']
    if (namespace.get('kind') != 'Namespace' or namespace['metadata'].get('name') != deployment['metadata']['namespace']
            or namespace['status'].get('phase') != 'Active'
            or pod_template['metadata']['labels'].get('guard.run') != run_id
            or probe_manifest['metadata']['labels'].get('guard.run') != run_id
            or probe_manifest['metadata']['name'] != entry['probe_name']):
        raise ValueError('SGLANG_ENV_S_TARGET_NAMESPACE_SCOPE_INVALID')
    accepted = {image['manifest_digest'], image['config_digest']}
    engine, container = _verify_pod(engine_pod, namespace, pod_template, role='serving-engine', run_id=run_id,
        node=node_name, image=image['pinned_image'], acceptable_ids=accepted)
    probe, _ = _verify_pod(probe_pod, namespace, probe_manifest, role='engine-test-probe', run_id=run_id,
        node=node_name, image=image['pinned_image'], acceptable_ids=accepted)
    ref = env.ref().model_dump(mode='json')
    argv = container['args']
    alias = argv[argv.index('--served-model-name') + 1]
    mapping = {'schema': 'guard.model-request-mapping/1', 'environment_ref': ref, 'repository_id': env.model.id,
               'revision': env.model.revision, 'served_model_name': alias, 'host_snapshot': workloads.MODEL_HOST,
               'container_mount': '/models', 'inventory_sha256': digest}
    validate_model_mapping(env, mapping)
    template_files = {row['path']: {key: row[key] for key in ('bytes', 'sha256')}
                      for row in model_files if row['path'] in MODEL_TEMPLATE_FILES}
    if template_files.keys() != set(MODEL_TEMPLATE_FILES):
        raise ValueError('SGLANG_ENV_S_TARGET_MODEL_TEMPLATE_INPUTS_MISSING')
    config, = ({key: row[key] for key in ('bytes', 'sha256')} for row in model_files if row['path'] == 'config.json')
    target = {'schema': 'guard-kubernetes-request-binding-target/1', 'topology': 'kubernetes-owned-direct', 'lab': False,
              'engine_kind': 'sglang', 'environment_ref': ref, 'model_mapping': mapping,
              'origins': {'trusted': {'network': 'kubernetes-probe'}},
              'engine': {'trusted_url': f"http://{engine['pod_ip']}:8000", 'image_digest': image['pinned_image'],
                         'command': container['command']},
              'comparison_config': {'launch': {'argv': argv,
                 'model_template_supply': {'inventory_sha256': digest, 'files': template_files},
                 'model_config_input': {'inventory_sha256': digest, **config},
                 'max_model_len': int(argv[argv.index('--context-length') + 1])}},
              'kubernetes': {'context': context, 'run_id': run_id, 'engine': engine, 'probe': probe}}
    fixture = workloads.bound_template_fixture(entry, deployment)
    if fixture is not None:
        target['observed_version'] = image['version']
        target['comparison_config']['launch']['chat_template'] = fixture
    if example:
        target['synthetic'] = True
    if cilium_paths is not None:
        from guard.executors.kubernetes_passive_egress_policy import cilium_agent_binding

        if cilium_paths.keys() != {'cilium-namespace', 'cilium-daemonset', 'cilium-pod'}:
            raise ValueError('SGLANG_ENV_S_CILIUM_INPUTS_INCOMPLETE')
        try:
            cilium = {name: _read(path, 2 * 1024 * 1024) for name, path in cilium_paths.items()}
            agent_ns, daemonset, pod = (strict_json(cilium[name], limit=2 * 1024 * 1024)
                                       for name in ('cilium-namespace', 'cilium-daemonset', 'cilium-pod'))
            target['cilium_agent'] = cilium_agent_binding(agent_ns, daemonset, pod, engine, pod['metadata']['name'])
        except (KeyError, OSError, TypeError, ValueError):
            raise ValueError('SGLANG_ENV_S_CILIUM_AGENT_UNVERIFIED') from None
        originals.update(cilium)
    KubernetesHTTP(target, env, duration=1, profile=REQUEST_BINDING_PROFILE)
    startup = startup_target(env, target)
    raw_outputs = {'environment.json': env_raw, 'target.json': canonical_json(target),
                   'startup-target.json': canonical_json(startup)}
    audit = {'schema': 'guard-sglang-env-s-target-preparation/1', 'side': side, 'version': image['version'],
             'environment_ref': ref, 'data_origin': origin.value, 'model_inventory_sha256': digest,
             'workloads_sha256': sha256_hex(index_raw),
             'inputs_sha256': {**hardware_inputs, 'environment': sha256_hex(env_raw),
                               **{key: sha256_hex(raw) for key, raw in originals.items()}},
             'files': {name: sha256_hex(raw) for name, raw in raw_outputs.items()},
             'installed_engine_version_verified': False, 'gateway_verified': False, 'live_cluster_contacted': False,
             'gpu_execution': False}
    _write_documents(out, {**raw_outputs, 'target-preparation.json': canonical_json(audit)})
    return audit
