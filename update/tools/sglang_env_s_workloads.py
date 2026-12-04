"""Render the two environment S engine deployments from the runtime template."""
from copy import deepcopy
import json
import os
from pathlib import Path, PurePosixPath
import re

import yaml

from guard.adapters.sglang_graph_capture import verify_launch
from guard.adapters.sglang_templates import TEXT_TEMPLATE, supports_text_fixture
from guard.collectors.file import load_bounded_json
from guard.models import canonical_json, sha256_hex
from tools import sglang_env_s_sessions as sessions

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ENGINE = ROOT.parent / 'runtime/deploy/gpu-lab-sglang/engine.yaml'
LOCKS = ROOT / 'examples/sglang-aws'
NODE_ROOT = PurePosixPath('/srv/serving/guard-env-s')
MODEL_ID = 'Qwen/Qwen2.5-VL-3B-Instruct'
MODEL_REVISION = '66285546d2b821cf421d4f5eb2576359d3770cd3'
MODEL_HOST = '/srv/serving/models/' + MODEL_REVISION
PROFILER_TRACE_DIR = 'profiler-traces'
PROFILER_TRACE_MOUNT = '/guard-profiler-traces'
ENGINE_UID, ENGINE_GID = 2000, 0
CACHE_DIRS = ('home', 'config', 'xdg', 'hf', 'inductor', 'triton', 'cuda', 'tmp', 'pycache')
RUN_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,52}')
REFERENCE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,199}')
PARALLEL_ARGS = ['--tensor-parallel-size', '1', '--pipeline-parallel-size', '1', '--data-parallel-size', '1']
RESOURCE_KEYS = {'cpu_request', 'cpu_limit', 'memory_request', 'memory_limit'}
_REQUIRED_INPUTS = {'schema', 'round_id', 'environment', 'gateway_image', 'resources', 'sides'}
_TEMPLATE_INPUT = 'template_fixture_sha256'
_NORMAL_LOG_INPUT = 'normal_engine_log_observation'
_TEMPLATE_VOLUME = 'guard-text-chat-fixture'
_TEMPLATE_NAME = Path(TEXT_TEMPLATE['container_path']).name
_TEMPLATE_SOURCE = (ROOT / 'src/guard/adapters/assets/chat') / _TEMPLATE_NAME


def _operator_inputs(value):
    if (type(value) is not dict or _REQUIRED_INPUTS != set(value) - {_TEMPLATE_INPUT, _NORMAL_LOG_INPUT}
            or value['schema'] != 'guard-sglang-env-s-workload-inputs/1'
            or not all(type(value[key]) is str and RUN_ID.fullmatch(value[key]) for key in ('round_id', 'environment'))
            or type(value['gateway_image']) is not str or not REFERENCE.fullmatch(value['gateway_image'])
            or not re.fullmatch(r'[a-z0-9][a-z0-9./:_-]*(?::[A-Za-z0-9_.-]+|@sha256:[0-9a-f]{64})', value['gateway_image'])
            or type(value['sides']) is not dict or set(value['sides']) != set(sessions.RELEASES)):
        raise ValueError('SGLANG_ENV_S_WORKLOAD_INPUT_INVALID')
    if _NORMAL_LOG_INPUT in value and value[_NORMAL_LOG_INPUT] is not True:
        raise ValueError('SGLANG_ENV_S_LOG_OBSERVATION_INPUT_INVALID')
    if _TEMPLATE_INPUT in value and (value[_TEMPLATE_INPUT] != TEXT_TEMPLATE['sha256']
                                    or not supports_text_fixture(TEXT_TEMPLATE)):
        raise ValueError('SGLANG_ENV_S_TEMPLATE_FIXTURE_UNAPPROVED')
    resources = value['resources']
    if type(resources) is not dict or set(resources) != RESOURCE_KEYS:
        raise ValueError('SGLANG_ENV_S_WORKLOAD_RESOURCES_INVALID')
    amounts = {}
    for key, raw in resources.items():
        units = r'([1-9][0-9]{0,3})(m?)' if key.startswith('cpu_') else r'([1-9][0-9]{0,4})(Mi|Gi)'
        parsed = re.fullmatch(units, raw) if type(raw) is str else None
        if parsed is None:
            raise ValueError('SGLANG_ENV_S_WORKLOAD_RESOURCES_INVALID')
        scale = {'m': 1, '': 1000, 'Mi': 1, 'Gi': 1024}
        amounts[key] = int(parsed[1]) * scale[parsed[2]]
    if any(amounts[name + '_request'] > amounts[name + '_limit'] for name in ('cpu', 'memory')):
        raise ValueError('SGLANG_ENV_S_WORKLOAD_RESOURCES_INVALID')
    for item in value['sides'].values():
        if (type(item) is not dict or set(item) != {'target_ref', 'policy_ref'}
                or not all(type(ref) is str and REFERENCE.fullmatch(ref) for ref in item.values())):
            raise ValueError('SGLANG_ENV_S_WORKLOAD_SIDE_INVALID')
    return value


def _locks(spec):
    image_raw, model_raw = [(LOCKS / name).read_bytes() for name in ('image-lock.json', 'model-lock-env-s.json')]
    images, model = json.loads(image_raw), json.loads(model_raw)
    if (images['schema'] != 'guard-sglang-public-image-lock/1'
            or images['spec_sha256'] != sha256_hex(canonical_json(spec))
            or set(images['releases']) != set(sessions.RELEASES)
            or model['schema'] != 'guard-sglang-public-lab-model-lock/1'
            or model['model_id'] != MODEL_ID or model['revision'] != MODEL_REVISION or model['trust_remote_code'] is not False):
        raise ValueError('SGLANG_ENV_S_WORKLOAD_LOCK_INVALID')
    for side, version in sessions.RELEASES.items():
        row = images['releases'][side]
        if (row['version'] != version or row['tag'] != spec['releases'][side]['image_tag']
                or row['status'] != 'RESOLVED' or row['platform'] != 'linux/amd64'
                or not re.fullmatch('sha256:[0-9a-f]{64}', row['manifest_digest'])
                or row['pinned_image'] != 'lmsysorg/sglang@' + row['manifest_digest']):
            raise ValueError('SGLANG_ENV_S_WORKLOAD_LOCK_INVALID')
    return images['releases'], {'image_lock_sha256': sha256_hex(image_raw), 'model_lock_sha256': sha256_hex(model_raw)}


def _named(rows, name):
    matches = [row for row in rows if row['name'] == name]
    if len(matches) != 1:
        raise ValueError('SGLANG_ENV_S_RUNTIME_TEMPLATE_INVALID')
    return matches[0]


def _data_paths(value):
    if not isinstance(value, dict):
        return
    for key, child in value.items():
        if key in {'data_directory', 'delay_directory'}:
            found = re.fullmatch(r'/guard-lifecycle/data/([0-9a-f]{32})', child) if type(child) is str else None
            if found is None:
                raise ValueError('SGLANG_ENV_S_SENSOR_DATA_PATH_INVALID')
            yield found[1]
        elif isinstance(child, dict):
            yield from _data_paths(child)


def _volume(name, path):
    return {'name': name, 'hostPath': {'path': str(path), 'type': 'Directory'}}


def _template_mount(node):
    return (
        {'name': _TEMPLATE_VOLUME, 'hostPath': {'path': str(node / _TEMPLATE_NAME), 'type': 'File'}},
        {'name': _TEMPLATE_VOLUME, 'mountPath': TEXT_TEMPLATE['container_path'], 'readOnly': True},
    )


def bound_template_fixture(entry, deployment):
    pod = deployment['spec']['template']['spec']
    engine = _named(pod['containers'], 'engine')
    flags = [value.partition('=')[0].replace('_', '-') for value in engine['args'] if isinstance(value, str)]
    if 'template_fixture' not in entry:
        if '--chat-template' in flags:
            raise ValueError('SGLANG_ENV_S_TEMPLATE_FIXTURE_UNAPPROVED')
        return None
    fixture = entry['template_fixture']
    volume, mount = _template_mount(PurePosixPath(entry['node_root']))
    if (fixture != TEXT_TEMPLATE or not supports_text_fixture(fixture)
            or flags.count('--chat-template') != 1 or engine['args'][-2:] != ['--chat-template', fixture['container_path']]
            or _named(pod['volumes'], _TEMPLATE_VOLUME) != volume
            or _named(engine['volumeMounts'], _TEMPLATE_VOLUME) != mount):
        raise ValueError('SGLANG_ENV_S_TEMPLATE_FIXTURE_BINDING_INVALID')
    return dict(fixture)


def _render_engine(base, inputs, side, receipt, image, node):
    manifest = deepcopy(base)
    spec = manifest['spec']
    template = spec['template']
    pod = template['spec']
    engine = _named(pod['containers'], 'engine')
    manager = _named(pod['containers'], 'management-listener')
    args = engine['args']
    if (manifest['apiVersion'] != 'apps/v1' or manifest['kind'] != 'Deployment'
            or manifest['metadata'] != {'name': 'serving-engine', 'namespace': 'serving-lab'}
            or spec['replicas'] != 1 or spec['strategy'] != {'type': 'Recreate'}
            or pod['runtimeClassName'] != 'nvidia' or pod['automountServiceAccountToken'] is not False
            or pod['securityContext']['runAsUser'] != ENGINE_UID or pod['securityContext']['runAsGroup'] != ENGINE_GID
            or pod['securityContext']['runAsNonRoot'] is not True or engine['command'] != ['python3', '-m', 'sglang.launch_server']
            or args[:2] != ['--config', '/run/sglang-admin/config.yaml'] or args.count('--model-path') != 1
            or args[args.index('--model-path') + 1] != '/models' or args.count('--served-model-name') != 1
            or args[args.index('--served-model-name') + 1] != 'test-model'
            or any(name in args for name in PARALLEL_ARGS[::2])
            or any(engine['resources'][kind]['nvidia.com/gpu'] != '1' for kind in ('requests', 'limits'))
            or not any(row == {'name': 'model', 'mountPath': '/models', 'readOnly': True} for row in engine['volumeMounts'])):
        raise ValueError('SGLANG_ENV_S_RUNTIME_TEMPLATE_INVALID')
    run_id = inputs['round_id'] + '-' + side
    template['metadata']['labels']['guard.run'] = run_id
    engine.update(image=image, command=receipt['launch_command'], args=[*args, *PARALLEL_ARGS])
    if inputs.get(_NORMAL_LOG_INPUT) is True:
        header_env = [item for item in engine['env'] if item['name'] == 'SGLANG_LOG_REQUEST_HEADERS']
        if header_env != [{'name': 'SGLANG_LOG_REQUEST_HEADERS', 'value': 'x-request-id'}]:
            raise ValueError('SGLANG_ENV_S_RUNTIME_TEMPLATE_INVALID')
        engine['env'].remove(header_env[0])
    engine['env'].extend({'name': name, 'value': value} for name, value in receipt['required_environment'].items())
    for kind, quantity in (('requests', 'request'), ('limits', 'limit')):
        engine['resources'][kind].update({name: inputs['resources'][name + '_' + quantity] for name in ('cpu', 'memory')})
    engine['volumeMounts'].extend([
        {'name': 'guard-sensor-assets', 'mountPath': '/guard-lifecycle', 'readOnly': True},
        {'name': 'guard-sensor-data', 'mountPath': '/guard-lifecycle/data'},
        {'name': 'guard-profiler-traces', 'mountPath': PROFILER_TRACE_MOUNT},
    ])
    _named(pod['volumes'], 'cache')['hostPath']['path'] = str(node / 'cache')
    _named(pod['volumes'], 'model')['hostPath']['path'] = MODEL_HOST
    pod['volumes'].extend([_volume('guard-sensor-assets', node / 'assets'), _volume('guard-sensor-data', node / 'data'),
                           _volume('guard-profiler-traces', node / PROFILER_TRACE_DIR)])
    if _TEMPLATE_INPUT in inputs:
        volume, mount = _template_mount(node)
        pod['volumes'].append(volume)
        engine['volumeMounts'].append(mount)
        engine['args'].extend(['--chat-template', TEXT_TEMPLATE['container_path']])
    manager['image'] = inputs['gateway_image']
    substitutions = {'REPLACE_RUN_ID': run_id, 'REPLACE_ENVIRONMENT': inputs['environment'],
                     **{'REPLACE_' + key.upper(): ref for key, ref in inputs['sides'][side].items()}}
    manager['args'] = [substitutions.get(arg, arg) for arg in manager['args']]
    if 'REPLACE_' in json.dumps(manifest):
        raise ValueError('SGLANG_ENV_S_RUNTIME_TEMPLATE_UNRESOLVED')
    verify_launch({'engine': {'command': engine['command']}, 'comparison_config': {'launch': {'argv': engine['args']}}},
                  engine, version=receipt['version'], candidate_command=receipt['launch_command'])
    return manifest


def _render_probe(round_id, side, run_id, image, node):
    suffix = sha256_hex(run_id.encode())[:8]
    name = f'engine-test-probe-{round_id[:20]}-{side}-{suffix}'
    return {
        'apiVersion': 'v1', 'kind': 'Pod',
        'metadata': {'name': name, 'namespace': 'serving-lab',
                     'labels': {'app': 'engine-test-probe', 'guard.run': run_id}},
        'spec': {'serviceAccountName': 'probe', 'automountServiceAccountToken': False,
                 'enableServiceLinks': False, 'restartPolicy': 'Never',
                 'securityContext': {'runAsUser': ENGINE_UID, 'runAsGroup': ENGINE_GID, 'runAsNonRoot': True,
                                     'seccompProfile': {'type': 'RuntimeDefault'}},
                 'affinity': {'podAffinity': {'requiredDuringSchedulingIgnoredDuringExecution': [
                     {'labelSelector': {'matchLabels': {'app': 'serving-engine', 'guard.run': run_id}},
                      'topologyKey': 'kubernetes.io/hostname'}]}},
                 'containers': [{'name': 'probe', 'image': image, 'imagePullPolicy': 'Never',
                                 'command': ['sleep', 'infinity'],
                                 'resources': {'requests': {'cpu': '100m', 'memory': '256Mi'},
                                               'limits': {'cpu': '1', 'memory': '1Gi'}},
                                 'securityContext': {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}},
                                 'volumeMounts': [{'name': 'guard-collection', 'mountPath': '/guard-collection',
                                                   'readOnly': True}]}],
                 'volumes': [_volume('guard-collection', node / 'collection')]},
    }


def render(round_path, operator_path, out, spec, *, runtime_engine=RUNTIME_ENGINE):
    """Write the engine deployments and common Gateway model patch in a new output."""
    sessions.validate_releases(spec)
    inputs = _operator_inputs(load_bounded_json(operator_path))
    rounds = sessions.verified_round(round_path)
    images, lock_digests = _locks(spec)
    runtime_raw = runtime_engine.read_bytes()
    runtime = yaml.safe_load(runtime_raw)
    outputs, details = {}, {}
    for side, (_, receipt, row) in rounds.items():
        node = NODE_ROOT / inputs['round_id'] / side
        image = images[side]['pinned_image']
        run_id = inputs['round_id'] + '-' + side
        deployment = _render_engine(runtime, inputs, side, receipt, image, node)
        probe = _render_probe(inputs['round_id'], side, run_id, image, node)
        filename = side + '-engine.deployment.yaml'
        probe_filename = side + '-probe.pod.yaml'
        outputs[filename] = yaml.safe_dump(deployment, sort_keys=False).encode('utf-8')
        outputs[probe_filename] = yaml.safe_dump(probe, sort_keys=False).encode('utf-8')
        details[side] = {
            'version': receipt['version'], 'run_id': run_id,
            'deployment': filename, 'deployment_sha256': sha256_hex(outputs[filename]),
            'probe': probe_filename, 'probe_sha256': sha256_hex(outputs[probe_filename]),
            'probe_name': probe['metadata']['name'], 'obs11_record_session': row['obs11_record_session'],
            'image': image, 'prepared_sha256': row['prepared_sha256'],
            'node_root': str(node), 'profiler_trace_root': str(node / PROFILER_TRACE_DIR),
            'engine_uid': ENGINE_UID, 'engine_gid': ENGINE_GID,
            'assets': receipt['assets'], 'private_files': receipt['private_files'],
            'data_sessions': sorted(set(_data_paths(receipt))), 'obs11_probe_path': row['obs11_probe_path'],
        }
        if _TEMPLATE_INPUT in inputs:
            details[side]['template_fixture'] = dict(TEXT_TEMPLATE)
            bound_template_fixture(details[side], deployment)
    gateway_patch = {'apiVersion': 'apps/v1', 'kind': 'Deployment',
                     'metadata': {'name': 'serving-gateway', 'namespace': 'serving-lab'},
                     'spec': {'template': {'spec': {'volumes': [_volume('model', MODEL_HOST)]}}}}
    patch_name = 'gateway-model.patch.yaml'
    outputs[patch_name] = yaml.safe_dump(gateway_patch, sort_keys=False).encode('utf-8')
    audit = {'schema': 'guard-sglang-env-s-workloads/1', 'runtime_engine_sha256': sha256_hex(runtime_raw),
             **lock_digests, 'model_id': MODEL_ID, 'model_revision': MODEL_REVISION,
             'operator_inputs_sha256': sha256_hex(canonical_json(inputs)),
             'gateway_model_patch': patch_name, 'gateway_model_patch_sha256': sha256_hex(outputs[patch_name]),
             'sides': details, 'gpu_execution': False, 'live_target_bound': False}
    out.mkdir()
    for name, raw in outputs.items():
        with (out / name).open('xb') as stream:
            stream.write(raw)
    with (out / 'workloads.json').open('xb') as stream:
        stream.write(canonical_json(audit))
    return audit


def _new_node_directory(parent, name, *, uid, gid, flags):
    os.mkdir(name, 0o700, dir_fd=parent)
    descriptor = os.open(name, flags, dir_fd=parent)
    try:
        os.fchown(descriptor, uid, gid)
        os.fchmod(descriptor, 0o700)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _write_node_file(parent, name, raw, *, uid, gid):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=parent), 'wb') as stream:
        os.fchown(stream.fileno(), uid, gid)
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)


def open_node_directory(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def stage_node(round_path, workload_path, side):
    """Materialize exact mounts on the selected Linux node without applying Kubernetes resources."""
    if os.name != 'posix' or os.geteuid() != 0:
        raise ValueError('SGLANG_ENV_S_NODE_STAGE_REQUIRES_LOCAL_ROOT')
    source, receipt, row = sessions.verified_round(round_path)[side]
    rendered = load_bounded_json(workload_path)
    if (type(rendered) is not dict or rendered.get('schema') != 'guard-sglang-env-s-workloads/1'
            or type(rendered.get('sides')) is not dict or type(rendered['sides'].get(side)) is not dict):
        raise ValueError('SGLANG_ENV_S_NODE_STAGE_BINDING_INVALID')
    entry = rendered['sides'][side]
    data_ids = sorted(set(_data_paths(receipt)))
    run_id = entry.get('run_id')
    round_id = run_id.removesuffix('-' + side) if type(run_id) is str else ''
    node = NODE_ROOT / round_id / side
    deployment = side + '-engine.deployment.yaml'
    probe = side + '-probe.pod.yaml'
    expected = {'version': receipt['version'], 'run_id': round_id + '-' + side, 'node_root': str(node), 'deployment': deployment,
                'profiler_trace_root': str(node / PROFILER_TRACE_DIR),
                'prepared_sha256': row['prepared_sha256'], 'engine_uid': ENGINE_UID, 'engine_gid': ENGINE_GID,
                'assets': receipt['assets'], 'private_files': receipt['private_files'], 'data_sessions': data_ids,
                'obs11_record_session': row['obs11_record_session'], 'probe': probe}
    if not RUN_ID.fullmatch(round_id) or any(entry.get(key) != value for key, value in expected.items()):
        raise ValueError('SGLANG_ENV_S_NODE_STAGE_BINDING_INVALID')
    with workload_path.with_name(deployment).open('rb') as stream:
        raw = stream.read(65537)
    if len(raw) > 65536 or sha256_hex(raw) != entry.get('deployment_sha256'):
        raise ValueError('SGLANG_ENV_S_NODE_STAGE_DEPLOYMENT_CHANGED')
    fixture = bound_template_fixture(entry, yaml.safe_load(raw))
    with workload_path.with_name(probe).open('rb') as stream:
        raw = stream.read(65537)
    if len(raw) > 65536 or sha256_hex(raw) != entry.get('probe_sha256'):
        raise ValueError('SGLANG_ENV_S_NODE_STAGE_PROBE_CHANGED')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    node_parent = open_node_directory(node.parent)
    try:
        owner = os.fstat(node_parent)
        if owner.st_uid != 0 or owner.st_mode & 0o022:
            raise ValueError('SGLANG_ENV_S_NODE_STAGE_PARENT_UNVERIFIED')
        # The side root remains root-owned. Only its mount roots and contents are engine-owned.
        root = _new_node_directory(node_parent, side, uid=0, gid=0, flags=flags)
    finally:
        os.close(node_parent)
    try:
        if fixture is not None:
            with os.fdopen(os.open(_TEMPLATE_SOURCE, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
                template_raw = stream.read(8193)
            if not 0 < len(template_raw) <= 8192 or sha256_hex(template_raw) != fixture['sha256']:
                raise ValueError('SGLANG_ENV_S_TEMPLATE_FIXTURE_BYTES_CHANGED')
            _write_node_file(root, _TEMPLATE_NAME, template_raw, uid=ENGINE_UID, gid=ENGINE_GID)
        assets = _new_node_directory(root, 'assets', uid=ENGINE_UID, gid=ENGINE_GID, flags=flags)
        try:
            # Bind-mount the writable data directory at an existing mount point in the readonly parent.
            os.close(_new_node_directory(assets, 'data', uid=ENGINE_UID, gid=ENGINE_GID, flags=flags))
            for name, metadata in {**receipt['assets'], **receipt['private_files']}.items():
                read_flags = os.O_RDONLY | os.O_NOFOLLOW
                with os.fdopen(os.open(source / name, read_flags), 'rb') as stream:
                    raw = stream.read(metadata['bytes'] + 1)
                if len(raw) != metadata['bytes'] or sha256_hex(raw) != metadata['sha256']:
                    raise ValueError('SGLANG_ENV_S_SESSION_BYTES_CHANGED')
                _write_node_file(assets, name, raw, uid=ENGINE_UID, gid=ENGINE_GID)
        finally:
            os.close(assets)
        for name, children in (('data', data_ids), ('cache', CACHE_DIRS), (PROFILER_TRACE_DIR, ())):
            directory = _new_node_directory(root, name, uid=ENGINE_UID, gid=ENGINE_GID, flags=flags)
            try:
                for child in children:
                    os.close(_new_node_directory(directory, child, uid=ENGINE_UID, gid=ENGINE_GID, flags=flags))
            finally:
                os.close(directory)
        collection = _new_node_directory(root, 'collection', uid=ENGINE_UID, gid=ENGINE_GID, flags=flags)
        try:
            data = _new_node_directory(collection, 'data', uid=ENGINE_UID, gid=ENGINE_GID, flags=flags)
            try:
                os.close(_new_node_directory(data, row['obs11_record_session'], uid=ENGINE_UID, gid=ENGINE_GID, flags=flags))
            finally:
                os.close(data)
        finally:
            os.close(collection)
        result = {'schema': 'guard-sglang-env-s-node-staging/1', 'side': side, 'version': receipt['version'],
                  'prepared_sha256': row['prepared_sha256'], 'node_root': str(node), 'staged_assets': len(receipt['assets']),
                  'deployment_sha256': entry['deployment_sha256'], 'workloads_sha256': sha256_hex(canonical_json(rendered)),
                  'staged_private_files': len(receipt['private_files']), 'data_directories': len(data_ids),
                  'obs11_record_session': row['obs11_record_session'],
                  'profiler_trace_root': str(node / PROFILER_TRACE_DIR),
                  'mounts_verified': False, 'gpu_execution': False}
        _write_node_file(root, 'stage.json', canonical_json(result), uid=0, gid=0)
        return result
    finally:
        os.close(root)
