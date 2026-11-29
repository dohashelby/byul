"""Use the existing approved template asset on the owned stock one-GPU deployment."""

from copy import deepcopy
from pathlib import Path

import yaml

from guard.executors.engine_identity import _READ_TEMPLATE
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, REQUEST_BINDING_PROFILE
import stock_capture as stock


ASSET = 'guard-text-chat-v1.jinja'
MOUNT = 'guard-chat-template'


def _split_template(pod, metadata):
    """Verify the fixed extension and project the remaining rows for the stock validator."""
    info = metadata['chat_template']
    stock_pod = deepcopy(pod)
    spec = stock_pod['spec']
    container, = spec['containers']
    argv = container['args']
    if argv != metadata['launch']['argv'] or argv.count('--chat-template') != 1:
        raise ValueError('REQ07_TEMPLATE_SELECTION_UNVERIFIED')
    index = argv.index('--chat-template')
    if argv[index:index+2] != ['--chat-template', info['container_path']]:
        raise ValueError('REQ07_TEMPLATE_SELECTION_UNVERIFIED')
    mount, = [row for row in container['volumeMounts'] if row['name'] == MOUNT]
    volume, = [row for row in spec['volumes'] if row['name'] == MOUNT]
    if (mount != {'name': MOUNT, 'mountPath': info['container_path'], 'readOnly': True}
            or volume != {'name': MOUNT, 'hostPath': {'path': info['host_file'], 'type': 'File'}}):
        raise ValueError('REQ07_TEMPLATE_READ_ONLY_MOUNT_UNVERIFIED')
    del argv[index:index+2]
    container['volumeMounts'].remove(mount)
    spec['volumes'].remove(volume)
    return stock_pod


def render_template_side(root, name, release, model, policy):
    metadata, deployment, probe, cache = stock.render_side(root, name, release, model)
    rendered, _, template = stock.lab.render(stock.UPDATE/'tests/fixtures/aws-handoff-20261026',
        generation='v2-template', profile='reference', run_id=name, engine_image=release['image'],
        engine_version=release['version'], model_revision=stock.REVISION, model_id=stock.MODEL,
        model_host_snapshot=str(model), host_root=str(root.parent), release_launch=True, max_model_len=4096)
    template_deployment, _ = yaml.safe_load_all(rendered)
    template_spec = template_deployment['spec']['template']['spec']
    container, = template_spec['containers']
    values = policy.values['REQ-07']
    info = template['chat_template']
    if (info != {'host_file': str(root / ASSET), 'container_path': stock.lab.CHAT_TEMPLATE_PATH,
                 'sha256': stock.lab.CHAT_TEMPLATE_SHA256}
            or info['sha256'] not in values['allowed_template_sha256']
            or values['request_template_override_allowed'] is not False):
        raise ValueError('REQ07_APPROVED_TEMPLATE_POLICY_UNVERIFIED')
    raw = stock.pinned(stock.UPDATE/'src/guard/adapters/assets/chat'/ASSET, info['sha256'], limit=8192)
    asset = stock.save(root, ASSET, raw)
    asset.chmod(0o444)
    engine = deployment['spec']['template']['spec']
    engine_container, = engine['containers']
    normal_launch = deepcopy(metadata['launch'])
    engine_container['args'] = list(container['args'])
    engine_container['volumeMounts'].extend(row for row in container['volumeMounts'] if row['name'] == MOUNT)
    engine['volumes'].extend(row for row in template_spec['volumes'] if row['name'] == MOUNT)
    metadata['launch']['argv'] = engine_container['args'].copy()
    metadata.update(chat_template=info, stock_base_launch=normal_launch,
                    template_asset_bytes=len(raw), template_allowed_sha256=list(values['allowed_template_sha256']),
                    max_rendered_input_tokens=values['max_rendered_input_tokens'])
    reduced = _split_template(deployment['spec']['template'], metadata)
    stock._check_pod_spec(reduced, 'engine', name, str(model), normal_launch, cache=cache,
                         expected_environment=metadata['stock_environment'])
    return metadata, deployment, probe, cache


def ready_snapshot(cli, name, uid, metadata, probe_name):
    namespace = stock.owned_namespace(cli, name, uid)
    pods = stock.read(cli, '-n', name, 'get', 'pods')['items']
    if len(pods) != 2:
        raise ValueError('REQ07_OWNED_POD_ROSTER_CHANGED')
    engine, = [pod for pod in pods if pod['metadata']['labels'].get('app') == stock.ROLE_LABELS['engine']]
    probe, = [pod for pod in pods if pod['metadata']['name'] == probe_name]
    model = metadata['model_host_snapshot']
    stock._check_pod_spec(_split_template(engine, metadata), 'engine', name, model, metadata['stock_base_launch'],
                         cache=metadata['cache_path'], expected_environment=metadata['stock_environment'])
    stock._check_pod_spec(probe, 'probe', name, model)
    roles = {'engine': engine, 'probe': probe}
    bindings = {role: stock.inputs._binding(pod, namespace, role, stock.ROLE_LABELS[role]) for role, pod in roles.items()}
    identities = {role: stock.verify_owned_pod(pod, namespace['metadata'], bindings[role], name) for role, pod in roles.items()}
    if any(row['restart_count'] or row['image_reference'] != metadata['engine_image'] for row in identities.values()):
        raise ValueError('REQ07_OWNED_POD_IDENTITY_UNVERIFIED')
    return namespace, engine, probe, bindings, identities


def source_receipt(env, target):
    launch = target['comparison_config']['launch']
    identity = launch['chat_template']
    try:
        probe = KubernetesHTTP(target, env, duration=30, profile=REQUEST_BINDING_PROFILE)
        actual = probe.template_snapshot(identity, launch['argv'], target['engine']['command'], _READ_TEMPLATE)
    except (KubernetesBindingError, OSError, ValueError):
        actual = None
    return {'declared_selection': identity, 'observed_selection': actual,
            'pin_matches': actual['sha256'] == identity['sha256'] if actual else None}
