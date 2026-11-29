"""New role preparation contracts; synthetic identities are never deployed."""
import base64
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters import vllm_lifecycle_catalog as catalog
from guard.adapters.vllm_approved_file_read_composition import PROFILES
from guard.collectors.lifecycle import load_prepared
from guard.executors import registry
from guard.models import DataOrigin, canonical_json
from tools import gpu_b_sup16_operating_prepare as op
from tools.gpu_b_sup16_pair_writer import MODEL_FILES, REFERENCE_BYTES, REFERENCE_SHA
from tests.builders import environment


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json(value))
    return path


def role_input(tmp_path, monkeypatch, phase='normal-before'):
    rows = [{'path': 'model.safetensors', 'sha256': 'a' * 64, 'bytes': 12}]
    env = environment(engine={'name': 'vllm', 'version': '0.31.0', 'image_digest': op.static.GPU_IMAGE},
        model={'id': 'EXAMPLE-SUP16-no-model-load', 'revision': 'EXAMPLE-revision', 'inventory_sha256': op.sha(canonical_json(rows))})
    engine = {'namespace': 'example-owned', 'namespace_uid': '11111111-1111-1111-1111-111111111111',
        'pod': 'example-' + phase, 'pod_uid': '22222222-2222-2222-2222-222222222222',
        'container': 'engine', 'container_id': 'containerd://' + 'b' * 64, 'image': op.static.GPU_IMAGE,
        'image_id': 'sha256:' + 'c' * 64, 'restart_count': 0, 'node': 'example-node',
        'pod_ip': '10.0.0.10', 'started_at': '2026-11-09T01:00:00Z'}
    target = {'schema': 'guard-kubernetes-lifecycle-target/1', 'run_id': 'example-sup16',
        'environment_ref': env.ref().model_dump(mode='json'), 'lab': True,
        'kubernetes': {'context': 'EXAMPLE-contract', 'engine': engine}}
    root = tmp_path / 'inputs'
    manifest = write(root / 'reference.json', {'schema': 'guard.model-manifest/1', 'scope': 'all',
        'model_id': env.model.id, 'files': rows, 'inventory_sha256': env.model.inventory_sha256})
    sha = op.sha(manifest.read_bytes())
    args = SimpleNamespace(source_root=op.static.ROOT, source_commit='a' * 40, manifest_sha256='b' * 64,
        static_packet=root / 'static', static_sha256='c' * 64, phase=phase,
        environment=write(root / 'ENV.json', env.model_dump(mode='json')),
        target=write(root / 'target.json', target), model_manifest=manifest, model_manifest_sha256=sha,
        previous_binding=[], output=tmp_path / 'new-role')
    monkeypatch.setattr(op, 'packet', lambda a: ({'models': {'normal': {'reference_manifest_sha256': sha}}}, {},
        {'commit': a.source_commit, 'manifest_sha256': a.manifest_sha256, 'fixture_boundary': 'EXAMPLE source context only'}))
    return args, env, target


@pytest.mark.parametrize('phase', list(op.PHASES))
def test_supplied_role_inputs_to_real_prepared_loader_and_registered_factory_load(tmp_path, monkeypatch, phase):
    args, env, target = role_input(tmp_path, monkeypatch, phase)
    result = op.bind_role(args)
    role = op.PHASES[phase]
    prepared = load_prepared(args.output / 'native17/manifest.json')
    binding = json.loads((args.output / (role + '.binding.json')).read_bytes())
    payload = json.loads((args.output / 'installer-payload.json').read_bytes())
    assert base64.b64decode(payload['manifest']) == (args.output / 'native17/manifest.json').read_bytes()
    for name in prepared['assets']:
        assert base64.b64decode(payload['assets'][name]) == (args.output / 'native17' / name).read_bytes()
    assert binding['role'] == role and binding['session'] == prepared['session'] == result['session']
    assert binding['environment_ref'] == env.ref().model_dump(mode='json')
    assert binding['source_sha256'] == op.static.PINS['pair.py']
    values = {'supply_' + role + '_target_sha256': result['target_sha256'],
        'supply_' + role + '_prepared_sha256': result['prepared_sha256']}
    factory = registry.build_executor('supply_boot', 'kubernetes', {'supply_boot': {
        role: {'target': str(args.output / 'target.json'), 'prepared': str(args.output / 'native17/manifest.json')}}})
    loaded_target, loaded_prepared, digest = factory._load(env, values, role)
    assert loaded_target == target and loaded_prepared == prepared and digest == result['target_sha256']
    assert result['ready_for_execution'] is False and result['live_identity_checked'] is False
    assert result['engine_or_AWS_started'] is False
    assert not list(args.output.glob('ENV*')) and not list(args.output.glob('POL*'))


def current_normal_input(tmp_path, monkeypatch, release):
    args, _, target = role_input(tmp_path, monkeypatch)
    profile = PROFILES[release]
    image = catalog.row(profile)['images'][0]
    rows = [{'path': name, 'sha256': 'a' * 64, 'bytes': 12} for name in sorted(MODEL_FILES)]
    weight = next(row for row in rows if row['path'] == 'model.safetensors')
    weight.update(sha256=REFERENCE_SHA, bytes=REFERENCE_BYTES)
    inventory = op.sha(canonical_json(rows))
    env = environment(origin=DataOrigin.DECLARED, engine={'name': 'vllm', 'version': release, 'image_digest': image},
        runtime={'gpu_count': 1, 'platform': 'Linux x86_64; engine_requested=V1'},
        model={'id': 'SUP16-test-fixed-reference', 'revision': 'recorded-test-revision', 'inventory_sha256': inventory})
    engine = target['kubernetes']['engine']
    engine.update(image=image, image_id=image)
    target['environment_ref'] = env.ref().model_dump(mode='json')
    write(args.environment, env.model_dump(mode='json'))
    write(args.target, target)
    write(args.model_manifest, {'schema': 'guard.model-manifest/1', 'scope': 'all', 'model_id': env.model.id,
        'inventory_sha256': inventory, 'files': rows})
    args.model_manifest_sha256 = op.sha(args.model_manifest.read_bytes())
    info = {'role': 'normal', 'reference_manifest_sha256': args.model_manifest_sha256,
        'actual_files': rows, 'model_id': env.model.id, 'inventory_sha256': inventory}
    pair = (op.static.ROOT / 'update/tools/gpu_b_sup16_pair_writer.py').read_bytes()
    monkeypatch.setattr(op, 'packet', lambda a: ({'models': {'normal': info}}, {'pair.py': pair},
                                               {'commit': a.source_commit}))

    owner_snapshot = {
        'namespace': {'kind': 'Namespace', 'metadata': {'name': engine['namespace'], 'uid': engine['namespace_uid']}},
        'pod': {'kind': 'Pod', 'metadata': {'name': engine['pod'], 'namespace': engine['namespace'],
            'uid': engine['pod_uid'], 'labels': {'guard.run': target['run_id']}},
            'spec': {'nodeName': engine['node'], 'containers': [{'name': engine['container'], 'image': image,
                'volumeMounts': [{'mountPath': '/models', 'name': 'weights', 'readOnly': True}]}],
                'volumes': [{'name': 'weights', 'hostPath': {'path': '/private-test-model-root', 'type': 'Directory'}}]},
            'status': {'phase': 'Running', 'podIP': engine['pod_ip'],
                'conditions': [{'type': 'Ready', 'status': 'False'}],
                'containerStatuses': [{'name': engine['container'], 'containerID': engine['container_id'],
                    'imageID': engine['image_id'], 'restartCount': 0, 'ready': False,
                    'state': {'running': {'startedAt': engine['started_at']}}}]}}}
    args.current_normal = True
    args.owner_snapshot = write(tmp_path / 'inputs/owner.json', owner_snapshot)
    args.owner_snapshot_sha256 = op.sha(args.owner_snapshot.read_bytes())
    return args, env, target, profile, owner_snapshot


@pytest.mark.parametrize('release', tuple(PROFILES))
def test_current_normal_inputs_use_each_registered_profile_and_real_supply_loader(tmp_path, monkeypatch, release):
    args, env, target, profile, _ = current_normal_input(tmp_path, monkeypatch, release)
    receipt = op.bind_role(args)
    normal = receipt['normal']
    assert set(normal) == {'target', 'prepared'}
    prepared = load_prepared(normal['prepared'], expected_sha256=receipt['prepared_manifest_file_sha256'])
    assert prepared['profile'] == receipt['producer_profile'] == profile
    assert prepared['model_read_scope']['hash_model_bytes'] is True
    assert prepared['model_read_scope']['files'][0]['reference_sha256'] == REFERENCE_SHA
    assert receipt['input_files'] == {
        'environment_sha256': op.sha(args.environment.read_bytes()), 'target_sha256': op.sha(args.target.read_bytes()),
        'reference_manifest_sha256': args.model_manifest_sha256, 'owner_snapshot_sha256': args.owner_snapshot_sha256}
    assert len(receipt['model_mount_projection_sha256']) == 64
    factory = registry.build_executor('supply_boot', 'kubernetes', {'supply_boot': {'normal': normal}},
                                      engine=env.engine.name, version=env.engine.version)
    values = {'supply_normal_target_sha256': receipt['target_sha256'],
              'supply_normal_prepared_sha256': receipt['prepared_sha256']}
    assert factory._load(env, values, 'normal') == (target, prepared, receipt['target_sha256'])
    payload = json.loads((args.output / 'installer-payload.json').read_bytes())
    assert base64.b64decode(payload['manifest']) == Path(normal['prepared']).read_bytes()
    assert not (args.output / 'native17').exists() and not (args.output / 'normal.binding.json').exists()
    assert 'binding_file_sha256' not in receipt
    assert receipt['ready_for_execution'] is receipt['live_identity_checked'] is False
    assert all(b'/private-test-model-root' not in path.read_bytes()
               for path in args.output.rglob('*') if path.is_file())


@pytest.mark.parametrize('case', ('owner-uid', 'environment-ref-type', 'staged-byte-count-type'))
def test_current_normal_preparation_requires_the_exact_target_owner_and_ref(tmp_path, monkeypatch, case):
    args, _, target, _, snapshot = current_normal_input(tmp_path, monkeypatch, '0.30.0')
    if case == 'owner-uid':
        snapshot['pod']['metadata']['uid'] = '33333333-3333-3333-3333-333333333333'
        write(args.owner_snapshot, snapshot)
        args.owner_snapshot_sha256 = op.sha(args.owner_snapshot.read_bytes())
        error = ''
    elif case == 'environment-ref-type':
        target['environment_ref']['revision'] = float(target['environment_ref']['revision'])
        write(args.target, target)
        error = 'SUP16_OPERATING_CURRENT_NORMAL_ENV_REF_MISMATCH'
    else:
        original_packet = op.packet

        def inexact_packet(settings):
            meta, assets, context = original_packet(settings)
            row = next(row for row in meta['models']['normal']['actual_files'] if row['path'] == 'config.json')
            row['bytes'] = float(row['bytes'])
            return meta, assets, context

        monkeypatch.setattr(op, 'packet', inexact_packet)
        error = 'SUP16_OPERATING_FIXED_NORMAL_REFERENCE_REQUIRED'
    with pytest.raises(ValueError, match=error):
        op.bind_role(args)
    assert not args.output.exists()


def test_current_normal_preparation_does_not_select_other_role_phases(tmp_path, monkeypatch):
    args, _, _, _, _ = current_normal_input(tmp_path, monkeypatch, '0.31.0')
    args.phase = 'normal-recovered'
    with pytest.raises(ValueError, match='SUP16_OPERATING_CURRENT_NORMAL_OWNER_REQUIRED'):
        op.bind_role(args)
    assert not args.output.exists()


@pytest.mark.parametrize('field', ['container_id', 'started_at', 'pod_uid'])
def test_pending_target_cannot_be_filled_with_future_values(tmp_path, monkeypatch, field):
    args, _, target = role_input(tmp_path, monkeypatch)
    target['kubernetes']['engine'].pop(field)
    write(args.target, target)
    with pytest.raises(ValueError, match='KUBERNETES_CAPTURE_TARGET_INVALID'):
        op.bind_role(args)
    assert not args.output.exists()


def test_role_generation_reuse_rejected_without_modifying_previous(tmp_path, monkeypatch):
    args, _, target = role_input(tmp_path, monkeypatch, 'normal-recovered')
    previous = write(tmp_path / 'prior.json', {'schema': 'byul-sup16-role-preparation/1',
        'source': {'commit': args.source_commit}, 'phase': 'normal-before', 'engine': target['kubernetes']['engine']})
    original = previous.read_bytes()
    args.previous_binding = [previous]
    with pytest.raises(ValueError, match='FRESH_POD_GENERATION_REQUIRED'):
        op.bind_role(args)
    assert previous.read_bytes() == original and not args.output.exists()


def test_wrong_reference_stops_before_preparing_assets(tmp_path, monkeypatch):
    args, _, _ = role_input(tmp_path, monkeypatch)
    args.model_manifest_sha256 = '0' * 64
    with pytest.raises(ValueError, match='FILE_READ_DEPENDENCY_UNAVAILABLE'):
        op.bind_role(args)
    assert not args.output.exists()


def test_existing_output_and_original_input_survive_collision(tmp_path, monkeypatch):
    args, _, _ = role_input(tmp_path, monkeypatch)
    old = write(args.output / 'old.json', {'original': True})
    raw = old.read_bytes()
    with pytest.raises(ValueError, match='existing evidence is never overwritten'):
        op.bind_role(args)
    assert old.read_bytes() == raw


def template(tmp_path):
    config = {'kind': 'ConfigMap', 'metadata': {'name': 'sup16-pair-producer'}, 'data': {
        'write_pair_boot.py': 'old', 'sup16_stage_artifact.py': 'old-stage', 'native17_install.py': '# unchanged installer',
        'launch_native_engine.py': '# unchanged bounded launcher', 'runtime_probe.py': '# unchanged probe'}}
    pods = [{'kind': 'Pod', 'metadata': {'name': 'sup16-' + role}, 'spec': {'containers': [{'name': 'engine',
        'resources': {'limits': {'nvidia.com/gpu': '1'}}, 'command': ['original-launcher']}], 'original_role': role}} for role in ('normal', 'challenge')]
    return write(tmp_path / 'template.json', {'items': [{'kind': 'Namespace', 'metadata': {'name': '@NAMESPACE@'}}, config, *pods]})


def test_plan_has_one_pod_per_phase_and_exact_reused_pair_assets(tmp_path, monkeypatch):
    args, _, _ = role_input(tmp_path, monkeypatch)
    args.pair_template = template(tmp_path)
    args.capture_helper = tmp_path / 'capture.py'
    args.capture_helper.write_bytes(b'# EXAMPLE capture source, not executed\n')
    monkeypatch.setattr(op, 'CAPTURE_SHA', op.sha(args.capture_helper.read_bytes()))
    monkeypatch.setattr(op, 'TEMPLATE_SHA', op.sha(args.pair_template.read_bytes()))
    assets = {n: (op.static.ROOT / ('update/tools/gpu_b_sup16_pair_writer.py' if n == 'pair.py' else
        op.static.SNAPSHOTS + '/sup16-write_normal_boot.py.txt')).read_bytes() for n in ('pair.py', 'ordering.py')}
    assets['stage.py'] = b'# EXAMPLE stage bytes, not executed'
    assets['source_owner.py'] = b'# EXAMPLE owner helper, not executed'
    assets['original-procedure.json'] = canonical_json({'sequence': [{'step': 'publish_actual_binding',
        'inside_preparation_argv': ['python3', 'normal.binding.json'], 'stdin': 'OLD'}]})
    monkeypatch.setattr(op, 'packet', lambda a: ({'models': {}}, assets, {'commit': args.source_commit, 'manifest_sha256': args.manifest_sha256}))
    result = op.plan(args)
    assert result['phase_order'] == list(op.PHASES)
    for phase in op.PHASES:
        emitted = json.loads((args.output / (phase + '.template.json')).read_bytes())
        pod, = [x for x in emitted['items'] if x['kind'] == 'Pod']
        config, = [x for x in emitted['items'] if x['kind'] == 'ConfigMap']
        assert pod['metadata']['name'] == 'sup16-' + phase
        assert config['data']['pair.py'].encode() == assets['pair.py']
        assert config['data']['ordering.py'].encode() == assets['ordering.py']
        assert 'write_pair_boot.py' not in config['data']
        assert pod['spec']['containers'][0]['command'] == ['original-launcher']
        assert result['phases'][phase]['capture'][-1] == '--execute'
        role = op.PHASES[phase]
        assert result['phases'][phase]['binding_publication']['inside_preparation_argv'][-1] == role + '.binding.json'
        assert result['phases'][phase]['capture'][result['phases'][phase]['capture'].index('--source-commit') + 1] == args.source_commit
        bind = result['phases'][phase]['bind']
        expected = list(op.PHASES)[:list(op.PHASES).index(phase)]
        prior = [bind[i + 1] for i, value in enumerate(bind) if value == '--previous-binding']
        assert prior == ['<new-' + p + '-inputs>/role-preparation.json' for p in expected]
    assert result['ready_for_execution'] is False and result['executed'] is False
    assert result['product_pair_blocker'] == op.PAIR_BLOCKER
    assert result['deadlines_seconds'] == {'asset_wait': 90, 'collection': 120, 'Pod': 600}


def test_template_sha_error_prevents_output_creation(tmp_path, monkeypatch):
    args, _, _ = role_input(tmp_path, monkeypatch)
    args.pair_template = template(tmp_path)
    args.capture_helper = tmp_path / 'capture.py'
    args.capture_helper.write_bytes(b'EXAMPLE wrong source')
    monkeypatch.setattr(op, 'CAPTURE_SHA', op.sha(args.capture_helper.read_bytes()))
    with pytest.raises(ValueError, match='FILE_READ_DEPENDENCY_UNAVAILABLE'):
        op.plan(args)
    assert not args.output.exists()
