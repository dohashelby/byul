"""Offline regressions for the owned paired-update and rank-group boundaries."""
import json
import os
from pathlib import Path
import runpy
import sys
from unittest.mock import MagicMock, patch

import pytest

from guard.executors.kubernetes_sampling import NORMAL_FIXTURE, NORMAL_OPTIONS
from guard.collectors.lifecycle import prepare_assets
from guard.models import Environment, canonical_json
from owned_termination_update import _environment, _settings, run_owned_update, sha
from stock_capture import CAP, MODEL, MODEL_INVENTORY, REVISION
from tools.mvp_versions import versions


def test_missing_comparison_does_not_dispatch(tmp_path, monkeypatch):
    monkeypatch.delenv('BYUL_GPU63_CANDIDATE_ENV', raising=False)
    result = {}
    assert run_owned_update(tmp_path, tmp_path, 'baseline', None, None, None, result, check_id='REQ-07') is None
    assert result['native_cli_receipt'] == {
        'live_side': 'baseline', 'dispatch_started': False, 'report_emitted': False,
        'diagnostic': 'OWNED_COUNTERPART_ENVIRONMENT_UNAVAILABLE', 'required_environment_variable': 'BYUL_GPU63_CANDIDATE_ENV'}


def _stock_env(release, origin='MEASURED'):
    return Environment(id='ENV-TEST', data_origin=origin,
        engine={'name': 'vllm', 'version': release['version'], 'image_digest': release['image']},
        model={'id': MODEL, 'revision': REVISION, 'inventory_sha256': MODEL_INVENTORY},
        runtime={'gpu_model': 'NVIDIA L4', 'gpu_count': 1, 'tp_size': 1, 'pp_size': 1, 'dp_size': 1}).seal()


def test_paired_environment_requires_matching_seal_version_image_and_model(tmp_path):
    releases = versions()
    baseline, candidate = releases['baseline'], releases['candidate']
    env = _stock_env(baseline)
    path = tmp_path / 'baseline.json'
    path.write_text(env.model_dump_json())
    assert _environment(path, baseline) == env
    with pytest.raises(ValueError, match='pinned release'):
        _environment(path, candidate)
    wrong_image = env.model_copy(update={'engine': env.engine.model_copy(update={'image_digest': candidate['image']})}).seal()
    path.write_text(wrong_image.model_dump_json())
    with pytest.raises(ValueError, match='pinned release'):
        _environment(path, baseline)
    for name, bad in [('id', 'other'), ('revision', 'other'), ('inventory_sha256', 'f' * 64)]:
        changed = env.model_copy(update={'model': env.model.model_copy(update={name: bad})}).seal()
        path.write_text(changed.model_dump_json())
        with pytest.raises(ValueError, match='pinned release'):
            _environment(path, baseline)
    path.write_text(_stock_env(baseline, 'EXAMPLE').model_dump_json())
    with pytest.raises(ValueError, match='pinned release'):
        _environment(path, baseline)
    path.write_text(env.model_copy(update={'content_sha256': '0' * 64}).model_dump_json())
    with pytest.raises(ValueError, match='pinned release'):
        _environment(path, baseline)


def test_fixed_owned_settings_and_prepared_manifest(tmp_path):
    manifest = tmp_path / 'assets/manifest.json'
    prepare_assets(manifest.parent, Path(__file__).resolve().parents[3], profile='vllm-native-lifecycle-metadata/25')
    assert _settings('REQ-07', tmp_path, None) == {'req07_normal_only': True}
    assert _settings('LIF-10', tmp_path, manifest) == {'prepared': str(manifest)}
    for check, path in [('REQ-07', manifest), ('LIF-10', tmp_path / 'other.json'), ('REQ-12', None)]:
        with pytest.raises(ValueError, match='unsupported owned'):
            _settings(check, tmp_path, path)


def test_rank_sampling_uses_product_normal_fixture_and_refuses_overrides(monkeypatch):
    source = str(Path(__file__).with_name('owned_rank_group_probe.py'))
    default = {'prompt': NORMAL_FIXTURE['prompt'], **NORMAL_OPTIONS}
    socket = MagicMock()
    reply = socket.getresponse.return_value.__enter__.return_value
    reply.status = 200
    reply.read.return_value = b'{"model":"test-model","choices":[{}],"usage":{"completion_tokens":1}}'
    monkeypatch.setattr(sys, 'argv', [source, '10.0.0.10', 'sampling-normal', json.dumps(default)])
    with patch('http.client.HTTPConnection', return_value=socket) as connect:
        runpy.run_path(source, run_name='__main__')
        connect.assert_called_once_with('10.0.0.10', port=8000, timeout=12)
        assert json.loads(socket.request.call_args.args[2]) == {'model': 'test-model', **default}
        for override in [{'model': 'other'}, {'max_tokens': 2}, {'max_tokens': True}, {'prompt': 'other'}]:
            monkeypatch.setattr(sys, 'argv', [source, '10.0.0.10', 'sampling-normal', json.dumps({**default, **override})])
            with pytest.raises(ValueError, match='UNEXPECTED_NORMAL_SAMPLING_FIXTURE'):
                runpy.run_path(source, run_name='__main__')
        assert connect.call_count == 1


def test_declared_counterpart_requires_matching_stock_gpu_startup(tmp_path):
    release = versions()['baseline']
    env = _stock_env(release, 'DECLARED')
    envpath = tmp_path / 'environment.json'
    envpath.write_text(env.model_dump_json())
    assert _environment(envpath, release, live=True).data_origin.value == 'DECLARED'
    with pytest.raises(FileNotFoundError):
        _environment(envpath, release)

    ref = env.ref().model_dump(mode='json')
    target = {'schema': 'guard-kubernetes-request-binding-target/1', 'lab': False, 'environment_ref': ref,
              'engine': {'image_digest': release['image']}, 'observed_version': release['version'],
              'model_mapping': {'environment_ref': ref, 'repository_id': MODEL, 'revision': REVISION, 'inventory_sha256': MODEL_INVENTORY},
              'kubernetes': {'run_id': 'example-run'}}
    owner = {'environment_ref': ref, 'version': release['version'], 'gpu_device_sha256': '1' * 64,
             'same_owner_before_after': True}
    for role, index, field in [('engine', 1, 'owner_sha256'), ('probe', 2, 'probe_owner_sha256')]:
        pod = {'namespace': 'example-run', 'namespace_uid': '01111111-1111-1111-1111-111111111111',
               'pod': 'example-' + role, 'pod_uid': f'02222222-2222-2222-2222-22222222222{index}',
               'node': 'example-node', 'container': role, 'container_id': 'containerd://' + str(index) * 64,
               'image': release['image'], 'image_id': release['image'], 'restart_count': 0,
               'started_at': '2026-01-01T00:00:00Z', 'pod_ip': f'10.0.0.{index}'}
        target['kubernetes'][role] = pod
        projected = {key: pod[key] for key in ('namespace_uid', 'pod_uid', 'container', 'container_id',
                                               'node', 'restart_count', 'started_at')}
        projected.update(transport='kubernetes', image_reference=pod['image'], reported_image_id=pod['image_id'])
        owner[field] = sha(canonical_json(projected))
    target_bytes = canonical_json(target)
    (tmp_path / 'target.json').write_bytes(target_bytes)
    owner['target_file_sha256'] = sha(target_bytes)
    receipt = tmp_path / 'startup-owner.json'
    receipt.write_bytes(canonical_json(owner))
    assert _environment(envpath, release) == env
    receipt.write_bytes(canonical_json({**owner, 'owner_sha256': 'c' * 64}))
    with pytest.raises(ValueError, match='different startup Pods'):
        _environment(envpath, release)
    target['model_mapping']['revision'] = 'other'
    target_bytes = canonical_json(target)
    (tmp_path / 'target.json').write_bytes(target_bytes)
    receipt.write_bytes(canonical_json({**owner, 'target_file_sha256': sha(target_bytes)}))
    with pytest.raises(ValueError, match='bound GPU startup'):
        _environment(envpath, release)


def test_environment_and_prepared_manifest_reject_nonregular_and_linked_inputs(tmp_path):
    release = versions()['candidate']
    env = _stock_env(release)
    archive = tmp_path / 'archive'
    archive.mkdir()
    target = archive / 'environment.json'
    target.write_text(env.model_dump_json())
    alias = tmp_path / 'linked-archive'
    alias.symlink_to(archive, target_is_directory=True)
    with pytest.raises(ValueError):
        _environment(alias / target.name, release)
    fifo = tmp_path / 'environment-pipe'
    os.mkfifo(fifo)
    with pytest.raises(ValueError):
        _environment(fifo, release)
    target.write_bytes(b' ' * (CAP + 1))
    with pytest.raises(ValueError):
        _environment(target, release)

    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'manifest.json').write_text('{}')
    run = tmp_path / 'run'
    run.mkdir()
    (run / 'assets').symlink_to(outside, target_is_directory=True)
    manifest = run / 'assets/manifest.json'
    with pytest.raises(ValueError):
        _settings('LIF-10', run, manifest)
    (run / 'assets').unlink()
    (run / 'assets').mkdir()
    os.mkfifo(manifest)
    with pytest.raises(ValueError):
        _settings('LIF-10', run, manifest)


def test_stock_usage_cli_persists_failure_and_returns_nonzero(tmp_path, monkeypatch):
    import stock_capture as stock

    monkeypatch.setenv('BYUL_SIDE', 'baseline')
    monkeypatch.setenv('BYUL_STAGE', str(tmp_path))
    monkeypatch.setenv('BYUL_VERIFIED_RESIDENT_MODEL', str(tmp_path / 'model'))
    monkeypatch.setattr(stock, 'RUN_ROOT', tmp_path)
    script = Path(__file__).with_name('cloud_owned_usage_report.py')
    with patch.object(stock, 'preflight', side_effect=ValueError('EXAMPLE_UNAVAILABLE')), patch('signal.signal'):
        with pytest.raises(SystemExit) as stopped:
            runpy.run_path(str(script), run_name='__main__', init_globals={'OWNED_SOURCE_SHA256': {}})
    assert stopped.value.code == 4
    path, = tmp_path.glob('obs04-stock-*/export/stock-obs04-result.json')
    retained = json.loads(path.read_bytes())
    assert retained['incomplete_reason'] == 'EXAMPLE_UNAVAILABLE' and retained['cleanup'] == {}


def test_stock_usage_requires_generation_and_complete_namespace_cleanup():
    from cloud_owned_usage_report import _incomplete_reason

    row = {'check': 'OBS-04', 'run': 'owned', 'launch_argv_matches_target': True, 'same_generation_before_after': True,
           'cleanup': {'owned': 'owned_namespace_removed'}, 'source': {'status': 'all_pins_match'},
           'product': {'product_verification': {'execution': 'COMPLETED'}}}
    assert _incomplete_reason(row) is None
    assert _incomplete_reason({**row, 'same_generation_before_after': False}) == 'STOCK_GENERATION_UNVERIFIED'
    assert _incomplete_reason({**row, 'cleanup': {}}) == 'STOCK_NAMESPACE_CLEANUP_UNVERIFIED'
    assert _incomplete_reason({**row, 'cleanup': {'owned': 'owned_namespace_cleanup_unverified'}}) == 'STOCK_NAMESPACE_CLEANUP_UNVERIFIED'
    assert _incomplete_reason({**row, 'product': {}}) == 'STOCK_PRODUCT_COLLECTION_INCOMPLETE'
    assert _incomplete_reason({**row, 'check': 'PLT-07', 'supplemental': {}}) == 'STOCK_ENDPOINT_OBSERVATION_INCOMPLETE'


def test_rank_flags_use_only_explicit_non_sensitive_pod_spec_metadata():
    from owned_rank_policy_inputs import declared_serving_flags

    flags = declared_serving_flags({'envFrom': [{'secretRef': {'name': 'example-ref'}}], 'env': [
        {'name': 'BYUL_OTHER', 'value': 'irrelevant'},
        {'name': 'DO_NOT_TRACK', 'value': '1'},
        {'name': 'VLLM_USAGE_STATS_SERVER', 'value': 'non-boolean-example'},
        {'name': 'VLLM_NO_USAGE_STATS', 'valueFrom': {'secretKeyRef': {'name': 'example-ref', 'key': 'example'}}},
    ]})
    assert flags == {'VLLM_SERVER_DEV_MODE': 'unset', 'PYTHONASYNCIODEBUG': 'unset', 'VLLM_NO_USAGE_STATS': 'set',
                     'DO_NOT_TRACK': '1', 'VLLM_USAGE_STATS_SERVER': 'set', 'HF_HUB_OFFLINE': 'unset'}


def test_exact_staging_keys_are_retired_and_cancel_projection_remains_readable(tmp_path):
    from owned_observer_keys import clear_staged_keys
    from read_owned_cancel_prefix import read_run

    run = 'lif10-live-' + 'a' * 12
    root = tmp_path / run
    export = root / 'export'
    export.mkdir(parents=True)
    for filename in ('id-observer/secret.key', 'id-probe-owned-key/secret.key', 'assets/request-binding-key.json',
                     'pod-assets/request-binding-key.json', 'owned-budget-source/request-observation.key'):
        path = root / filename
        path.parent.mkdir()
        path.write_bytes(b'example-session')
    extra = root / 'id-observer/keep.txt'
    extra.write_text('receipt')
    projection = {'run': run, 'pod_uid': 'example-pod', 'version': '0.30.0', 'observer_session': 'example-session',
                  'prefix_receipts': [], 'matched_native_events': [], 'matched_block_refcount_changes': []}
    digest = sha(canonical_json(projection))
    preserved = export / 'cancel-prefix.json'
    preserved.write_bytes(canonical_json(projection))
    live_bytes = canonical_json({**projection, 'cancel_prefix_sha256': digest})
    (export / 'live-result.json').write_bytes(live_bytes)
    assert not clear_staged_keys(root, 'LIF-10')
    assert list((root / 'id-observer').iterdir()) == [extra] and not (root / 'id-probe-owned-key/secret.key').exists()
    assert (root / 'owned-budget-source/request-observation.key').is_file()
    assert not clear_staged_keys(root, 'LIF-03')
    assert not (root / 'owned-budget-source/request-observation.key').exists()
    assert read_run(run, run_root=tmp_path) == {**projection, 'live_result_sha256': sha(live_bytes)}
    preserved.write_text('{}')
    with pytest.raises(ValueError, match='DIGEST_MISMATCH'):
        read_run(run, run_root=tmp_path)
