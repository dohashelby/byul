"""The owned startup collection can supply a load interval, never GPU completion."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.adapters import sglang_supply_load as analysis
from guard.adapters.engine_provider import get_provider
from guard.application import _scoped_target_sha256
from guard.collectors.owned_profiler import collect
from guard.core.reviewed_normal_dispatch import eligible
from guard.executors.kubernetes_candidate_supply_load import KubernetesCandidateSupplyLoadExecutor, OPTION
from guard.executors.registry import build_executor
from guard.models import canonical_json, sha256_hex, ExecStatus, DataOrigin, load_pack
from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from tests.test_sglang_initialization_collection import setup, packet

PACK = load_pack(Path(__file__).resolve().parents[1] / 'packs/PACK-BASELINE')


def world(tmp_path, version):
    env, target, prepared, _, _, fallback, calls = setup(tmp_path, version, 'stages')
    strategy = analysis.collection(env, prepared)
    document = packet(prepared, 'stages', action='read')
    def runner(argv, **kwargs):
        if 'exec' in argv and argv[-1] == strategy['reader_source']:
            assert 'input_bytes' not in kwargs
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'',
                    'capture': {'complete': True}}
        return fallback(argv, **kwargs)
    path = tmp_path / 'target.json'; path.write_bytes(canonical_json(target))
    raw = canonical_json(prepared)
    prepared_path = tmp_path / (sha256_hex(raw) + '.json'); prepared_path.write_bytes(raw)
    cfg = {OPTION: True, 'target': str(path), 'prepared': str(prepared_path)}
    return env, target, prepared, cfg, runner, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_selected_executor_reaches_owned_collection_and_retains_budget_gaps(tmp_path, version):
    env, target, _, cfg, runner, calls = world(tmp_path, version)
    digest = sha256_hex(canonical_json(target))
    obj = build_executor('supply_boot', 'kubernetes', {'supply_boot': cfg,
        '_kubernetes_target_sha256': digest}, engine='sglang', version=version)
    assert type(obj) is KubernetesCandidateSupplyLoadExecutor
    assert eligible(PACK.checks['LIF-01'], cfg, obj, env=env)
    assert _scoped_target_sha256(canonical_json(target), env, scoped_check='LIF-01') == digest
    obj.runner = runner
    values = {'supply_stage_budget_ms': {'load': 1000},
              'supply_stage_budget_bytes': {'load': 1024**3}, 'supply_total_budget_ms': 5000}
    obj.prepared_normal_startup_load(PACK.checks['LIF-01'], env, values, expected_target_sha256=digest)
    draft = obj.run(PACK.checks['LIF-01'], env, values, None, tmp_path / 'result')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    costs = draft.observations['supply_boot_sessions'].value
    assert len(costs) == 1 and costs[0]['elapsed_ns'] > 0
    assert costs[0]['gpu_completion_verified'] is False
    assert draft.observations['supply_boot_complete'].value is False
    assert 'actual_gpu_load_completion' in draft.observations['supply_boot_missing'].value
    assert calls['source'] == calls['assets'] == 2


def test_prepared_session_replacement_cannot_reuse_a_content_addressed_recipe(tmp_path):
    _, _, _, cfg, _, _ = world(tmp_path, '0.5.23')
    obj = KubernetesCandidateSupplyLoadExecutor(cfg)
    path = Path(cfg['prepared'])
    value = json.loads(path.read_bytes()); value['session'] = '0' * 32
    path.write_bytes(canonical_json(value))
    with pytest.raises(ValueError, match='B_COMMON_INPUT_FILE_CHANGED'):
        obj._prepared()


@pytest.mark.parametrize('damage', ['physical', 'return', 'clock', 'duplicate', 'model'])
def test_incomplete_native_pair_is_not_a_complete_load_fact(tmp_path, damage):
    env, target, prepared, _, runner, _ = world(tmp_path, '0.5.23')
    digest = sha256_hex(canonical_json(target))
    transport = KubernetesHTTP(target, env, duration=60, runner=runner, profile=REQUEST_BINDING_PROFILE)
    capture = collect(transport, analysis.collection(env, prepared), target=target,
                      target_sha256=digest, kind='initialization')
    record = capture['projection']['recordings'][0]
    call = next(c for c in record['summary']['calls'] if c['point'] == analysis.POINT)
    if damage == 'physical': record['summary']['physical_process_binding_verified'] = False
    if damage == 'return': call['phase'] = 'RAISE'
    if damage == 'clock': call['finished_ns'] = call['started_ns'] - 1
    if damage == 'model': call['state_after']['model_present'] = False
    if damage == 'duplicate': record['summary']['calls'].append(deepcopy(call))
    result = analysis.analyze(capture, env.ref().model_dump(mode='json'), digest)
    assert result['gaps'] and result['whole_scope_complete'] is False
    assert result['gpu_completion_verified'] is False


@pytest.mark.parametrize('module_observed, expected_gap', [
    (True, 'load_source_bound_without_calls'),
    (False, 'load_model_runner_source_unobserved'),
])
def test_empty_startup_record_does_not_hide_separate_model_load_fact(tmp_path, module_observed, expected_gap):
    env, target, prepared, _, runner, _ = world(tmp_path, '0.5.23')
    digest = sha256_hex(canonical_json(target))
    transport = KubernetesHTTP(target, env, duration=60, runner=runner, profile=REQUEST_BINDING_PROFILE)
    capture = collect(transport, analysis.collection(env, prepared), target=target,
                      target_sha256=digest, kind='initialization')
    records = capture['projection']['recordings']
    empty = deepcopy(records[0])
    empty['summary']['context']['pid'] += 1
    empty['summary']['calls'] = []
    empty['summary']['gaps'] = ['initialization_call_pair_unobserved']
    empty['summary']['source_modules_observed'] = [analysis.MODULE] if module_observed else []
    records.append(empty)
    result = analysis.analyze(capture, env.ref().model_dump(mode='json'), digest)
    assert len(result['costs']) == 1
    assert set(result['gaps']) == {'load_recording_incomplete', 'initialization_call_pair_unobserved', expected_gap}
    assert result['whole_scope_complete'] is False
    assert result['gpu_completion_verified'] is False


def test_other_engine_startup_consumer_keeps_its_existing_implementation():
    from guard.executors.kubernetes_normal_startup_load import KubernetesNormalStartupLoadExecutor
    obj = build_executor('supply_boot', 'kubernetes', {'supply_boot': {OPTION: True, 'target': 'owned.json'}},
                         engine='vllm', version='0.31.0')
    assert type(obj) is KubernetesNormalStartupLoadExecutor


def test_paired_product_cli_uses_native_load_collection_on_both_sides(tmp_path, monkeypatch):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.models import utcnow
    from tests.builders import policy
    from tools.campaign_config import dumps_toml
    from guard.executors import kubernetes_candidate_supply_load as product
    worlds, sides, paths = {}, {}, {}
    for side, version in (('baseline', '0.5.22'), ('candidate', '0.5.23')):
        directory = tmp_path / side; directory.mkdir()
        env, target, prepared, cfg, runner, calls = world(directory, version)
        env.id = 'ENV-EXAMPLE-' + side.upper()
        image = 'lmsysorg/sglang@sha256:' + ('a' if side == 'baseline' else 'b') * 64
        env.engine.image_digest = image; env = env.seal()
        target['environment_ref'] = env.ref().model_dump(mode='json')
        target['model_mapping']['environment_ref'] = env.ref().model_dump(mode='json')
        target['engine']['image_digest'] = image
        target['kubernetes']['engine'].update(image=image, image_id=image)
        if side == 'candidate':
            target['kubernetes']['engine'].update(namespace='candidate-engine',
                namespace_uid='00000000-0000-0000-0000-000000000006',
                pod_uid='10000000-0000-0000-0000-000000000009', container_id='containerd://'+'3'*64)
        (directory/'target.json').write_bytes(canonical_json(target))
        (directory/'env.json').write_bytes(canonical_json(env.to_dict()))
        worlds[side] = (env, runner, calls)
        paths[side] = directory/'env.json'
        sides[side] = {'supply_boot': {k: v for k, v in cfg.items() if k != OPTION}}
    values = {'supply_stage_budget_ms': {'load': 1000},
              'supply_stage_budget_bytes': {'load': 1024**3}, 'supply_total_budget_ms': 5000}
    pol = policy(PACK.ref(), scope={'include': ['LIF-01']}, values={'LIF-01': values})
    (tmp_path/'policy.json').write_bytes(canonical_json(pol.to_dict()))
    config = tmp_path/'guard.toml'
    config.write_text(dumps_toml({'executors': {'supply_boot': 'kubernetes'}, 'adapter': {'name': 'sglang'},
        'update': {'mode': 'external', 'allowed_checks': ['LIF-01'], 'kubernetes_candidate_binding': 'prebound',
                   'reviewed_normal_campaign': True, 'review_all_selected_checks': True},
        'check_config': {'LIF-01': {OPTION: True}}, 'sides': sides}), encoding='utf-8')
    ordinary = product.KubernetesHTTP
    def transport(target, env, **kw):
        return ordinary(target, env, **{**kw, 'runner': worlds[
            'baseline' if env.engine.version == '0.5.22' else 'candidate'][1]})
    monkeypatch.setattr(product, 'KubernetesHTTP', transport)
    cli = CliRunner(); common = ['--config', str(config), '--store', str(tmp_path/'store')]
    for args in ([
        'update', '--pack', str(PACK.path), '--baseline', str(paths['baseline']), '--candidate', str(paths['candidate']),
        '--policy', str(tmp_path/'policy.json'), '--output', str(tmp_path/'updates'), '--as-of', utcnow().isoformat(), *common],
        ['verify', *common]):
        result = cli.invoke(app, args)
        assert result.exit_code == 0, (result.output, repr(result.exception))
    store = Store(tmp_path/'store')
    evds = store.find_latest('EVD', lambda _: True)
    assert len(evds) == 2
    for evd in evds:
        assert evd.execution.status.value == 'COMPLETED'
        assert evd.data_origin.value == 'EXAMPLE'
        assert evd.observations['supply_boot_sessions'].collected
        assert evd.observations['supply_boot_complete'].value is False
    report, = store.find_latest('RPT', lambda _: True)
    assert report.official is False
