"""Source-bound boot log reports through the real consumer and judge, EXAMPLE."""
import json
import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_serving_sources import source_profile
from guard.core.run import _normalize
from guard.executors.registry import build_executor
from guard.executors.kubernetes_normal_startup_load import capture_startup_log_prefix
from guard.judges.rule_table import RuleTableJudge
from guard.models import DataOrigin, ExecStatus, Verdict, canonical_json, sha256_hex
from tests.builders import evidence
from tests.test_model_preparation_integration import FullWorld
from tests.test_sglang_record_consumers import PACK, sglang_inputs
from tests.test_sglang_installed_sources import inventory

START = '2026-10-26T00:00:00Z'
READY = '2026-10-26T00:00:10Z'
BEGIN = 'Capture target decode CUDA graph begin. backend=full, num_tokens_per_req=1, avail mem=20.00 GB'
END = 'Capture target decode CUDA graph end. bs=[1, 2, 4], elapsed=1.25 s, mem usage=0.03 GB, avail mem=19.97 GB.'
PRIVATE = 'EXAMPLE-private-boot-message'


def inputs(tmp_path, version, fault=None, *, bootstrap_mode=False):
    env, target = sglang_inputs(version)
    env.runtime.gpu_count, env.runtime.gpu_model, env.runtime.driver = 1, 'EXAMPLE NVIDIA GPU', 'EXAMPLE driver'
    env.runtime.tp_size = env.runtime.pp_size = env.runtime.dp_size = 1
    env = env.seal()
    target['environment_ref'] = env.ref().model_dump(mode='json')
    target['model_mapping']['environment_ref'] = env.ref().model_dump(mode='json')
    command = ['python3', '-I', '-m', 'sglang.launch_server']
    if bootstrap_mode:
        command = ['python3', '/guard-lifecycle/launch.py']
    args = ['--model-path', '/models/fixture', '--port', '8000']
    target['engine']['command'] = command
    target['comparison_config']['launch']['argv'] = args
    target['kubernetes']['engine']['started_at'] = START
    world = FullWorld(target)
    original = world.runner
    profile = source_profile(version)
    calls = {'source': 0, 'assets': 0, 'logs': 0, 'armed': False}
    from guard.adapters.sglang_profiler_preparation import candidate_assets, asset_inventory_profile
    assets, _ = candidate_assets(version)
    asset_profile = asset_inventory_profile(version)
    lines = [f'2026-10-26T00:00:04Z [2026-10-26 00:00:04 TP0] {BEGIN}',
             f'2026-10-26T00:00:06Z [2026-10-26 00:00:06 TP0] {END}',
             f'2026-10-26T00:00:07Z [2026-10-26 00:00:07] {PRIVATE}']
    if fault == 'missing-end':
        lines.pop(1)
    if fault == 'duplicate-end':
        lines.insert(2, lines[1])
    if fault == 'out-of-window':
        lines[1] = lines[1].replace('00:00:06Z', '00:00:11Z')
    if fault == 'backend':
        lines[0] = lines[0].replace('backend=full', 'backend=breakable')
    raw = ('\n'.join(lines) + '\n').encode()

    def mutate(role, document, after):
        if role != 'engine':
            return
        container, = document['spec']['containers']
        container.update(command=command, args=args, env=[], volumeMounts=[{
            'name': 'model', 'mountPath': target['model_mapping']['container_mount'], 'readOnly': True}])
        if bootstrap_mode:
            container['env'] = [{'name': 'PYTHONPATH', 'value': '/guard-lifecycle'}]
            container['volumeMounts'].append({'name': 'observer', 'mountPath': '/guard-lifecycle', 'readOnly': fault != 'writable-mount'})
        document['status']['conditions'][0]['lastTransitionTime'] = READY
        if calls['armed'] and fault == 'owner-changed' and calls['logs'] > 1:
            document['metadata']['uid'] = 'replacement'

    world.mutate = mutate

    def runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs, 'boot report consumer issued an inference request'
        pipe = {'complete': True, 'bounded_at_source': True, 'timed_out': False, 'truncated': False}
        if 'logs' in argv:
            calls['logs'] += 1
            return {'returncode': 0, 'stdout_bytes': raw, 'stderr_bytes': b'', 'capture': pipe}
        if 'exec' in argv:
            assert argv[-5:-1] == ['python3', '-I', '-S', '-c']
            if argv[-1] == asset_profile['reader']['inventory_script']:
                calls['assets'] += 1
                document = {'schema': 'guard-sglang-profiler-asset-inventory/1',
                    'assets': {name: {'sha256': sha256_hex(raw), 'bytes': len(raw), 'mount_readonly': True}
                               for name, raw in assets.items()},
                    'mountinfo_sha256': 'a' * 64, 'producer_authenticated': False}
                if fault == 'asset-before' or fault == 'asset-after' and calls['assets'] == 2:
                    document['assets']['launch.py']['sha256'] = '0' * 64
                return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': pipe}
            calls['source'] += 1
            assert argv[-1] == profile['inventory_script']
            document = inventory(profile)
            if calls['armed'] and (fault == 'source-before' or fault == 'source-after' and calls['source'] == 2):
                path = profile['groups']['normal_graph_capture'][0]
                next(row for row in document['sources'] if row['path'] == path)['sha256'] = '0' * 64
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': pipe}
        result = original(argv, **kwargs)
        # The shared request-binding fixture rebuilds mounts after mutate().
        if bootstrap_mode and 'get' in argv and 'engine-pod' in argv:
            document = json.loads(result['stdout_bytes'])
            document['spec']['containers'][0]['volumeMounts'].append({
                'name': 'observer', 'mountPath': '/guard-lifecycle', 'readOnly': fault != 'writable-mount'})
            result['stdout_bytes'] = canonical_json(document)
        return result

    target['startup_log_prefix'] = capture_startup_log_prefix(target, env, runner=runner)
    path = tmp_path / 'target.json'
    path.write_bytes(canonical_json(target))
    return env, target, path, runner, calls


@pytest.mark.parametrize('version,fault', [(v, f) for v in ('0.5.22', '0.5.23') for f in (
    None, 'source-before', 'source-after', 'owner-changed', 'missing-end', 'duplicate-end', 'out-of-window', 'backend')])
def test_source_and_boot_generation_must_match_before_any_report_is_retained(tmp_path, version, fault):
    env, target, path, runner, calls = inputs(tmp_path, version, fault)
    executor = build_executor('engine_sensor', 'kubernetes', {'engine_sensor': {
        'target': str(path), 'normal_graph_capture_only': True},
        '_kubernetes_target_sha256': sha256_hex(path.read_bytes())}, engine='sglang', version=version)
    assert executor.version == '0.1.0+k8s-source-bound-graph-report'
    executor.runner = runner
    executor.prepared_normal_graph_capture(PACK.checks['REQ-20'], env, {})
    assert calls['source'] == 0
    calls['armed'] = True
    draft = executor.run(PACK.checks['REQ-20'], env, {}, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == (ExecStatus.ABORTED if fault else ExecStatus.COMPLETED)
    assert draft.data_origin == DataOrigin.EXAMPLE
    raw = draft.artifacts[0].path.read_bytes()
    summary = json.loads(raw)
    assert PRIVATE.encode() not in raw and BEGIN.encode() not in raw
    assert draft.observations['engine_sensor_violation'].collected is False
    assert draft.observations['engine_sensor_full_scope'].value is False
    assert all(not row.attempted for row in draft.challenges)
    if fault is None:
        assert calls['source'] == 2 and calls['logs'] == 2
        assert summary['observation']['reported_capture_batch_sizes'] == [1, 2, 4]
        assert summary['observation']['reported_elapsed_us'] == 1250000
        assert summary['observation']['actual_gpu_capture_verified'] is False
        assert all(row['source_bytes_match'] for row in summary['installed_source_comparisons'])
    else:
        assert summary['observation'] is None and summary['gap']
    sealed = evidence(check_id='REQ-20', observations=_normalize(PACK.checks['REQ-20'], draft)['observations'])
    result = RuleTableJudge().judge(PACK.checks['REQ-20'], sealed, PACK.checks['REQ-20'].judge.params, {})
    assert result.verdicts['security'] == Verdict.UNKNOWN


@pytest.mark.parametrize('damage', ['isolation', 'graph-flag', 'custom-logger', 'source-mount', 'target-pin'])
def test_unsafe_launch_or_changed_target_is_rejected_before_source_capture(tmp_path, damage):
    env, target, path, runner, calls = inputs(tmp_path, '0.5.23')
    if damage == 'isolation':
        target['engine']['command'].remove('-I')
    elif damage == 'graph-flag':
        target['comparison_config']['launch']['argv'].append('--disable-cuda-graph')
    path.write_bytes(canonical_json(target))
    executor = build_executor('engine_sensor', 'kubernetes', {'engine_sensor': {
        'target': str(path), 'normal_graph_capture_only': True},
        '_kubernetes_target_sha256': '0' * 64 if damage == 'target-pin' else sha256_hex(path.read_bytes())},
        engine='sglang', version='0.5.23')
    executor.runner = runner
    if damage in {'isolation', 'graph-flag', 'target-pin'}:
        with pytest.raises(ValueError, match='REQ20_CAPTURE_TARGET_OR_SOURCE_UNVERIFIED'):
            executor.prepared_normal_graph_capture(PACK.checks['REQ-20'], env, {})
    else:
        original = runner

        def changed(argv, **kwargs):
            result = original(argv, **kwargs)
            if 'get' in argv and 'engine-pod' in argv:
                doc = json.loads(result['stdout_bytes'])
                container, = doc['spec']['containers']
                if damage == 'custom-logger':
                    container['env'] = [{'name': 'SGLANG_LOGGING_CONFIG_PATH', 'value': '/tmp/other'}]
                else:
                    container['volumeMounts'].append({'name': 'shadow', 'mountPath': '/opt/venv', 'readOnly': True})
                result['stdout_bytes'] = canonical_json(doc)
            return result

        executor.runner = changed
        draft = executor.run(PACK.checks['REQ-20'], env, {}, get_provider('sglang').adapter(), tmp_path / 'work')
        assert draft.status == ExecStatus.ABORTED
    assert calls['source'] == 0


def test_native_graph_mode_is_not_enabled_by_the_normal_report_factory():
    with pytest.raises(ValueError, match='SGLANG_NATIVE_GRAPH_OBSERVATION_UNAVAILABLE'):
        build_executor('engine_sensor', 'kubernetes', {'engine_sensor': {'target': 'must-not-read'}},
                       engine='sglang', version='0.5.23')


@pytest.mark.parametrize('version,fault', [(v, f) for v in ('0.5.22', '0.5.23') for f in (
    None, 'asset-before', 'asset-after', 'writable-mount')])
def test_same_boot_profiler_launcher_requires_current_exact_readonly_assets(tmp_path, version, fault):
    env, target, path, runner, calls = inputs(tmp_path, version, fault, bootstrap_mode=True)
    executor = build_executor('engine_sensor', 'kubernetes', {'engine_sensor': {
        'target': str(path), 'normal_graph_capture_only': True},
        '_kubernetes_target_sha256': sha256_hex(path.read_bytes())}, engine='sglang', version=version)
    executor.runner = runner
    executor.prepared_normal_graph_capture(PACK.checks['REQ-20'], env, {})
    assert calls['source'] == calls['assets'] == 0
    draft = executor.run(PACK.checks['REQ-20'], env, {}, get_provider('sglang').adapter(), tmp_path / 'work')
    assert draft.status == (ExecStatus.ABORTED if fault else ExecStatus.COMPLETED)
    assert draft.data_origin == DataOrigin.EXAMPLE
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    if fault:
        assert summary['observation'] is None and summary['gap']
        if fault == 'writable-mount':
            assert calls['assets'] == calls['source'] == 0
    else:
        from guard.adapters.sglang_profiler_preparation import candidate_assets

        assert calls['source'] == calls['assets'] == 2
        assert len(summary['bootstrap_asset_comparisons']) == 2
        assert all(row['asset_count'] == len(candidate_assets(version)[0]) and row['asset_bytes_match'] is True
                   and row['mount_readonly'] is True
                   and row['runtime_qualified'] is False for row in summary['bootstrap_asset_comparisons'])
        assert summary['observation']['actual_gpu_capture_verified'] is False
