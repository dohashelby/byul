"""vLLM 0.32.0·0.33.0 이미지 bytes 행: 대상 함수가 모두 같은 모듈만 열리고 바뀐 모듈은 공백이다.

고정 자료는 태그 원본 bytes이며 이미지 설치 파일과 SHA-256이 같다(PROVENANCE.json).
"""
from pathlib import Path
from types import ModuleType

import pytest

from guard.adapters import vllm_cache_callback as cache
from guard.adapters import vllm_consumption_callback as consumption
from guard.adapters import vllm_distributed_callback as distributed
from guard.adapters import vllm_engine_callback_sensor as sensor
from guard.adapters import vllm_graph_replay_callback as graph
from guard.adapters import vllm_kernel_bounds_callback as kernel
from guard.adapters import vllm_scoped_consumption_callback as scoped
from guard.adapters import vllm_weights_lifetime_callback as weights
from guard.adapters import vllm_worker_shard_callback as shards
from guard.adapters.vllm_observer_pin_rows import RELEASE_ROWS, SOURCE_BYTES, _target_points, release_pins

FIXTURES = Path(__file__).parent / 'fixtures'
VERSIONS = ('0.32.0', '0.33.0')
OBSERVERS = (cache.CacheCallbackObserver, distributed.DistributedCallbackObserver,
             scoped.ScopedConsumptionObserver, scoped.ScopedConsumptionV2Observer,
             sensor.SlotObserver, sensor.SlotV2Observer, kernel.KernelBoundsObserver,
             graph.GraphReplayObserver, weights.WeightsLifetimeObserver, shards.WorkerShardObserver,
             # The runner-consumption classes the engine-callback sensor installs.
             consumption.ConsumptionObserver, sensor.ConsumptionObserver, sensor.ScopedConsumptionObserver)


def _pins(value):
    return value if type(value) is tuple else (value,)


def _cases():
    for observer in OBSERVERS:
        for name, points in observer.targets.items():
            for version in VERSIONS:
                row = RELEASE_ROWS[version]['modules'].get(name)
                if row and (FIXTURES / f'vllm-{version}' / (row['path'] + '.txt')).is_file():
                    yield observer, name, version


@pytest.mark.parametrize('observer,name,version', list(_cases()),
                         ids=lambda value: getattr(value, '__name__', value))
def test_release_row_opens_only_when_every_target_point_is_equal(observer, name, version, tmp_path):
    row = RELEASE_ROWS[version]['modules'][name]
    points = _target_points(observer.targets[name])
    opened = points <= set(row['points'])
    assert (row['sha256'] in _pins(observer.sources.get(name, ()))) is (opened and name in observer.sources)
    if not opened or name not in observer.sources:
        return
    raw = (FIXTURES / f'vllm-{version}' / (row['path'] + '.txt')).read_bytes()
    path = tmp_path / 'source.py'
    path.write_bytes(raw)
    module = ModuleType(name)
    module.__file__ = str(path)
    codes = cache._codes(module, observer.targets, observer.sources)
    assert {point: codes[point] for point in points} == {point: row['points'][point] for point in points}
    assert cache.source_pin(module, observer.sources) == row['sha256']
    path.write_bytes(raw + b'\n')
    with pytest.raises(ValueError):
        cache._codes(module, observer.targets, observer.sources)


@pytest.mark.parametrize('observer,name,opened', [
    # 두 판본 모두 대상 함수가 같다.
    (kernel.KernelBoundsObserver, kernel.MODULE, {'0.32.0', '0.33.0'}),
    (graph.GraphReplayObserver, graph.GRAPH_MODULE, {'0.32.0', '0.33.0'}),
    # GPUModelRunner.sample·Sampler.__call__ 변경은 검토로 열었다(reviewed_changes).
    (graph.GraphReplayObserver, graph.RUNNER_MODULE, {'0.32.0', '0.33.0'}),
    (scoped.ScopedConsumptionV2Observer, graph.RUNNER_MODULE, {'0.32.0', '0.33.0'}),
    (sensor.SlotV2Observer, sensor.SLOT_V2_SAMPLER, {'0.32.0', '0.33.0'}),
    (sensor.SlotV2Observer, sensor.SLOT_V2_STATES, {'0.32.0', '0.33.0'}),
    # 0.33.0 get_computed_blocks의 적중 길이 상한 인자(기본 None)는 검토로 열었다(reviewed_changes).
    (cache.CacheCallbackObserver, 'vllm.v1.core.kv_cache_manager', {'0.32.0', '0.33.0'}),
    (cache.CacheCallbackObserver, 'vllm.v1.core.block_pool', {'0.32.0', '0.33.0'}),
    # 0.33.0 enqueue_output에 FAILURE_WITH_KV_OUTPUT 응답 상태가 생겼다.
    (distributed.DistributedCallbackObserver, distributed.MP, {'0.32.0'}),
    # monitor_death_pipe 0.33.0 변경은 watchdog 처리뿐이라 검토로 열었다.
    (shards.WorkerShardObserver, shards.MP, {'0.32.0', '0.33.0'}),
    # default_loader 변경은 반환·예외만 읽으므로 검토로 열었다.
    (shards.WorkerShardObserver, shards.LOADER, {'0.32.0', '0.33.0'}),
    # 0.33.0 요청 필드가 cache_config에서 cache_key로 바뀌었다.
    (weights.WeightsLifetimeObserver, weights.DAEMON_MODULE, {'0.32.0'}),
    # 입력 검증 세 함수 변경은 검토로 열었다(진입 인자만 읽음).
    (scoped.ScopedConsumptionObserver, 'vllm.v1.engine.input_processor', {'0.32.0', '0.33.0'}),
    (consumption.ConsumptionObserver, consumption.INPUT, {'0.32.0', '0.33.0'}),
    (sensor.ConsumptionObserver, consumption.INPUT, {'0.32.0', '0.33.0'}),
    (sensor.ScopedConsumptionObserver, consumption.INPUT, {'0.32.0', '0.33.0'}),
])
def test_reviewed_release_decisions(observer, name, opened):
    pins = _pins(observer.sources[name])
    assert {version for version in VERSIONS
            if RELEASE_ROWS[version]['modules'].get(name, {}).get('sha256') in pins} == opened


def test_release_rows_are_exact_image_rows():
    for version, release in RELEASE_ROWS.items():
        assert release['pin_status'] == 'image_pin'
        assert release['image'].startswith('docker.io/vllm/vllm-openai@sha256:')
        for name, row in release['modules'].items():
            assert row['path'] == name.replace('.', '/') + '.py' or row['path'].endswith('/__init__.py')
            assert SOURCE_BYTES[row['sha256']] == row['size']
            assert row["points"]
            assert set(row.get("reviewed_changes", {})) <= set(row["points"])
            assert all(type(text) is str and text for text in row.get("reviewed_changes", {}).values())


def test_module_names_without_points_never_take_release_rows():
    name = 'vllm.v1.worker.gpu.input_batch'
    assert release_pins(name, None) == ()
    assert release_pins(name, set()) == ()
    assert release_pins(name, {'prepare_prefill_inputs', 'not_reviewed'}) == ()
    assert len(release_pins(name, {'prepare_prefill_inputs'})) == 2


from types import SimpleNamespace

from guard.adapters import vllm_startup_load as startup
from guard.adapters.vllm_release_profiles import release_profile


def _env(version, image=None, commit=None):
    row = release_profile(version)
    return SimpleNamespace(engine=SimpleNamespace(name='vllm', version=version, image_digest=image or row['images'][0],
                                                  source_commit=commit))


def _line(version, path, number):
    lines = (FIXTURES / f'vllm-{version}' / (path + '.txt')).read_text(encoding='utf-8').splitlines()
    return lines[number - 1].strip(), lines[number].strip()


@pytest.mark.parametrize('version', VERSIONS)
def test_startup_rows_point_at_the_same_log_calls(version):
    env = _env(version)
    files = startup.source_profile(env)['file_sha256']
    assert files['v1/worker/gpu_model_runner.py'] == RELEASE_ROWS[version]['modules']['vllm.v1.worker.gpu_model_runner']['sha256']
    reader = startup.safetensors_reader_profile(env)
    for path, sha in reader['file_sha256'].items():
        raw = (FIXTURES / f'vllm-{version}' / 'vllm' / (path + '.txt')).read_bytes()
        assert __import__('hashlib').sha256(raw).hexdigest() == sha
    call, message = _line(version, 'vllm/model_executor/model_loader/weight_utils.py', reader['filesystem_call_linenumber'])
    assert call == 'logger.info_once(' and message.startswith('"Filesystem type for checkpoints')
    call, message = _line(version, 'vllm/model_executor/model_loader/weight_utils.py', reader['default_strategy_call_linenumber'])
    assert call == 'logger.info_once(' and message.startswith('"Auto-prefetch is disabled because the filesystem')
    call, message = _line(version, 'vllm/model_executor/model_loader/default_loader.py', reader['loader_completion_call_linenumber'])
    assert call == 'logger.info_once(' and message.startswith('"Loading weights took')
    call, message = _line(version, 'vllm/v1/worker/gpu_model_runner.py', startup.source_profile(env)['logger_call_linenumber'])
    assert call == 'logger.info_once(' and message.startswith('"Model loading took')
    line = startup.graph_capture_profile(env)['capture_completion_call_linenumber']
    call, message = _line(version, 'vllm/v1/worker/gpu_model_runner.py', line)
    assert call == 'logger.info_once(' and message.startswith('"Graph capturing finished in')


@pytest.mark.parametrize('version', VERSIONS)
def test_startup_config_parser_and_boot_identity_rows(version):
    env = _env(version)
    pins = startup.config_parser_profile(env)['source_pins']
    reference = startup.config_parser_profile(_env('0.31.0'))['source_pins']
    assert set(pins) == set(reference) and all(pins[path] != reference[path] for path in pins)
    from guard.executors import kubernetes_normal_boot_identity as boot
    assert set(boot._pinned_sources(version, {})) == set(boot._pinned_sources('0.31.0', {}))
    assert boot._pinned_sources(version, {})[boot.LOADER] == boot.LOADER_SHAS[version] != boot.LOADER_SHA
    with pytest.raises(ValueError, match='LIF01_BOOT_SOURCE_UNQUALIFIED'):
        startup.source_profile(_env(version, image=_env('0.31.0').engine.image_digest))
    with pytest.raises(ValueError, match='LIF01_BOOT_SOURCE_UNQUALIFIED'):
        startup.source_profile(_env(version, commit='0' * 40))


@pytest.mark.parametrize('version', VERSIONS)
def test_compile_rows_read_the_tagged_release_logs(version):
    import hashlib
    import re as regex
    from guard.executors import kubernetes_normal_compile_cache as compile_cache
    env = _env(version)
    source = compile_cache._compile_profile(SimpleNamespace(compile_cache_source=startup.compile_cache_profile), env)
    assert source['log_prefix'] == '[backbone] '
    for path, sha in {**source['file_sha256'], **source['aot']['file_sha256']}.items():
        raw = (FIXTURES / f'vllm-{version}' / 'vllm' / (path + '.txt')).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == sha
    call, message = _line(version, 'vllm/compilation/backends.py', source['directory_call_linenumber'])
    assert call == 'logger.info(' and message == '"%sUsing cache directory: %s for vLLM\'s torch.compile",'
    monitor = (FIXTURES / f'vllm-{version}' / 'vllm/compilation/monitor.py.txt').read_text().splitlines()
    assert monitor[source['completion_call_linenumber'] - 1].strip() == 'logger.info(message, log_prefix, total_compile_time)'
    for key, text in (('save_call_linenumber', '"%ssaved AOT compiled function to %s",'),
                      ('load_call_linenumber', '"%sDirectly load AOT compilation from path %s", aot_compilation_path')):
        call, message = _line(version, 'vllm/compilation/decorators.py', source['aot'][key])
        assert call == 'logger.info(' and message.startswith(text.split(',')[0])
    window = {'container_started_at': '2026-12-04T00:00:00Z', 'ready_at': '2026-12-04T00:10:00Z'}
    lines = [b"2026-12-04T00:00:01.000000Z (EngineCore pid=7) INFO 12-04 00:00:01 [backends.py:%d] "
             b"[backbone] Using cache directory: /cache/vllm/torch_compile_cache/0123456789/rank_0_0/backbone "
             b"for vLLM's torch.compile" % source['directory_call_linenumber'],
             b"2026-12-04T00:00:02.000000Z (EngineCore pid=7) INFO 12-04 00:00:02 [monitor.py:%d] "
             b"[backbone] torch.compile took 12.34 s in total" % source['completion_call_linenumber'], b""]
    folder, facts = compile_cache._compile_observation(b"\n".join(lines), window, source)
    assert str(folder).endswith('/rank_0_0/backbone') and facts['reported_compile_elapsed_ms'] == 12340
    unprefixed = b"\n".join(line.replace(b"[backbone] ", b"") for line in lines)
    with pytest.raises(ValueError):
        compile_cache._compile_observation(unprefixed, window, source)
    assert regex.compile(startup.compile_cache_profile(env)['aot']['log_pattern'].encode()).fullmatch(
        b"2026-12-04T00:00:03.000000Z (EngineCore pid=7) INFO 12-04 00:00:03 [decorators.py:%d] [backbone] saved AOT "
        b"compiled function to /cache/vllm/torch_compile_cache/torch_aot_compile/%s/rank_0_0/model"
        % (source['aot']['save_call_linenumber'], b'a' * 64))
