"""vLLM 0.32.0·0.33.0 이미지 bytes 행: 대상 함수가 모두 같은 모듈만 열리고 바뀐 모듈은 공백이다.

고정 자료는 태그 원본 bytes이며 이미지 설치 파일과 SHA-256이 같다(PROVENANCE.json).
"""
from pathlib import Path
from types import ModuleType

import pytest

from guard.adapters import vllm_cache_callback as cache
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
             graph.GraphReplayObserver, weights.WeightsLifetimeObserver, shards.WorkerShardObserver)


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
    # KVCacheManager.get_computed_blocks가 0.33.0에서 인자까지 바뀌었다.
    (cache.CacheCallbackObserver, 'vllm.v1.core.kv_cache_manager', {'0.32.0'}),
    (cache.CacheCallbackObserver, 'vllm.v1.core.block_pool', {'0.32.0', '0.33.0'}),
    # 0.33.0 enqueue_output에 FAILURE_WITH_KV_OUTPUT 응답 상태가 생겼다.
    (distributed.DistributedCallbackObserver, distributed.MP, {'0.32.0'}),
    # monitor_death_pipe 0.33.0 변경은 watchdog 처리뿐이라 검토로 열었다.
    (shards.WorkerShardObserver, shards.MP, {'0.32.0', '0.33.0'}),
    # 0.33.0 요청 필드가 cache_config에서 cache_key로 바뀌었다.
    (weights.WeightsLifetimeObserver, weights.DAEMON_MODULE, {'0.32.0'}),
    # 입력 검증 세 함수가 두 판본에서 바뀌었다(검토 전).
    (scoped.ScopedConsumptionObserver, 'vllm.v1.engine.input_processor', set()),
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
