"""Candidate source/code hook contracts on minimal EXAMPLE functions, no engine."""
import asyncio
import hashlib
import importlib.machinery
from pathlib import Path
import types
from unittest.mock import patch

import pytest

from guard.adapters import sglang_profiler_sensor as sensor
from guard.adapters.sglang_serving_sources import source_profile

ROOT = Path(__file__).resolve().parents[1]
MODULE = 'sglang.srt.managers.scheduler_components.profiler_manager'
SOURCE = b'''from types import SimpleNamespace
class SchedulerProfilerManager:
    def __init__(self):
        self.profile_in_progress = True
        self.torch_profiler = object()
    def _init_profile(self): return self
    def _start_profile(self): return self
    def _profile(self): return self
    def _stop_profile(self, error=None):
        if error is not None: raise error
        self.profile_in_progress = False
        self.torch_profiler = None
        return SimpleNamespace(success=True, private='EXAMPLE-private-trace-or-prompt')
'''


def base(version):
    path = ROOT / 'src/guard/adapters/vllm_lifecycle_sensor.py'
    value = types.ModuleType('_EXAMPLE_profiler_base')
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True, optimize=0), vars(value))
    # Isolate the wrapper/loader contracts from Linux mount identity. Windows
    # stat/fstat expose different ctime values; do not relax production checks.
    def asset(path, expected):
        raw = Path(path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected == sensor.BASE_SHA256
        return raw
    with patch.object(sensor, '_artifact', asset):
        return sensor.configure(value, source_profile(version))


@pytest.mark.parametrize('version,mode', [(v, m) for v in ('0.5.22', '0.5.23')
                                        for m in ('normal', 'source-mismatch', 'missing-method')])
def test_checked_loader_installs_only_complete_source_verified_hooks(tmp_path, version, mode):
    candidate = base(version)
    observer = candidate.Observer({'session': 'a' * 32}, 'b' * 64)
    events = []
    observer.emit = lambda event, payload: events.append((event, payload))
    raw = SOURCE if mode != 'missing-method' else SOURCE.replace(b'    def _profile(self): return self\n', b'')
    path = tmp_path / 'fixture.py'
    path.write_bytes(raw)
    candidate.SOURCE_SHA[MODULE] = '0' * 64 if mode == 'source-mismatch' else hashlib.sha256(raw).hexdigest()
    original = importlib.machinery.SourceFileLoader(MODULE, str(path))
    module = types.ModuleType(MODULE)
    candidate.CheckedLoader(MODULE, original, observer).exec_module(module)
    manager = module.SchedulerProfilerManager()
    if mode != 'normal':
        assert events == [('MODULE', {'module': MODULE, 'verified': False})]
        assert not hasattr(module.SchedulerProfilerManager._stop_profile, '__wrapped__')
        assert manager._stop_profile().success is True
        return
    result = manager._stop_profile()
    assert result.private == 'EXAMPLE-private-trace-or-prompt'
    rows = [payload for event, payload in events if event == 'SG_PROFILER']
    assert [row['phase'] for row in rows] == ['CALL', 'RETURN']
    assert [row['state']['profile_in_progress'] for row in rows] == [True, False]
    assert [row['state']['torch_profiler_present'] for row in rows] == [True, False]
    assert rows[-1]['state']['result_success'] is True
    assert all(row['source_verified'] is True for row in rows)
    assert all(row['state']['actual_collection_ended_verified'] is False for row in rows)
    assert 'EXAMPLE-private-trace-or-prompt' not in repr(events)
    error = RuntimeError('EXAMPLE-native-error-private')
    with pytest.raises(RuntimeError) as caught:
        manager._stop_profile(error)
    assert caught.value is error
    assert events[-1][1]['phase'] == 'RAISE' and sensor._CALL.get() is None
    assert 'EXAMPLE-native-error-private' not in repr(events)


def test_state_reads_no_properties_and_async_hooks_preserve_results_and_exceptions():
    class Private:
        @property
        def profile_in_progress(self):
            pytest.fail('property was evaluated')

        @property
        def torch_profiler(self):
            pytest.fail('profiler API was evaluated')

    assert sensor.state(Private())['profile_in_progress'] is None
    candidate = base('0.5.23')
    observer = candidate.Observer({'session': 'a' * 32}, 'b' * 64)
    events = []
    observer.emit = lambda event, payload: events.append((event, payload))
    result = object()
    error = asyncio.CancelledError()

    async def original(owner, fail=False):
        if fail:
            raise error
        return result

    wrapped = observer.wrap('sglang.srt.managers.tokenizer_control_mixin', 'TokenizerControlMixin.stop_profile', original)
    assert asyncio.run(wrapped(Private())) is result
    with pytest.raises(asyncio.CancelledError) as caught:
        asyncio.run(wrapped(Private(), True))
    assert caught.value is error
    assert [row['phase'] for _, row in events] == ['CALL', 'RETURN', 'CALL', 'RAISE']
    assert all(row['source_verified'] is False for _, row in events)
    assert sensor._CALL.get() is None


def test_observation_write_failure_does_not_replace_the_native_result():
    candidate = base('0.5.22')
    observer = candidate.Observer({'session': 'a' * 32}, 'b' * 64)

    def failed_write(*args):
        raise OSError('EXAMPLE-sink-unavailable')

    observer.emit = failed_write
    result = object()
    wrapped = observer.wrap(MODULE, 'SchedulerProfilerManager._stop_profile', lambda owner: result)
    assert wrapped(object()) is result and sensor._CALL.get() is None


def test_candidate_factory_admits_only_explicit_normal_control_not_native_observation():
    from guard.executors.registry import resolve_executor, build_executor
    from guard.adapters.engine_profiles import supports
    for version in ('0.5.22', '0.5.23'):
        assert resolve_executor('profiler_observation', 'kubernetes', engine='sglang', version=version) is not None
        assert supports('sglang', version, 'profiler_control_http') is True
        assert supports('sglang', version, 'native_lifecycle') is False
        with pytest.raises(ValueError, match='SGLANG_NATIVE_PROFILER_OBSERVATION_UNAVAILABLE'):
            build_executor('profiler_observation', 'kubernetes', {}, engine='sglang', version=version)


def test_real_asset_reader_rejects_wrong_bytes(tmp_path):
    path = tmp_path / 'not-reviewed.py'
    path.write_bytes(b'EXAMPLE changed observer bytes')
    with pytest.raises(ValueError, match='SGLANG_PROFILER_ASSET_UNVERIFIED'):
        sensor._artifact(path, sensor.BASE_SHA256)


def test_candidate_assets_preserve_original_bytes_and_refuse_a_future_release():
    from guard.adapters.sglang_profiler_preparation import candidate_assets
    for version in ('0.5.22', '0.5.23'):
        assets, receipt = candidate_assets(version)
        assert hashlib.sha256(assets['guard_lifecycle_base.py']).hexdigest() == sensor.BASE_SHA256
        assert hashlib.sha256(assets['sglang_serving_sources.json']).hexdigest() == sensor.CATALOG_SHA256
        compile(assets['bootstrap.py'], 'EXAMPLE-bootstrap.py', 'exec')
        assert repr(version).encode() in assets['bootstrap.py']
        assert all(receipt[key] is False for key in (
            'runtime_qualified', 'gpu_execution', 'native_producer_registered'))
        assert receipt['same_process_and_child_launch_integrated'] is True
        assert receipt['settings_path'] == '/guard-lifecycle/profiler-settings.json'
        for name in ('launch.py', 'sitecustomize.py'):
            compile(assets[name], 'EXAMPLE-' + name, 'exec')
    with pytest.raises(ValueError, match='SGLANG_SERVING_RELEASE_UNREVIEWED'):
        candidate_assets('future')


def test_changed_immutable_base_is_not_exported(monkeypatch):
    from guard.adapters.sglang_profiler_preparation import candidate_assets
    original = Path.read_bytes

    def changed(path):
        return b'EXAMPLE-changed-base' if path.name == 'vllm_lifecycle_sensor.py' else original(path)

    monkeypatch.setattr(Path, 'read_bytes', changed)
    with pytest.raises(ValueError, match='SGLANG_PROFILER_PREPARATION_SOURCE_CHANGED'):
        candidate_assets('0.5.23')
