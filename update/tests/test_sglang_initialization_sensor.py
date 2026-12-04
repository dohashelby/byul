"""EXAMPLE startup callbacks and exact loader contracts; no engine import."""
import hashlib
import ast
import importlib.machinery
import json
from pathlib import Path
import types
from unittest.mock import patch

import pytest

from guard.adapters import sglang_initialization_sensor as sensor
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.sglang_initialization_preparation import candidate_session, validate_session
from guard.adapters.sglang_serving_sources import source_profile

ROOT = Path(__file__).resolve().parents[1]
MODEL_MODULE = 'sglang.srt.model_executor.model_runner'
TOKEN_MODULE = 'sglang.srt.managers.tokenizer_manager'
MODEL = b'''class ModelRunner:
    def __init__(self):
        self.startup_weight_load = None
        self.load_model()
    def load_model(self):
        self.model = object()
        return self.model
'''
SCHEDULER = b'''class Scheduler:
    def init_tp_model_worker(self): self.tp_worker = ModelRunner()
    def init_all_attention_backends(self): return 'EXAMPLE-attention'
    def init_all_cuda_graphs(self): return 'EXAMPLE-graph'
    def init_model_worker(self):
        self.init_tp_model_worker()
        self.init_all_attention_backends()
        self.init_all_cuda_graphs()
        self.model_worker = self.tp_worker
    def get_init_info(self): return {'status': 'ready', 'private': PRIVATE}
def run_scheduler_process(server_args, port_args, gpu_id, tp_rank, pp_rank, dp_rank, pipe_writer=None):
    scheduler = Scheduler()
    scheduler.init_model_worker()
    return scheduler, scheduler.get_init_info()
'''
ENGINE = b'def _wait_for_scheduler_ready(readers, processes): return readers\n'
TOKENIZER = b'''class TokenizerManager:
    def __init__(self): self.ready = False
    def is_ready(self): return self.ready
'''


def base(version):
    path = ROOT / 'src/guard/adapters/vllm_lifecycle_sensor.py'
    candidate = types.ModuleType('_EXAMPLE_initialization_base')
    candidate.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True, optimize=0), vars(candidate))
    def dependency(path, expected):
        raw = Path(path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected == sensor.BASE_SHA256
        return raw
    with patch.object(helper, '_dependency', dependency):
        sensor.configure(candidate, source_profile(version), helper)
    observer = candidate.Observer({'session': 'a' * 32}, 'b' * 64)
    events = []
    observer.emit = lambda event, payload: events.append((event, payload))
    candidate._OBSERVER = observer
    return candidate, observer, events


def load(candidate, observer, path, name, raw, **variables):
    path.write_bytes(raw)
    candidate.SOURCE_SHA[name] = hashlib.sha256(raw).hexdigest()
    module = types.ModuleType(name)
    vars(module).update(variables)
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    candidate.CheckedLoader(name, loader, observer).exec_module(module)
    return module


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_rank_model_worker_wait_and_readiness_are_distinct_native_facts(tmp_path, version):
    candidate, observer, events = base(version)
    class Private:
        def __repr__(self): pytest.fail('private value inspected')
        def __str__(self): pytest.fail('private value inspected')
        def __getattribute__(self, name): pytest.fail('private value inspected')
    model = load(candidate, observer, tmp_path / 'model.py', MODEL_MODULE, MODEL)
    scheduler = load(candidate, observer, tmp_path / 'scheduler.py', sensor.SCHEDULER, SCHEDULER,
                     ModelRunner=model.ModelRunner, PRIVATE=Private())
    engine = load(candidate, observer, tmp_path / 'engine.py', sensor.ENGINE, ENGINE)
    tokenizer = load(candidate, observer, tmp_path / 'tokenizer.py', TOKEN_MODULE, TOKENIZER)
    owner, info = scheduler.run_scheduler_process(None, None, 0, 0, 0, None)
    assert type(owner) is scheduler.Scheduler and info['status'] == 'ready'
    assert owner.model_worker is owner.tp_worker
    returned = engine._wait_for_scheduler_ready([info], [])
    assert returned[0] is info
    manager = tokenizer.TokenizerManager()
    assert manager.is_ready() is False
    manager.ready = True
    assert manager.is_ready() is True
    rank, = [p for e, p in events if e == 'SG_INIT_PROCESS']
    assert rank['tp_rank'] == rank['pp_rank'] == rank['gpu_id'] == 0 and rank['dp_rank'] is None
    calls = [p for e, p in events if e == 'SG_INIT_CALL']
    assert all(p['source_verified'] for p in calls)
    worker = [p for p in calls if p['source_module'] in {sensor.SCHEDULER, MODEL_MODULE}]
    assert all(p['tp_rank'] == 0 and p['process_operation'] == rank['operation'] for p in worker)
    model_end, = [p for p in calls if p['point'] == 'ModelRunner.load_model' and p['phase'] == 'RETURN']
    assert model_end['state']['model_present'] is True and model_end['state']['startup_weight_load_pending'] is False
    assert model_end['parent_operation'] is not None and model_end['owner_hmac_sha256'] is not None
    waited, = [p for p in calls if p['point'] == 'engine._wait_for_scheduler_ready' and p['phase'] == 'RETURN']
    assert waited['state']['scheduler_ready_count'] == 1 and waited['tp_rank'] is None
    ready = [p for p in calls if p['point'] == 'TokenizerManager.is_ready' and p['phase'] == 'RETURN']
    assert [p['state']['readiness_result'] for p in ready] == [False, True]
    assert all(p['state']['actual_gpu_ready_verified'] is False and p['state']['actual_service_admission_verified'] is False for p in calls)
    assert not any('EXAMPLE-private' in repr(p) for e, p in events)
    assert sensor._CALL.get() is sensor._RANK.get() is None


@pytest.mark.parametrize('mode', ['source', 'code', 'missing-point'])
def test_source_code_or_method_mismatch_does_not_install_partial_wrappers(tmp_path, mode):
    candidate, observer, events = base('0.5.23')
    raw = SCHEDULER.replace(b'def get_init_info(', b'def other(') if mode == 'missing-point' else SCHEDULER
    path, name = tmp_path / 'scheduler.py', sensor.SCHEDULER
    path.write_bytes(raw)
    candidate.SOURCE_SHA[name] = '0' * 64 if mode == 'source' else hashlib.sha256(raw).hexdigest()
    module = types.ModuleType(name)
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    if mode == 'code':
        with patch.object(loader, 'get_code', return_value=compile(raw + b'\nCHANGED=True\n', str(path), 'exec')):
            candidate.CheckedLoader(name, loader, observer).exec_module(module)
    else:
        candidate.CheckedLoader(name, loader, observer).exec_module(module)
    rejected = [('MODULE', {'module': name, 'verified': False})]
    if mode == 'missing-point':
        rejected.insert(0, ('SG_INIT_INSTALL', {'module': name, 'installed': False}))
    assert events == rejected
    assert not hasattr(module.Scheduler.init_model_worker, '__wrapped__')
    assert not hasattr(module.run_scheduler_process, '__wrapped__')


def test_native_error_and_observer_error_preserve_the_same_exception():
    _, observer, events = base('0.5.23')
    error = RuntimeError('EXAMPLE-private-native-error')
    def failed(self): raise error
    wrapped = observer.wrap(MODEL_MODULE, 'ModelRunner.load_model', failed)
    for observation_failure in (False, True):
        if observation_failure:
            observer.emit = lambda *a, **k: (_ for _ in ()).throw(OSError('EXAMPLE-private-observer-error'))
        with pytest.raises(RuntimeError) as caught: wrapped(types.SimpleNamespace())
        assert caught.value is error
        assert sensor._CALL.get() is sensor._RANK.get() is None
    assert [p['phase'] for e, p in events if e == 'SG_INIT_CALL'] == ['CALL', 'RAISE']
    assert 'EXAMPLE-private' not in repr(events)


@pytest.mark.parametrize('result', [None, [], [object()], [{'status': object()}], [{'status': 'not-ready'}]])
def test_unsupported_ready_handshake_does_not_become_a_ready_count(result):
    assert sensor._ready_count(result) is None


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_startup_session_and_admission_key_remain_independent(version):
    assets, private, receipt = candidate_session(version)
    assert validate_session(json.loads(json.dumps(receipt))) == assets
    assert receipt['admission']['slot'] == 'lif07' and receipt['session'] != receipt['admission']['session']
    assert set(private) == {'request-identity-lif07-key.json'} and set(private).isdisjoint(assets)
    assert len(assets) == 7 and receipt['runtime_qualified'] is False
    assert receipt['worker_delay_integrated'] is False and receipt['whole_check_complete'] is False
    assert json.loads(private['request-identity-lif07-key.json'])['key_hex'] not in repr(receipt)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_model_runner_tag_bytes_and_observed_assignment_match_the_candidate_catalog(version):
    raw = (ROOT / 'tests/fixtures' / ('sglang-' + version) / 'model_runner.py').read_bytes()
    expected = source_profile(version)['sources']['sglang/srt/model_executor/model_runner.py']
    assert len(raw) == expected['size'] and hashlib.sha256(raw).hexdigest() == expected['sha256']
    owner, = [node for node in ast.parse(raw).body if isinstance(node, ast.ClassDef) and node.name == 'ModelRunner']
    method, = [node for node in owner.body if isinstance(node, ast.FunctionDef) and node.name == 'load_model']
    assert any(isinstance(node, ast.Assign) and any(isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name) and target.value.id == 'self' and target.attr == 'model'
        for target in node.targets) for node in ast.walk(method))
    # Validate source syntax/target presence only. Do not execute the module,
    # load weights or import torch/SGLang as part of source qualification.
    compile(raw, 'TAG-SOURCE-CANDIDATE-model-runner.py', 'exec', dont_inherit=True, optimize=0)
