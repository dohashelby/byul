"""Normal request Python input/code boundaries; no engine, tokens or device proof."""
import sys
import types

import pytest

from guard.adapters import sglang_input_path_sensor as sensor
from guard.adapters.sglang_input_path_recording import _selected_code
from guard.adapters.sglang_input_field_control import _selected_python_forward_bindings
from tests.test_sglang_input_path import fixture
from tests.test_sglang_reuse_a_final_model_input import load
from tests.test_sglang_reuse_a_selected_provenance import sample


@pytest.mark.skipif(not hasattr(sensor.os, 'O_NOFOLLOW'), reason='protected normal source read needs Linux')
@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', ['req08', 'sup08'])
def test_normal_worker_calls_existing_model_with_opaque_input_and_restores_profile(tmp_path, monkeypatch, version, slot):
    _, _, _, base, _, observer, writer, modules = fixture(tmp_path, monkeypatch, version, slot)
    load(tmp_path, monkeypatch, base, observer, sensor.FORWARD_BATCH, b'class ForwardBatch: pass\n')
    runner = load(tmp_path, monkeypatch, base, observer, sensor.MODEL_RUNNER,
        b'class ModelRunner:\n def forward(self,forward_batch): return self.model.forward(forward_batch.input_ids, forward_batch)\n')
    runner.__file__ = str(tmp_path / 'sglang/srt/model_executor/model_runner.py')
    name = 'sglang.srt.models.normal_example'
    path = tmp_path / 'sglang/srt/models/normal_example.py'
    path.parent.mkdir(parents=True)
    raw = b'class Model:\n def forward(self,input_ids,forward_batch=None): return input_ids\n'
    path.write_bytes(raw)
    model_module = types.ModuleType(name)
    model_module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(model_module))
    monkeypatch.setitem(sys.modules, name, model_module)
    worker = load(tmp_path, monkeypatch, base, observer, sensor.TP_WORKER,
        b'from sglang.srt.model_executor.forward_batch_info import ForwardBatch\n'
        b'class TpModelWorker:\n def forward_batch_generation(self,batch):\n'
        b'  value=ForwardBatch();value.input_ids=self.opaque;value.positions=self.opaque\n'
        b'  return self.runner.forward(value)\n').TpModelWorker()
    class Opaque:
        def __iter__(self): pytest.fail('token value iteration')
        def __len__(self): pytest.fail('token shape/value query')
        def __str__(self): pytest.fail('token conversion')
    worker.opaque = Opaque()
    worker.runner = runner.ModelRunner()
    worker.runner.model = model_module.Model()
    descriptor = model_module.Model.forward
    req = modules[sensor.SCHEDULE_BATCH].Req('byul-' + slot + '-' + 'a' * 32 + '-0-before', None, [])
    old_hook = sys.getprofile()
    assert worker.forward_batch_generation(modules[sensor.SCHEDULE_BATCH].ScheduleBatch([req])) is worker.opaque
    assert sys.getprofile() is old_hook and model_module.Model.forward is descriptor
    event, = [p for e, p in writer.events if e == 'SG_INPUT_CALL' and p['point'] == sensor.MODEL_FORWARD and p['phase'] == 'RETURN']
    code = event['state']['selected_model_code']
    assert _selected_code(code) and code['status'] == 'python_forward_observed'
    call, = code['python_calls']
    assert call['input_object_hmac_sha256'] == event['state']['final_model_input']['input_object_hmac_sha256']
    assert code['actual_gpu_execution_verified'] is code['approved_revision_binding_verified'] is False
    assert event['token_values_observed'] is event['actual_worker_consumption_verified'] is False


def test_distinct_normal_model_arguments_keep_source_reference_and_do_not_claim_consumption():
    row = sample()
    row['source_reference'] = {'recording_name': 'EXAMPLE.jsonl', 'recording_sha256': 'f' * 64, 'recording_bytes': 100, 'call_seq': 2, 'return_seq': 3}
    row['candidate_process_context'] = {'pid': 4}
    row['state']['selected_model_code']['python_calls'][0]['input_object_hmac_sha256'] = 'e' * 64
    result = _selected_python_forward_bindings(row)
    candidate, = result['candidates']
    assert candidate['runner_source_reference'] == row['source_reference']
    assert candidate['process_context'] == row['candidate_process_context']
    assert candidate['same_input_object_at_runner_boundaries'] is False
    assert 'selected_python_input_identity_differs_from_runner_boundaries' in result['gaps']
    assert candidate['device_execution_verified'] is candidate['approved_revision_binding_verified'] is result['token_values_equal_verified'] is False
