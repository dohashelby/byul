"""Normal opaque batch replacement, with real Python profiling; EXAMPLE only."""
from copy import deepcopy
import json
import sys
import time
import types

import pytest

from guard.adapters import sglang_input_path_sensor as sensor
from guard.adapters.sglang_input_path_recording import parse_recording
from guard.adapters.sglang_input_field_control import _eager_load_candidates, _selected_python_forward_bindings
from guard.adapters.sglang_input_path_sources import release
from guard.models import canonical_json, sha256_hex
from tests.test_sglang_input_path import fixture, recording
from tests.test_sglang_reuse_a_final_model_input import load


@pytest.mark.skipif(not hasattr(sensor.os, 'O_NOFOLLOW'), reason='protected source probe requires Linux')
@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', ['req08', 'sup08'])
def test_normal_eager_replacement_joins_profiled_model_without_reading_opaque_inputs(tmp_path, monkeypatch, version, slot):
    _, _, prepared, base, _, observer, writer, modules = fixture(tmp_path, monkeypatch, version, slot)
    times = [time.monotonic_ns() for _ in writer.events]
    original_write = writer.write
    def timed_write(event, payload):
        times.append(time.monotonic_ns())
        original_write(event, payload)
    writer.write = timed_write
    load(tmp_path, monkeypatch, base, observer, sensor.FORWARD_BATCH, b'class ForwardBatch: pass\n')
    runner_module = load(tmp_path, monkeypatch, base, observer, sensor.MODEL_RUNNER,
        b'class ModelRunner:\n def forward(self,forward_batch): return self.eager.execute(forward_batch)\n')
    runner_module.__file__ = str(tmp_path / 'sglang/srt/model_executor/model_runner.py')
    name = 'sglang.srt.models.normal_eager_example'
    path = tmp_path / 'sglang/srt/models/normal_eager_example.py'
    path.parent.mkdir(parents=True)
    source = b'class Model:\n def forward(self,input_ids,forward_batch=None): return input_ids\n'
    path.write_bytes(source)
    model_module = types.ModuleType(name)
    model_module.__file__ = str(path)
    exec(compile(source, str(path), 'exec', dont_inherit=True, optimize=0), vars(model_module))
    monkeypatch.setitem(sys.modules, name, model_module)
    eager_module = load(tmp_path, monkeypatch, base, observer, sensor.EAGER_RUNNER,
        b'from sglang.srt.model_executor.forward_batch_info import ForwardBatch\n'
        b'class EagerRunner:\n'
        b' def load_batch(self,forward_batch,pp_proxy_tensors=None,**kwargs):\n'
        b'  batch=ForwardBatch();batch.input_ids=self.static_input;batch.positions=self.static_input\n'
        b'  return batch\n'
        b' def execute(self,forward_batch):\n'
        b'  batch=self.load_batch(forward_batch)\n'
        b'  return self.model.forward(batch.input_ids,batch)\n')
    worker = load(tmp_path, monkeypatch, base, observer, sensor.TP_WORKER,
        b'from sglang.srt.model_executor.forward_batch_info import ForwardBatch\n'
        b'class TpModelWorker:\n def forward_batch_generation(self,batch):\n'
        b'  value=ForwardBatch();value.input_ids=self.outer_input;value.positions=self.outer_input\n'
        b'  return self.runner.forward(value)\n').TpModelWorker()
    class Opaque:
        def __iter__(self): pytest.fail('observer iterated token contents')
        def __len__(self): pytest.fail('observer queried tensor shape/value')
        def __str__(self): pytest.fail('observer converted token contents')
    worker.outer_input = Opaque()
    inner_input = Opaque()
    worker.runner = runner_module.ModelRunner()
    worker.runner.model = model_module.Model()
    worker.runner.eager = eager_module.EagerRunner()
    worker.runner.eager.model = worker.runner.model
    worker.runner.eager.static_input = inner_input
    req = modules[sensor.SCHEDULE_BATCH].Req('byul-' + slot + '-' + 'a' * 32 + '-0-before', None, [])
    old_profile = sys.getprofile()
    assert worker.forward_batch_generation(modules[sensor.SCHEDULE_BATCH].ScheduleBatch([req])) is inner_input
    assert sys.getprofile() is old_profile

    # Reuse the existing EXAMPLE wire helper, retaining observed event times so
    # the actual Python profile call must fit its enclosing runner interval.
    # Fixture source pins remain EXAMPLE declarations, never installed evidence.
    wire = [json.loads(line) for line in recording(prepared, writer.events, writer.context).splitlines()]
    stamps = [times[0] - 1, *times, times[-1] + 1]
    previous, raw = '0' * 64, []
    for row, stamp in zip(wire, stamps, strict=True):
        row.update(monotonic_ns=stamp, previous_sha256=previous)
        line = canonical_json(row) + b'\n'
        raw.append(line)
        previous = sha256_hex(line)
    raw = b''.join(raw)
    _, summary = parse_recording(raw, prepared)
    calls = [{**row, 'candidate_process_context': summary['context'],
        'source_reference': {'recording_name': 'EXAMPLE.jsonl', 'recording_sha256': sha256_hex(raw),
            'recording_bytes': len(raw), 'call_seq': row['call_seq'], 'return_seq': row['return_seq']}}
        for row in summary['calls']]
    model, = [row for row in calls if row['point'] == sensor.MODEL_FORWARD]
    eager, = [row for row in calls if row['point'] == sensor.EAGER_LOAD]
    assert eager['source_pair_verified'] and eager['parent_encloses_call']
    assert eager['parent_operation'] == model['operation']
    assert eager['state_before']['final_model_input']['boundary'] == 'eager_load_argument'
    assert eager['state']['final_model_input']['boundary'] == 'eager_load_return'
    assert eager['state_before']['object_hmac_sha256'] != eager['state']['object_hmac_sha256']
    transfers = _eager_load_candidates(model, calls)
    transfer, = transfers
    assert transfer['load_function_return_observed'] and transfer['source_reference']['call_seq'] == eager['call_seq']
    binding, = _selected_python_forward_bindings(model, transfers)['candidates']
    assert binding['same_input_object_at_runner_boundaries'] is binding['same_forward_batch_at_runner_boundaries'] is False
    assert binding['unique_eager_return_arguments_observed'] is True
    assert binding['eager_load_to_python_candidates'] == transfers
    assert transfer['buffer_contents_equal_verified'] is transfer['actual_copy_completion_verified'] is transfer['device_execution_verified'] is False
    assert binding['device_execution_verified'] is binding['approved_revision_binding_verified'] is False
    pin = release(version)['sources'][sensor.EAGER_RUNNER.replace('.', '/') + '.py']
    assert pin['size'] > 0 and len(pin['sha256']) == 64


def test_historical_python_boundary_without_load_record_does_not_invent_transfer():
    from tests.test_sglang_reuse_a_selected_provenance import sample
    row = sample()
    original = deepcopy(row)
    binding, = _selected_python_forward_bindings(row)['candidates']
    assert binding['eager_load_to_python_candidates'] == []
    assert binding['unique_eager_return_arguments_observed'] is False
    assert row == original
