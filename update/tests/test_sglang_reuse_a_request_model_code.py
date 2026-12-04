"""Actual normal Python code calls joined to EXAMPLE request/worker records."""
import asyncio
import json
from pathlib import Path
import sys
import time
import types

import pytest

from guard.adapters import sglang_model_selection_sensor as sensor
from guard.adapters.sglang_model_selection_control import analyze
from guard.adapters.sglang_model_selection_recording import parse_recording
from guard.models import canonical_json, sha256_hex
from tests.test_sglang_model_selection import fixture, recording
from tests.test_sglang_reuse_a_final_model_input import load
from tests.test_sglang_reuse_a_model_worker_binding import BATCH_SOURCE, WORKER_SOURCE


@pytest.mark.skipif(not hasattr(sensor.os, 'O_NOFOLLOW'), reason='protected source profile requires Linux')
@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('configured', [False, True])
def test_same_request_worker_uses_protected_model_code_only_when_bootstrap_supplies_verified_peer(tmp_path, monkeypatch, version, configured):
    from guard.adapters import sglang_input_path_sensor as input_sensor
    raw = Path(input_sensor.__file__).read_bytes()
    peer = types.ModuleType('_EXAMPLE_req05_shared_source_probe')
    peer.__file__ = str(tmp_path / 'guard_input_path_sensor.py')
    Path(peer.__file__).write_bytes(raw)
    exec(compile(raw, peer.__file__, 'exec', dont_inherit=True, optimize=0), vars(peer))
    original_configure = sensor.configure
    monkeypatch.setattr(sensor, 'ROOT', tmp_path)
    def configure(*args):
        return original_configure(*args, code_probe_module=peer if configured else None,
            expected_code_probe_sha256=sha256_hex(raw) if configured else None)
    monkeypatch.setattr(sensor, 'configure', configure)
    _, _, prepared, base, helper, observer, writer, modules = fixture(tmp_path, monkeypatch, version)
    stamps = [time.monotonic_ns() for _ in writer.events]
    original_write = writer.write
    def timed_write(event, payload):
        stamps.append(time.monotonic_ns())
        original_write(event, payload)
    writer.write = timed_write
    batch_module = load(tmp_path, monkeypatch, base, observer, sensor.BATCH, BATCH_SOURCE)
    worker_module = load(tmp_path, monkeypatch, base, observer, sensor.WORKER, WORKER_SOURCE)
    runner_module = load(tmp_path, monkeypatch, base, observer, sensor.RUNNER,
        b'class ModelRunner:\n def forward(self,forward_batch,**kwargs): return self.model.forward(forward_batch.input_ids,forward_batch)\n')
    runner_module.__file__ = str(tmp_path / 'sglang/srt/model_executor/model_runner.py')
    name = 'sglang.srt.models.normal_req05_example'
    path = tmp_path / 'sglang/srt/models/normal_req05_example.py'
    path.parent.mkdir(parents=True)
    model_source = b'class Model:\n def forward(self,input_ids,forward_batch=None): return input_ids\n'
    path.write_bytes(model_source)
    model_module = types.ModuleType(name)
    model_module.__file__ = str(path)
    exec(compile(model_source, str(path), 'exec', dont_inherit=True, optimize=0), vars(model_module))
    monkeypatch.setitem(sys.modules, name, model_module)
    native = 'EXAMPLE-owned-native-request'
    async def app(scope, receive, send):
        obj = modules[sensor.IO].GenerateReqInput()
        obj.rid, obj.is_single = native, True
        modules[sensor.TOKENIZER].TokenizerManager()._init_req_state(obj, types.SimpleNamespace(scope=scope))
        await send({'type': 'http.response.body', 'body': b'opaque', 'more_body': False})
    async def receive(): return {'type': 'http.request', 'body': b'opaque'}
    async def send(message): pass
    asyncio.run(helper.Middleware(app)({'type': 'http', 'method': 'POST', 'path': '/v1/completions',
        'headers': [(b'x-request-id', b'byul-req05-normal-owned')]}, receive, send))
    class Opaque:
        def __iter__(self): pytest.fail('token contents iterated')
        def __len__(self): pytest.fail('tensor shape/value queried')
        def __str__(self): pytest.fail('token contents converted')
    opaque = Opaque()
    runner = runner_module.ModelRunner()
    runner.model = model_module.Model()
    runner.model_config = types.SimpleNamespace(model_path='/models/EXAMPLE-owned')
    forward_batch = types.SimpleNamespace(input_ids=opaque)
    old_hook = sys.getprofile()
    assert worker_module.TpModelWorker(runner).forward_batch_generation(
        batch_module.ScheduleBatch([batch_module.Req(native)]), forward_batch) is opaque
    assert sys.getprofile() is old_hook
    wire = [json.loads(line) for line in recording(prepared, writer.events, writer.context).splitlines()]
    previous, lines = '0' * 64, []
    for row, stamp in zip(wire, [stamps[0] - 1, *stamps, stamps[-1] + 1], strict=True):
        row.update(monotonic_ns=stamp, previous_sha256=previous)
        line = canonical_json(row) + b'\n'
        lines.append(line)
        previous = sha256_hex(line)
    raw = b''.join(lines)
    _, summary = parse_recording(raw, prepared)
    summary['physical_process_binding_verified'] = True  # EXAMPLE only; no admission.
    assignment, = [c for c in summary['calls'] if c['source_module'] == sensor.TOKENIZER]
    record = {'name': f"pid-{writer.context['pid']}-{writer.context['start_ticks']}.jsonl",
        'sha256': sha256_hex(raw), 'bytes': len(raw), 'summary': summary}
    trial = {'phase': 'before', 'rid_hmac_sha256': assignment['asgi_request_hmac_sha256'], 'attempted': True}
    result = analyze({'projection': {'recordings': [record]}}, [trial])
    candidate, = result['trials'][0]['request_bound_configured_worker_candidates']
    calls = candidate['selected_python_source_candidates']
    assert len(calls) == int(configured)
    if configured:
        code, = calls
        assert code['source_sha256'] == sha256_hex(model_source)
        assert code['module'] == name and code['class_name'] == 'Model'
        assert code['entered_ns'] <= code['return_event_ns']
        assert candidate['runner_source_reference']['recording_sha256'] == sha256_hex(raw)
        assert code['approved_model_revision_verified'] is code['device_execution_verified'] is False
    assert candidate['gateway_subject_policy_binding_verified'] is candidate['loaded_model_revision_verified'] is False
    assert result['final_model_identity_verified'] is result['whole_check_complete'] is False
