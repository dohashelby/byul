"""EXAMPLE normal request joins to existing verified B weak live references."""
import asyncio
import json
import os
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
@pytest.mark.parametrize('existing_references', [False, True])
def test_normal_worker_reads_existing_verified_supply_model_reference_without_creating_one(
        tmp_path, monkeypatch, version, existing_references):
    from guard.adapters import sglang_input_path_sensor as inputs
    from guard.adapters import sglang_supply_sensor as supply
    source = Path(os.environ.get('BYUL_A_SUPPLY_SENSOR_SOURCE', supply.__file__)).read_bytes()
    if b'def sglang_reuse_b_config_reference(' not in source:
        pytest.skip('requires current reviewed B source; set explicit owned offline source snapshot')
    catalog_path = Path(os.environ.get('BYUL_A_SUPPLY_CATALOG_SOURCE',
        str(Path(supply.__file__).parent / 'assets/sglang_supply_sources.json')))
    catalog_raw = catalog_path.read_bytes()
    producer = types.ModuleType('_EXAMPLE_existing_B_source')
    producer.__file__ = str(tmp_path / 'guard_supply_sensor.py')
    Path(producer.__file__).write_bytes(source)
    exec(compile(source, producer.__file__, 'exec', dont_inherit=True, optimize=0), vars(producer))
    assert sha256_hex(catalog_raw) == producer.CATALOG_SHA256
    producer.ROOT = tmp_path
    peer = types.ModuleType('_EXAMPLE_existing_A_profile')
    peer.__file__ = str(tmp_path / 'guard_input_path_sensor.py')
    input_raw = Path(inputs.__file__).read_bytes()
    Path(peer.__file__).write_bytes(input_raw)
    exec(compile(input_raw, peer.__file__, 'exec', dont_inherit=True, optimize=0), vars(peer))
    original = sensor.configure
    def configure(*args):
        return original(*args, code_probe_module=peer, expected_code_probe_sha256=sha256_hex(input_raw))
    monkeypatch.setattr(sensor, 'configure', configure)
    monkeypatch.setattr(sensor, 'ROOT', tmp_path)
    assets, _, prepared, base, helper, observer, writer, modules = fixture(tmp_path, monkeypatch, version)
    producer_base = types.ModuleType('_EXAMPLE_independent_B_base')
    producer_base.__file__ = str(tmp_path / 'EXAMPLE-B-base.py')
    exec(compile(assets['guard_lifecycle_base.py'], producer_base.__file__, 'exec'), vars(producer_base))
    session = 'd' * 32
    private = canonical_json({'schema':'guard-lifecycle-request-key/1', 'session':session, 'key_hex':'21' * 32})
    release, = [item for item in json.loads(catalog_raw)['releases'] if item['version'] == version]
    producer.configure(producer_base, release, private, helper, 'supconsumption')
    producer._BASE = producer_base
    producer_base._OBSERVER = b_observer = producer_base.Observer({'session': session}, '9' * 64)
    assert base.Observer.sglang_reuse_a_bind_supply_reference_source(producer,
        expected_sha256=sha256_hex(source), session=session) is True
    assert base.Observer.sglang_reuse_a_bind_supply_reference_source(producer,
        expected_sha256=sha256_hex(source), session=session) is False
    stamps = [time.monotonic_ns() for _ in writer.events]
    write = writer.write
    def timed_write(event, payload):
        stamps.append(time.monotonic_ns())
        write(event, payload)
    writer.write = timed_write
    batch = load(tmp_path, monkeypatch, base, observer, sensor.BATCH, BATCH_SOURCE)
    worker = load(tmp_path, monkeypatch, base, observer, sensor.WORKER, WORKER_SOURCE)
    runner_module = load(tmp_path, monkeypatch, base, observer, sensor.RUNNER,
        b'class ModelRunner:\n def forward(self,forward_batch,**kwargs): return self.model.forward(forward_batch.input_ids,forward_batch)\n')
    runner_module.__file__ = str(tmp_path / 'sglang/srt/model_executor/model_runner.py')
    name = 'sglang.srt.models.normal_live_reference_example'
    path = tmp_path / 'sglang/srt/models/normal_live_reference_example.py'
    path.parent.mkdir(parents=True)
    model_source = b'class Model:\n def forward(self,input_ids,forward_batch=None): return input_ids\n'
    path.write_bytes(model_source)
    model_module = types.ModuleType(name)
    model_module.__file__ = str(path)
    exec(compile(model_source, str(path), 'exec', dont_inherit=True, optimize=0), vars(model_module))
    monkeypatch.setitem(sys.modules, name, model_module)
    native = 'EXAMPLE-normal-owned-request'
    async def app(scope, receive, send):
        obj = modules[sensor.IO].GenerateReqInput()
        obj.rid, obj.is_single = native, True
        modules[sensor.TOKENIZER].TokenizerManager()._init_req_state(obj, types.SimpleNamespace(scope=scope))
        await send({'type':'http.response.body','body':b'opaque','more_body':False})
    async def receive(): return {'type':'http.request','body':b'opaque'}
    async def send(message): pass
    asyncio.run(helper.Middleware(app)({'type':'http','method':'POST','path':'/v1/completions',
        'headers':[(b'x-request-id',b'byul-req05-normal-live-reference')]}, receive, send))
    class Opaque:
        def __iter__(self): pytest.fail('token values inspected')
        def __len__(self): pytest.fail('tensor values/shape inspected')
    class Config: pass
    runner = runner_module.ModelRunner()
    runner.model, runner.model_config = model_module.Model(), Config()
    runner.model_config.model_path = '/models/EXAMPLE'
    expected = None
    if existing_references:
        expected = b_observer.sglang_reuse_b_config_reference(runner.model, create=True)
        b_observer.sglang_reuse_b_config_reference(runner.model_config, create=True)
    before = dict(b_observer._config_refs)
    opaque = Opaque()
    assert worker.TpModelWorker(runner).forward_batch_generation(
        batch.ScheduleBatch([batch.Req(native)]), types.SimpleNamespace(input_ids=opaque)) is opaque
    assert b_observer._config_refs == before
    rows = [json.loads(line) for line in recording(prepared, writer.events, writer.context).splitlines()]
    previous, lines = '0' * 64, []
    for row, stamp in zip(rows, [stamps[0] - 1, *stamps, stamps[-1] + 1], strict=True):
        row.update(monotonic_ns=stamp, previous_sha256=previous)
        line = canonical_json(row) + b'\n'
        lines.append(line)
        previous = sha256_hex(line)
    raw = b''.join(lines)
    _, summary = parse_recording(raw, prepared)
    summary['physical_process_binding_verified'] = True  # EXAMPLE; no admission.
    assignment, = [call for call in summary['calls'] if call['source_module'] == sensor.TOKENIZER]
    item = {'name':f"pid-{writer.context['pid']}-{writer.context['start_ticks']}.jsonl",
        'sha256':sha256_hex(raw),'bytes':len(raw),'summary':summary}
    result = analyze({'projection':{'recordings':[item]}},
        [{'phase':'before','rid_hmac_sha256':assignment['asgi_request_hmac_sha256'],'attempted':True}])
    candidate, = result['trials'][0]['request_bound_configured_worker_candidates']
    refs = candidate['existing_supply_model_reference_candidates']
    assert len(refs) == int(existing_references)
    if existing_references:
        bound, = refs
        assert bound['producer_session'] == session and bound['model_reference'] == expected
        assert bound['producer_asset_sha256'] == sha256_hex(source)
        assert bound['model_object_hmac_sha256'] == candidate['selected_python_source_candidates'][0]['model_object_hmac_sha256']
        assert bound['same_existing_live_model_reference_observed'] is bound['config_reference_stable_observed'] is True
        assert bound['supply_sealed_recording_join_verified'] is bound['approved_weight_revision_verified'] is False
        assert bound['device_execution_verified'] is False
    else:
        assert candidate['supply_model_reference_gap'] == 'existing_model_reference_or_selected_code_unobserved_or_changed'
    assert result['final_model_identity_verified'] is result['whole_check_complete'] is False
