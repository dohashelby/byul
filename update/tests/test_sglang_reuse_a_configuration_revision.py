"""Normal EXAMPLE config candidates and read-only R45 original regression."""
import asyncio
import json
import os
from pathlib import Path
import sys
import time
import types

import pytest

from guard.adapters import sglang_model_selection_sensor as sensor
from guard.adapters.sglang_model_selection_control import analyze, sglang_reuse_a_analyze_model_supply_artifacts
from guard.adapters.sglang_model_selection_recording import parse_recording
from guard.models import canonical_json, sha256_hex
from tests.test_sglang_model_selection import fixture, recording
from tests.test_sglang_reuse_a_final_model_input import load
from tests.test_sglang_reuse_a_model_worker_binding import BATCH_SOURCE, WORKER_SOURCE

COMMIT = '66285546d2b821cf421d4f5eb2576359d3770cd3'


def test_revision_metadata_keeps_absent_none_empty_and_opaque_values_distinct():
    key = b'x' * 32
    identity = sensor.sglang_reuse_a_revision_identity
    assert identity(key, None, present=False)['kind'] == 'absent'
    assert identity(key, None, present=True)['kind'] == 'none'
    assert identity(key, '', present=True)['kind'] == 'empty'
    alias = 'EXAMPLE-private-revision-alias'
    opaque = identity(key, alias, present=True)
    assert opaque['kind'] == 'opaque' and opaque['git_commit'] is None
    assert alias not in json.dumps(opaque)
    class Opaque:
        def __str__(self): pytest.fail('opaque config converted')
        def __repr__(self): pytest.fail('opaque config represented')
    assert identity(key, Opaque(), present=True)['kind'] == 'unknown'


@pytest.mark.skipif(not hasattr(os, 'O_NOFOLLOW'), reason='protected source requires Linux')
@pytest.mark.parametrize('version', ['0.5.22','0.5.23'])
@pytest.mark.parametrize('kind', ['git','none'])
def test_request_configuration_revision_is_readonly_metadata_not_weight_approval(tmp_path, monkeypatch, version, kind):
    from guard.adapters import sglang_input_path_sensor as inputs
    configured = os.environ.get('BYUL_A_SUPPLY_SENSOR_SOURCE')
    catalog_path = os.environ.get('BYUL_A_SUPPLY_CATALOG_SOURCE')
    if not configured or not catalog_path:
        pytest.skip('requires explicit reviewed B source/catalog snapshots')
    source, catalog_raw = Path(configured).read_bytes(), Path(catalog_path).read_bytes()
    producer = types.ModuleType('_EXAMPLE_B_revision_reference')
    producer.__file__ = str(tmp_path/'guard_supply_sensor.py')
    Path(producer.__file__).write_bytes(source)
    exec(compile(source, producer.__file__, 'exec', dont_inherit=True, optimize=0), vars(producer))
    assert sha256_hex(catalog_raw) == producer.CATALOG_SHA256
    producer.ROOT = tmp_path
    peer = types.ModuleType('_EXAMPLE_revision_input_probe')
    peer.__file__ = str(tmp_path/'guard_input_path_sensor.py')
    input_raw = Path(inputs.__file__).read_bytes()
    Path(peer.__file__).write_bytes(input_raw)
    exec(compile(input_raw, peer.__file__, 'exec', dont_inherit=True, optimize=0), vars(peer))
    original = sensor.configure
    monkeypatch.setattr(sensor, 'configure', lambda *args: original(*args,
        code_probe_module=peer, expected_code_probe_sha256=sha256_hex(input_raw)))
    monkeypatch.setattr(sensor, 'ROOT', tmp_path)
    assets, _, prepared, base, helper, observer, writer, modules = fixture(tmp_path, monkeypatch, version)
    other = types.ModuleType('_EXAMPLE_B_base_revision')
    other.__file__ = str(tmp_path/'EXAMPLE-B-base.py')
    exec(compile(assets['guard_lifecycle_base.py'], other.__file__, 'exec'), vars(other))
    session = 'd' * 32
    private = canonical_json({'schema':'guard-lifecycle-request-key/1','session':session,'key_hex':'21' * 32})
    release, = [r for r in json.loads(catalog_raw)['releases'] if r['version'] == version]
    producer.configure(other, release, private, helper, 'supconsumption')
    producer._BASE = other
    other._OBSERVER = b_observer = other.Observer({'session':session}, '9' * 64)
    assert base.Observer.sglang_reuse_a_bind_supply_reference_source(producer,
        expected_sha256=sha256_hex(source), session=session) is True
    stamps = [time.monotonic_ns() for _ in writer.events]
    write = writer.write
    def timed(event, payload):
        stamps.append(time.monotonic_ns()); write(event, payload)
    writer.write = timed
    batch = load(tmp_path, monkeypatch, base, observer, sensor.BATCH, BATCH_SOURCE)
    worker = load(tmp_path, monkeypatch, base, observer, sensor.WORKER, WORKER_SOURCE)
    runner_module = load(tmp_path, monkeypatch, base, observer, sensor.RUNNER,
        b'class ModelRunner:\n def forward(self,forward_batch,**kwargs): return self.model.forward(forward_batch.input_ids,forward_batch)\n')
    runner_module.__file__ = str(tmp_path/'sglang/srt/model_executor/model_runner.py')
    path = tmp_path/'sglang/srt/models/config_revision_example.py'
    path.parent.mkdir(parents=True)
    raw = b'class Model:\n def forward(self,input_ids,forward_batch=None): return input_ids\n'
    path.write_bytes(raw)
    name = 'sglang.srt.models.config_revision_example'
    model_module = types.ModuleType(name); model_module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(model_module))
    monkeypatch.setitem(sys.modules, name, model_module)
    native = 'EXAMPLE-configuration-owned-request'
    async def app(scope, receive, send):
        obj = modules[sensor.IO].GenerateReqInput(); obj.rid, obj.is_single = native, True
        modules[sensor.TOKENIZER].TokenizerManager()._init_req_state(obj, types.SimpleNamespace(scope=scope))
        await send({'type':'http.response.body','body':b'opaque','more_body':False})
    async def receive(): return {'type':'http.request','body':b'opaque'}
    async def send(message): pass
    asyncio.run(helper.Middleware(app)({'type':'http','method':'POST','path':'/v1/completions',
        'headers':[(b'x-request-id',b'byul-req05-configuration-revision')]}, receive, send))
    class Config: pass
    class HF: pass
    class Opaque:
        def __iter__(self): pytest.fail('token contents read')
        def __len__(self): pytest.fail('tensor contents read')
    config, hf = Config(), HF()
    config.model_path, config.revision, config.hf_config = '/models/EXAMPLE', COMMIT if kind == 'git' else None, hf
    if kind == 'git': hf._commit_hash = COMMIT
    runner = runner_module.ModelRunner(); runner.model, runner.model_config = model_module.Model(), config
    for value in (runner.model, config, hf): b_observer.sglang_reuse_b_config_reference(value, create=True)
    registry_before = dict(b_observer._config_refs)
    serial_before = b_observer._config_serial
    token = Opaque()
    assert worker.TpModelWorker(runner).forward_batch_generation(batch.ScheduleBatch([batch.Req(native)]),
        types.SimpleNamespace(input_ids=token)) is token
    assert b_observer._config_refs == registry_before and b_observer._config_serial == serial_before
    rows = [json.loads(line) for line in recording(prepared, writer.events, writer.context).splitlines()]
    lines, previous = [], '0' * 64
    for row, stamp in zip(rows, [stamps[0]-1,*stamps,stamps[-1]+1], strict=True):
        row.update(monotonic_ns=stamp, previous_sha256=previous)
        line = canonical_json(row)+b'\n';lines.append(line);previous=sha256_hex(line)
    wire = b''.join(lines)
    _, summary = parse_recording(wire, prepared)
    summary['physical_process_binding_verified'] = True  # Owned EXAMPLE only, no admission.
    assignment, = [c for c in summary['calls'] if c['source_module'] == sensor.TOKENIZER]
    record = {'name':f"pid-{writer.context['pid']}-{writer.context['start_ticks']}.jsonl",
        'sha256':sha256_hex(wire),'bytes':len(wire),'summary':summary}
    result = analyze({'projection':{'recordings':[record]}},
        [{'phase':'before','rid_hmac_sha256':assignment['asgi_request_hmac_sha256'],'attempted':True}])
    candidate, = result['trials'][0]['request_bound_configured_worker_candidates']
    live, = candidate['existing_supply_model_reference_candidates']
    revision = live['configuration_revision_candidate']
    assert revision['python_call_enclosed_by_config_snapshots'] is True
    assert revision['same_hf_config_reference_observed'] is True
    if kind == 'git':
        assert revision['after']['model_config_revision']['git_commit'] == COMMIT
        assert revision['after']['hf_config_commit']['git_commit'] == COMMIT
        assert revision['configured_revision_stable'] is revision['hf_config_commit_stable'] is True
        assert revision['configured_and_hf_commit_metadata_agree'] is True
    else:
        assert revision['after']['model_config_revision']['kind'] == 'none'
        assert revision['after']['hf_config_commit']['kind'] == 'absent'
        assert revision['configured_revision_stable'] is revision['hf_config_commit_stable'] is None
        assert revision['configured_and_hf_commit_metadata_agree'] is None
    assert revision['approved_revision_binding_verified'] is revision['actual_weight_revision_verified'] is False
    assert revision['device_execution_verified'] is result['whole_check_complete'] is False


@pytest.mark.parametrize('side,version', [('baseline','0.5.22'),('candidate','0.5.23')])
def test_real_r45_body_receipts_survive_without_inventing_revision_metadata(side, version):
    configured = os.environ.get('BYUL_A_R45_INPUT_ROOT')
    if not configured: pytest.skip('requires preserved exact R45 originals; no replacement')
    root = Path(configured)/side/'restored-evidence'
    model, supply = (root/'REQ-05/model-selection-candidate.json').read_bytes(), (root/'SUP-05/supply_input_snapshot.json').read_bytes()
    result = sglang_reuse_a_analyze_model_supply_artifacts(model,supply,version=version,
        model_sha256=sha256_hex(model),supply_sha256=sha256_hex(supply),
        supply_sensor_sha256='e537d15dee7c021eeec0ad1470b43b1e5c69ea343c4c775a8a9270f319106579',
        source_manifest_sha256='6656c4e082e126b4c90596e443c98e21d1277df329546d1f7e5ec25066afcf2a',cycle_id='R45')
    summary = result['cross_collector_model_correspondence']
    assert summary['metadata_match_count'] == summary['python_load_body_boundary_match_count'] == 2
    assert summary['python_load_body_runtime_support_receipt_count'] == summary['python_load_body_runtime_supported_count'] == 2
    assert all('configuration_revision_correspondence' not in m for m in summary['matches'])
    assert summary['actual_weight_bytes_consumed_verified'] is summary['approved_model_revision_verified'] is False
    assert summary['device_execution_verified'] is summary['principal_policy_binding_verified'] is False
    assert result['whole_check_complete'] is False
