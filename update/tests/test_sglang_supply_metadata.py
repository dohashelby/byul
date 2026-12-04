"""EXAMPLE native callbacks/closed collection; no engine or GPU execution."""
import base64
from copy import deepcopy
import hashlib
import importlib.machinery
import json
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_supply_sensor as sensor
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.sglang_supply_preparation import release
from guard.adapters.sglang_supply_recording import canonical, parse_recording
from guard.adapters.sglang_supply_collection import contract, SCHEMA
from guard.adapters.sglang_combined_preparation import candidate_session, validate_session
from guard.executors.registry import build_executor
from guard.models import canonical_json, sha256_hex, load_pack, ExecStatus
from tests.test_sglang_initialization_sensor import load
from tests.test_sglang_log_integrity_collection import setup as log_setup
from tests.test_sglang_request_identity_collection import packet as identity_packet
from tests.test_sglang_installed_sources import inventory

ROOT = Path(__file__).resolve().parents[1]
PACK = load_pack(ROOT/'packs/PACK-BASELINE')


def observer(version, slot):
    p = ROOT/'src/guard/adapters/vllm_lifecycle_sensor.py'
    base = types.ModuleType('_EXAMPLE_supply_base'); base.__file__ = str(p)
    exec(compile(p.read_bytes(), str(p), 'exec', dont_inherit=True, optimize=0), vars(base))
    private = canonical_json({'schema': 'guard-lifecycle-request-key/1', 'session': 'a'*32, 'key_hex': 'b'*64})
    sensor.configure(base, release(version), private, helper, slot)
    obs = base.Observer({'session': 'a'*32}, 'c'*64); events = []
    obs.emit = lambda event, payload: events.append((event, payload))
    return base, obs, events


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_cache_callback_preserves_result_exception_and_context_without_reading_payloads(tmp_path, version):
    base, obs, events = observer(version, 'sup07')
    raw = b'def find_prebuilt(*, scope, module_name): return RESULT\ndef commit_build(**kwargs): raise ERROR\n'
    result, error = object(), RuntimeError('EXAMPLE-not-to-be-recorded')
    mod = load(base, obs, tmp_path/'cache.py', sensor.CACHE, raw, RESULT=result, ERROR=error)
    assert mod.find_prebuilt(scope=object(), module_name='EXAMPLE') is result
    with pytest.raises(RuntimeError) as raised: mod.commit_build(spec=object())
    assert raised.value is error and sensor._CALL.get() is None
    records = [p for e, p in events if e == 'SG_SUPPLY_CALL']
    assert [r['phase'] for r in records] == ['CALL','RETURN','CALL','RAISE']
    assert all(r['gpu_completion_verified'] is False and r['whole_scope_complete'] is False for r in records)
    assert 'EXAMPLE-not-to-be-recorded' not in json.dumps(events)


@pytest.mark.parametrize('module_alias', [False, True])
def test_reader_constructor_returns_same_native_object_and_does_not_wrap_tensors(tmp_path, monkeypatch, module_alias):
    base, obs, events = observer('0.5.23', 'sup12')
    results = []
    class NativeReader:
        def __init__(self, path, **kwargs): results.append(self)
    dependency = types.ModuleType('safetensors'); dependency.safe_open = NativeReader
    monkeypatch.setitem(sys.modules, 'safetensors', dependency)
    raw = (b'import safetensors\ndef read(path): return safetensors.safe_open(path, framework="pt")\n'
           if module_alias else b'from safetensors import safe_open\ndef read(path): return safe_open(path, framework="pt")\n')
    mod = load(base, obs, tmp_path/'weight_utils.py', sensor.WEIGHTS, raw)
    result = mod.read('/models/EXAMPLE-PRIVATE.safetensors')
    assert result is results[0]
    assert dependency.safe_open is NativeReader
    if module_alias:
        assert mod.safetensors.safe_open('/models/EXAMPLE-EXTERNAL.safetensors') is results[1]
    assert 'EXAMPLE-PRIVATE' not in json.dumps(events)
    records = [p for e, p in events if e == 'SG_SUPPLY_CALL']
    assert [record['phase'] for record in records] == ['CALL', 'RETURN']
    assert records[-1]['expected_reader_type'] is True
    assert records[-1]['input_path_hmac_sha256'] == records[0]['input_path_hmac_sha256']
    assert sensor._CALL.get() is None


def recording(prepared, slot, context, *, calls_observed=True, module_observed=True):
    selected = prepared['supply'][slot]; row = release(prepared['version']); settings, key = sensor.paths(slot)
    module = sensor.LOADER if slot == 'sup07' else sensor.WEIGHTS
    point = 'loader._load' if slot == 'sup07' else 'weight_utils.safe_open'
    header = {'schema': sensor.SCHEMA, 'profile': sensor.PROFILE, 'commit': row['source_commit'],
        'session': selected['session'], 'settings_sha256': selected['assets'][settings]['sha256'],
        'sensor_sha256': selected['assets']['guard_supply_sensor.py']['sha256'], 'context': context,
        'producer_authenticated': False, 'supply_slot': slot,
        'key_sha256': selected['private_files'][key]['sha256'], 'catalog_sha256': sensor.CATALOG_SHA256}
    call = {'point': point, 'source_module': module, 'operation': 1, 'parent_operation': None,
        'source_verified': True, 'input_path_hmac_sha256': 'b'*64, 'supply_slot': slot,
        'reader_constructor': slot == 'sup12', 'gpu_completion_verified': False, 'whole_scope_complete': False,
        'phase': 'CALL', 'returned_none': None, 'result_path_hmac_sha256': None, 'expected_reader_type': None}
    events = [('START', header), ('MODULE', {'module': module, 'verified': True,
        'source_sha256': row['sources'][module.replace('.', '/')+'.py']['sha256'], 'code_sha256': 'c'*64}),
        ('SG_SUPPLY_CALL', call), ('SG_SUPPLY_CALL', {**call, 'phase': 'RETURN',
            'returned_none': slot == 'sup07', 'expected_reader_type': True if slot == 'sup12' else None}),
        ('END', {'reason': 'SEALED'})]
    if not calls_observed:
        del events[2:4]
    if not module_observed:
        del events[1]
    previous, raw = '0'*64, b''
    for index, (event, payload) in enumerate(events):
        line = canonical({'seq': index, 'event': event, 'payload': payload, 'monotonic_ns': 100+index,
                          'previous_sha256': previous})
        previous = hashlib.sha256(line).hexdigest(); raw += line
    return raw


def world(tmp_path, version, slot):
    _, _, prepared = candidate_session(version, include_supply=True, include_log_integrity=True)
    env, target, _, _, _, fallback, calls = log_setup(tmp_path, version, action='seal', prepared=prepared)
    strategy = contract(env, prepared, slot, 'seal')
    document = identity_packet(prepared, 'lif10', 'seal')
    context = deepcopy(document['files'][0]['context_before'])
    raw = recording(prepared, slot, context); selected = prepared['supply'][slot]; settings, _ = sensor.paths(slot)
    document.update(schema=SCHEMA, session=selected['session'], settings_sha256=selected['assets'][settings]['sha256'])
    document['files'][0].update(name=f"pid-{context['pid']}-{context['start_ticks']}.jsonl", wire_b64=base64.b64encode(raw).decode(),
                                bytes=len(raw), sha256=sha256_hex(raw))
    document['files'][0]['identity'][4] = len(raw)
    calls['supply_sources'] = calls['supply_records'] = 0
    def runner(argv, **kwargs):
        if 'exec' in argv and argv[-1] == strategy['source_profile']['inventory_script']:
            calls['supply_sources'] += 1
            return {'returncode': 0, 'stdout_bytes': canonical_json(inventory(strategy['source_profile'])),
                    'stderr_bytes': b'', 'capture': {'complete': True}}
        if 'exec' in argv and argv[-1] == strategy['reader_source']:
            calls['supply_records'] += 1
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        return fallback(argv, **kwargs)
    target_path = tmp_path/'target.json'; target_path.write_bytes(canonical_json(target))
    body = canonical_json(prepared); prepared_path = tmp_path/(sha256_hex(body)+'.json'); prepared_path.write_bytes(body)
    return env, target, prepared, target_path, prepared_path, runner, calls, raw


@pytest.mark.parametrize('version', ['0.5.22','0.5.23'])
@pytest.mark.parametrize('check_id,slot,option', [('SUP-07','sup07','normal_compile_cache_only'),
    ('SUP-12','sup12','normal_safetensors_reader_only')])
def test_owned_call_reaches_product_draft_without_whole_scope_promotion(tmp_path, version, check_id, slot, option):
    env, target, prepared, target_path, prepared_path, runner, calls, raw = world(tmp_path, version, slot)
    validate_session(prepared)
    _, summary = parse_recording(raw, prepared['supply'][slot])
    assert summary['gaps'] == [] and summary['physical_process_binding_verified'] is False
    cfg = {option: True, 'target': str(target_path), 'prepared': str(prepared_path)}
    obj = build_executor('supply_boot', 'kubernetes', {'supply_boot': cfg,
        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version=version)
    obj.runner = runner
    check = PACK.checks[check_id]
    values = {param.key: ['EXAMPLE'] for param in check.policy_params}
    draft = obj.run(check, env, values, None, tmp_path/'result')
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin.value == 'EXAMPLE'
    assert draft.observations['supply_boot_sessions'].collected
    assert draft.observations['supply_boot_complete'].value is False
    assert draft.observations['supply_boot_violations'].collected is False
    assert calls['supply_sources'] == 2 and calls['supply_records'] == 1


@pytest.mark.parametrize('module_observed, expected_gap', [
    (True, 'supply_source_bound_without_calls'),
    (False, 'supply_source_binding_unobserved'),
])
def test_empty_supply_recording_distinguishes_module_binding_from_coverage(tmp_path, module_observed, expected_gap):
    _, _, prepared, _, _, _, _, raw = world(tmp_path, '0.5.23', 'sup12')
    selected = prepared['supply']['sup12']
    _, complete = parse_recording(raw, selected)
    _, summary = parse_recording(recording(prepared, 'sup12', complete['context'],
        calls_observed=False, module_observed=module_observed), selected)
    assert summary['calls'] == []
    assert set(summary['gaps']) == {'supply_call_pair_unobserved', expected_gap}
    assert summary['source_modules_observed'] == ([sensor.WEIGHTS] if module_observed else [])
    assert summary['whole_scope_complete'] is False


def test_supply_receipt_cannot_reuse_another_slots_key_or_session():
    _, _, prepared = candidate_session('0.5.23', include_supply=True)
    wrong = deepcopy(prepared)
    wrong['supply']['sup12'] = deepcopy(wrong['supply']['sup07'])
    with pytest.raises(ValueError): validate_session(wrong)
