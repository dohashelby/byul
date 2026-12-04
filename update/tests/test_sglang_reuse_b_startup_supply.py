"""Direct callback/parser regressions; synthetic records never prove GPU work."""
from copy import deepcopy
import hashlib
import importlib.machinery
import types

import pytest

from guard.adapters.sglang_initialization_analysis import sglang_reuse_b_stage_inventory
from guard.adapters.sglang_initialization_preparation import candidate_session
from guard.adapters.sglang_initialization_recording import parse_recording
from guard.adapters.sglang_supply_recording import parse_recording as parse_supply, canonical
from guard.adapters.sglang_combined_preparation import candidate_session as combined_session
from guard.adapters import sglang_supply_sensor as supply
from tests.test_sglang_initialization_recording import packets, wire
from tests.test_sglang_initialization_sensor import base, SCHEDULER, load
from tests.test_sglang_supply_metadata import observer, recording


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('failure', ['source', 'installation'])
def test_initialization_callback_failure_reaches_parser_without_private_exception(tmp_path, version, failure):
    prepared = candidate_session(version)[2]
    native, obs, events = base(version)
    name = 'sglang.srt.managers.scheduler'
    raw = SCHEDULER.replace(b'def get_init_info(', b'def absent(')
    path = tmp_path/'scheduler.py'; path.write_bytes(raw)
    native.SOURCE_SHA[name] = '0'*64 if failure == 'source' else hashlib.sha256(raw).hexdigest()
    module = types.ModuleType(name)
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    native.CheckedLoader(name, loader, obs).exec_module(module)
    _, summary = parse_recording(wire([packets(prepared)[0], *events, ('END', {'reason': 'SEALED'})]), prepared)
    assert summary['source_modules_observed'] == []
    assert summary['source_modules_rejected'] == [name]
    assert summary['observer_installations'] == ({name: False} if failure == 'installation' else {})
    assert ('initialization_observer_installation_failed' in summary['gaps']) == (failure == 'installation')
    assert not hasattr(module.Scheduler.init_model_worker, '__wrapped__')
    assert summary['whole_check_complete'] is False


@pytest.mark.parametrize('slot', ['sup07', 'sup12'])
@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_supply_install_failure_is_separate_from_unimported_module(tmp_path, slot, version):
    _, _, prepared = combined_session(version, include_supply=True)
    native, obs, events = observer(version, slot)
    name = supply.CACHE if slot == 'sup07' else supply.WEIGHTS
    load(native, obs, tmp_path/'broken.py', name, b'EXAMPLE_PRIVATE=object()\n')
    context = {'pid': 42, 'start_ticks': 3, 'uid': 1000, 'boot_sha256': 'e'*64,
               'pid_namespace': 4, 'time_namespace': 5, 'time_offsets_sha256': 'f'*64}
    original = recording(prepared, slot, context, calls_observed=False, module_observed=False)
    import json
    header = json.loads(original.splitlines()[0])['payload']
    _, summary = parse_supply(wire([('START', header), *events, ('END', {'reason': 'SEALED'})]), prepared['supply'][slot])
    assert summary['observer_installations'] == {name: False}
    assert summary['source_modules_rejected'] == [name]
    assert 'supply_observer_installation_failed' in summary['gaps']
    assert summary['whole_scope_complete'] is False
    assert 'EXAMPLE_PRIVATE' not in repr(summary)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_observed_worker_chain_survives_missing_delay_and_empty_process(version):
    prepared = candidate_session(version)[2]
    _, summary = parse_recording(wire(packets(prepared)), prepared)
    summary['physical_process_binding_verified'] = True
    record = {'sha256': 'a'*64, 'summary': summary}
    empty = deepcopy(record)
    empty['summary']['context']['pid'] += 1
    empty['summary'].update(calls=[], source_modules_observed=[], observer_installations={},
                            gaps=['initialization_call_pair_unobserved'])
    result = sglang_reuse_b_stage_inventory([record, empty])
    assert len(result['worker_chains']) == 1
    assert result['processes'][1]['observed_roles'] == []
    assert result['processes'][1]['gaps'] == ['initialization_call_pair_unobserved']
    assert result['worker_chains'][0]['load_elapsed_ns'] == 1
    assert result['gpu_completion_verified'] is result['whole_scope_complete'] is False


@pytest.mark.parametrize('damage', ['physical', 'parent', 'owner', 'rank', 'pending', 'source', 'duplicate'])
def test_independent_chain_still_requires_physical_source_owner_and_order(damage):
    prepared = candidate_session('0.5.23')[2]
    _, summary = parse_recording(wire(packets(prepared)), prepared)
    summary['physical_process_binding_verified'] = True
    calls = {c['point']: c for c in summary['calls']}
    if damage == 'physical': summary['physical_process_binding_verified'] = False
    if damage == 'parent': calls['ModelRunner.load_model']['parent_operation'] += 1
    if damage == 'owner': calls['Scheduler.get_init_info']['owner_hmac_sha256'] = 'd'*64
    if damage == 'rank': calls['Scheduler.get_init_info']['tp_rank'] = 1
    if damage == 'pending': calls['ModelRunner.load_model']['state_after']['startup_weight_load_pending'] = None
    if damage == 'source': calls['ModelRunner.load_model']['source_pair_verified'] = False
    if damage == 'duplicate': summary['calls'].append(deepcopy(calls['ModelRunner.load_model']))
    assert sglang_reuse_b_stage_inventory([{'sha256': 'a'*64, 'summary': summary}])['worker_chains'] == []


def test_supply_boolean_sequence_is_rejected():
    import json
    _, _, prepared = combined_session('0.5.23', include_supply=True)
    context = {'pid': 42, 'start_ticks': 3, 'uid': 1000, 'boot_sha256': 'e'*64,
               'pid_namespace': 4, 'time_namespace': 5, 'time_offsets_sha256': 'f'*64}
    raw = recording(prepared, 'sup12', context)
    rows = [json.loads(line) for line in raw.splitlines()]
    rows[0]['seq'] = False
    previous, changed = '0'*64, b''
    for row in rows:
        row['previous_sha256'] = previous
        line = canonical(row); changed += line; previous = hashlib.sha256(line).hexdigest()
    with pytest.raises(ValueError, match='SGLANG_SUPPLY_CHAIN_INVALID'):
        parse_supply(changed, prepared['supply']['sup12'])
