"""Synthetic startup wires are not installed-source or GPU qualification."""
from copy import deepcopy
import hashlib

import pytest

from guard.adapters import sglang_initialization_sensor as sensor
from guard.adapters.sglang_initialization_preparation import candidate_session
from guard.adapters.sglang_initialization_recording import canonical, parse_recording
from guard.adapters.sglang_serving_sources import source_profile


def packets(prepared):
    release = source_profile(prepared['version'])
    context = {'pid': 42, 'start_ticks': 3, 'uid': 1000, 'boot_sha256': 'e' * 64,
               'pid_namespace': 4, 'time_namespace': 5, 'time_offsets_sha256': 'f' * 64}
    rows = [('START', {'schema': sensor.SCHEMA, 'profile': sensor.PROFILE, 'commit': release['source_commit'],
        'session': prepared['session'], 'settings_sha256': prepared['assets']['initialization-settings.json']['sha256'],
        'sensor_sha256': prepared['assets']['guard_initialization_sensor.py']['sha256'],
        'context': context, 'producer_authenticated': False})]
    modules = [sensor.SCHEDULER, 'sglang.srt.model_executor.model_runner', sensor.ENGINE, 'sglang.srt.managers.tokenizer_manager']
    for module in modules:
        rows.append(('MODULE', {'module': module, 'verified': True, 'code_sha256': 'b' * 64,
            'source_sha256': release['sources'][module.replace('.', '/') + '.py']['sha256']}))
    rows.append(('SG_INIT_PROCESS', {'point': 'scheduler.run_scheduler_process', 'source_module': sensor.SCHEDULER,
        'source_verified': True, 'operation': 1, 'gpu_id': 0, 'tp_rank': 0, 'pp_rank': 0, 'dp_rank': None}))
    empty = {'tp_worker_present': None, 'model_worker_present': None, 'model_present': None,
        'startup_weight_load_pending': None, 'readiness_result': None, 'scheduler_declares_ready': None,
        'scheduler_ready_count': None, 'actual_gpu_ready_verified': False, 'actual_service_admission_verified': False}
    def call(module, point, op, parent=None, worker=True, owner=True, state=None, phase='CALL'):
        return ('SG_INIT_CALL', {'point': point, 'source_module': module, 'source_verified': True, 'operation': op,
            'parent_operation': parent, 'process_operation': 1 if worker else None,
            'tp_rank': 0 if worker else None, 'pp_rank': 0 if worker else None, 'dp_rank': None,
            'owner_hmac_sha256': 'c' * 64 if owner else None, 'phase': phase, 'state': {**empty, **(state or {})}})
    outer = call(sensor.SCHEDULER, 'Scheduler.init_model_worker', 2)
    inner = call(sensor.SCHEDULER, 'Scheduler.init_tp_model_worker', 3, 2)
    model = call(modules[1], 'ModelRunner.load_model', 4, 3)
    rows.extend([outer, inner, model,
        call(modules[1], 'ModelRunner.load_model', 4, 3, phase='RETURN', state={'model_present': True, 'startup_weight_load_pending': False}),
        call(sensor.SCHEDULER, 'Scheduler.init_tp_model_worker', 3, 2, phase='RETURN', state={'tp_worker_present': True}),
        call(sensor.SCHEDULER, 'Scheduler.init_model_worker', 2, phase='RETURN', state={'model_worker_present': True}),
        call(sensor.SCHEDULER, 'Scheduler.get_init_info', 5),
        call(sensor.SCHEDULER, 'Scheduler.get_init_info', 5, phase='RETURN', state={'scheduler_declares_ready': True}),
        call(sensor.ENGINE, 'engine._wait_for_scheduler_ready', 6, worker=False, owner=False),
        call(sensor.ENGINE, 'engine._wait_for_scheduler_ready', 6, worker=False, owner=False, phase='RETURN', state={'scheduler_ready_count': 1}),
        call(modules[3], 'TokenizerManager.is_ready', 7, worker=False),
        call(modules[3], 'TokenizerManager.is_ready', 7, worker=False, phase='RETURN', state={'readiness_result': True}),
        ('END', {'reason': 'SEALED'})])
    return rows


def wire(rows):
    raw, previous = b'', '0' * 64
    for seq, (event, payload) in enumerate(rows):
        line = canonical({'seq': seq, 'event': event, 'payload': payload,
            'monotonic_ns': 100 + seq, 'previous_sha256': previous})
        raw += line
        previous = hashlib.sha256(line).hexdigest()
    return raw


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_stage_wait_and_readiness_result_pairs_stay_separate(version):
    prepared = candidate_session(version)[2]
    rows, summary = parse_recording(wire(packets(prepared)), prepared)
    assert len(rows) == 19 and len(summary['calls']) == 6 and summary['gaps'] == []
    assert summary['recording_closed'] is True and summary['process_contexts'][0]['tp_rank'] == 0
    assert all(row['source_pair_verified'] for row in summary['calls'])
    assert next(c for c in summary['calls'] if c['point'] == 'ModelRunner.load_model')['state_after']['model_present'] is True
    assert next(c for c in summary['calls'] if c['point'] == 'engine._wait_for_scheduler_ready')['state_after']['scheduler_ready_count'] == 1
    assert next(c for c in summary['calls'] if c['point'] == 'TokenizerManager.is_ready')['state_after']['readiness_result'] is True
    assert summary['actual_service_admission_verified'] is False and summary['actual_gpu_ready_verified'] is False
    assert summary['runtime_qualified'] is False and summary['whole_check_complete'] is False


@pytest.mark.parametrize('damage', ['settings', 'sensor', 'session', 'process-bool', 'rank', 'orphan-context',
    'duplicate-process', 'duplicate-call', 'changed-return', 'parent-closed', 'point-result', 'raw-model',
    'gpu-claim', 'after-end', 'noncanonical', 'chain', 'unknown-module', 'orphan-return'])
def test_source_context_payload_or_pair_mismatch_is_rejected(damage):
    prepared = candidate_session('0.5.23')[2]
    rows = packets(prepared)
    if damage == 'settings': rows[0][1]['settings_sha256'] = '0' * 64
    elif damage == 'sensor': rows[0][1]['sensor_sha256'] = '0' * 64
    elif damage == 'session': rows[0][1]['session'] = prepared['admission']['session']
    elif damage == 'process-bool': rows[5][1]['operation'] = True
    elif damage == 'rank': rows[8][1]['tp_rank'] = 1
    elif damage == 'orphan-context': rows[8][1]['process_operation'] = 99
    elif damage == 'duplicate-process': rows.insert(6, deepcopy(rows[5]))
    elif damage == 'duplicate-call': rows.insert(7, deepcopy(rows[6]))
    elif damage == 'changed-return': rows[9][1]['owner_hmac_sha256'] = 'd' * 64
    elif damage == 'parent-closed': rows[11], rows[9] = rows[9], rows[11]
    elif damage == 'point-result': rows[9][1]['state']['readiness_result'] = True
    elif damage == 'raw-model': rows[9][1]['state']['model'] = 'EXAMPLE-private-model-or-prompt'
    elif damage == 'gpu-claim': rows[9][1]['state']['actual_gpu_ready_verified'] = True
    elif damage == 'after-end': rows.append(deepcopy(rows[5]))
    elif damage == 'unknown-module': rows[1][1]['module'] = 'EXAMPLE.unknown'
    elif damage == 'orphan-return': del rows[8]
    raw = wire(rows)
    if damage == 'noncanonical': raw = raw.replace(b'"seq":0', b'"seq": 0', 1)
    elif damage == 'chain': raw = raw.replace(b'"monotonic_ns":101', b'"monotonic_ns":102', 1)
    with pytest.raises(ValueError): parse_recording(raw, prepared)


@pytest.mark.parametrize('damage,gap', [('no-end', 'recording_end_unobserved'), ('open-call', 'initialization_call_end_unobserved'),
    ('process-exit', 'sealed_cutoff_unverified'), ('source', 'initialization_call_source_unverified'),
    ('raise', 'initialization_call_raised')])
def test_incomplete_calls_and_failed_source_remain_gaps(damage, gap):
    prepared = candidate_session('0.5.22')[2]
    rows = packets(prepared)
    if damage == 'no-end': rows.pop()
    elif damage == 'open-call': rows = rows[:9] + [rows[-1]]
    elif damage == 'process-exit': rows[-1][1]['reason'] = 'PROCESS_EXIT'
    elif damage == 'source':
        rows.insert(6, ('MODULE', {'module': sensor.SCHEDULER, 'verified': False}))
    elif damage == 'raise':
        rows[9][1]['phase'] = 'RAISE'
    summary = parse_recording(wire(rows), prepared)[1]
    assert gap in summary['gaps']
    assert summary['whole_check_complete'] is False and summary['actual_service_admission_verified'] is False
