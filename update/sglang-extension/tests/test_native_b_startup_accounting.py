"""Stage-local resource accounting and explicit abort/temp-cleanup originals."""
from copy import deepcopy

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import startup_accounting
from test_native_b_live import ENV, world

VALUES = {'supply_stage_budget_ms': {'load': 1000},
          'supply_stage_budget_bytes': {'load': 1024 ** 3},
          'supply_total_budget_ms': 5000}


def _capture(tmp_path, monkeypatch, version='0.5.23'):
    recipe, envelope = world(tmp_path, monkeypatch, version)
    capture = recipe['project'](envelope)
    record = capture['projection']['recordings'][0]
    call, = [row for row in record['summary']['calls']
             if row['point'] == 'ModelRunner.load_model' and row['phase'] == 'RETURN']
    # The EXAMPLE sensor emits unavailable counters; bind explicit interval
    # boundary samples without changing the original recording.
    call['host_resources_before'] = {'rss_bytes': 1000, 'process_peak_rss_bytes': 2000,
                                     'process_user_cpu_ns': 10, 'process_system_cpu_ns': 20,
                                     'peak_scope': 'process_lifetime'}
    call['host_resources_after'] = {'rss_bytes': 1002, 'process_peak_rss_bytes': 2000,
                                    'process_user_cpu_ns': 30, 'process_system_cpu_ns': 40,
                                    'peak_scope': 'process_lifetime'}
    return capture


def _load_call(capture):
    record = capture['projection']['recordings'][0]
    call, = [row for row in record['summary']['calls']
             if row['point'] == 'ModelRunner.load_model' and row['phase'] == 'RETURN']
    return record, call


def _samples(record, call):
    rows = []
    for index, stamp in enumerate((call['started_ns'], (call['started_ns'] + call['finished_ns']) // 2,
                                   call['finished_ns'])):
        rows.append({'monotonic_ns': stamp, 'rss_bytes': 1000 + index,
                     'source_module': 'sglang.srt.model_executor.model_runner',
                     'source_sha256': record['sha256']})
    return {'schema': startup_accounting.SAMPLE_SCHEMA,
            'environment_sha256': sha256_hex(canonical_json(ENV)),
            'target_sha256': 'b' * 64, 'recording_sha256': record['sha256'],
            'process_operation': call['process_operation'], 'clock': record['summary']['context'],
            'stage': 'load', 'interval': [call['started_ns'], call['finished_ns']],
            'samples': rows, 'producer_authenticated': False}


def _cleanup(record, call):
    start = (call['started_ns'] + call['finished_ns']) // 2
    return {'schema': startup_accounting.CLEANUP_SCHEMA,
            'environment_sha256': sha256_hex(canonical_json(ENV)),
            'target_sha256': 'b' * 64, 'recording_sha256': record['sha256'],
            'process_operation': call['process_operation'], 'clock': record['summary']['context'],
            'stage': 'load',
            'abort': {'point': 'ModelRunner.load_model', 'source_module': 'sglang.srt.model_executor.model_runner',
                      'source_sha256': record['sha256'], 'operation': 1, 'phase': 'RAISE',
                      'monotonic_ns': start, 'reason_code': 'EXAMPLE_OVER_BUDGET', 'decision': 'STOP'},
            'cleanup': [{'path_hmac_sha256': 'c' * 64, 'action': 'CREATE',
                         'monotonic_ns': start + 1, 'source_module': 'sglang.srt.model_executor.model_runner',
                         'source_sha256': record['sha256']},
                        {'path_hmac_sha256': 'c' * 64, 'action': 'UNLINK',
                         'monotonic_ns': start + 2, 'source_module': 'sglang.srt.model_executor.model_runner',
                         'source_sha256': record['sha256']}],
            'producer_authenticated': False}


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_stage_boundary_samples_are_interval_facts_not_lifetime_peak(tmp_path, monkeypatch, version):
    capture = _capture(tmp_path, monkeypatch, version)
    result = startup_accounting.stage_accounting_inputs(
        capture, VALUES, environment_ref=ENV, target_sha256='b' * 64)
    row, = result['stage_accounting']
    assert row['stage_local_sample_count'] >= 2
    assert row['stage_local_rss_max_bytes'] >= row['stage_local_rss_min_bytes']
    assert row['stage_local_peak_is_true_peak'] is False
    assert row['actual_budget_application_verified'] is False
    assert 'stage_interval_resource_samples_original_missing' in result['missing']
    assert 'stage_abort_producer_original_missing' in result['missing']
    assert result['observations']['supply_boot_complete']['value'] is False


def test_explicit_interval_samples_and_cleanup_sequence_are_bound_but_not_authenticated(tmp_path, monkeypatch):
    capture = _capture(tmp_path, monkeypatch)
    record, call = _load_call(capture)
    result = startup_accounting.stage_accounting_inputs(
        capture, VALUES, environment_ref=ENV, target_sha256='b' * 64,
        sample_originals={record['sha256']: _samples(record, call)},
        cleanup_originals={record['sha256']: _cleanup(record, call)})
    row, = result['stage_accounting']
    assert row['stage_local_sample_source'] == 'explicit_interval_original'
    assert row['stage_local_sample_count'] == 3
    assert row['stage_local_rss_delta_bytes'] == 2
    assert row['cleanup_original']['every_created_path_has_later_unlink']
    assert row['cleanup_original']['actual_abort_policy_application_verified'] is False
    assert row['temporary_cleanup_effect_verified'] is False
    assert 'stage_interval_resource_samples_original_missing' not in result['missing']
    assert result['normal_limit_comparison']['confirmed_enforcement_violation'] is False


def test_zero_budget_is_not_missing_and_not_a_confirmed_violation(tmp_path, monkeypatch):
    capture = _capture(tmp_path, monkeypatch)
    values = deepcopy(VALUES)
    values['supply_stage_budget_ms']['load'] = 0
    values['supply_stage_budget_bytes']['load'] = 0
    result = startup_accounting.stage_accounting_inputs(
        capture, values, environment_ref=ENV, target_sha256='b' * 64)
    assert result['normal_limit_comparison']['stage_time_exceeded_candidates'] == ['load']
    assert result['normal_limit_comparison']['stage_sampled_rss_exceeded_candidates'] == ['load']
    assert result['normal_limit_comparison']['confirmed_enforcement_violation'] is False
    assert result['observations']['supply_boot_violations'] == {'value': None, 'collected': False}


@pytest.mark.parametrize('damage', ['missing', 'negative', 'byte_keys', 'zero_total'])
def test_missing_or_invalid_budget_is_rejected(tmp_path, monkeypatch, damage):
    capture = _capture(tmp_path, monkeypatch)
    values = deepcopy(VALUES)
    if damage == 'missing':
        values.pop('supply_stage_budget_ms')
    elif damage == 'negative':
        values['supply_stage_budget_ms']['load'] = -1
    elif damage == 'byte_keys':
        values['supply_stage_budget_bytes'] = {}
    else:
        values['supply_total_budget_ms'] = 0
    with pytest.raises(ValueError):
        startup_accounting.stage_accounting_inputs(
            capture, values, environment_ref=ENV, target_sha256='b' * 64)


@pytest.mark.parametrize('damage', ['clock', 'interval', 'order', 'hash'])
def test_changed_sample_or_cleanup_original_is_rejected(tmp_path, monkeypatch, damage):
    capture = _capture(tmp_path, monkeypatch)
    record, call = _load_call(capture)
    sample = _samples(record, call)
    cleanup = _cleanup(record, call)
    if damage == 'clock':
        sample['clock'] = {**sample['clock'], 'boot_sha256': '9' * 64}
    elif damage == 'interval':
        sample['interval'] = [call['started_ns'], call['finished_ns'] + 1]
    elif damage == 'order':
        cleanup['cleanup'].reverse()
        cleanup['abort']['monotonic_ns'] = call['finished_ns']
    else:
        cleanup['cleanup'][0]['source_sha256'] = 'Z' * 64
    with pytest.raises(ValueError, match='SGLANG_STAGE_'):
        startup_accounting.stage_accounting_inputs(
            capture, VALUES, environment_ref=ENV, target_sha256='b' * 64,
            sample_originals={record['sha256']: sample},
            cleanup_originals={record['sha256']: cleanup})


def test_capture_binding_damage_cannot_supply_stage_accounting(tmp_path, monkeypatch):
    capture = _capture(tmp_path, monkeypatch)
    capture['collection_usable'] = False
    with pytest.raises(ValueError, match='SUPPLY_LOAD_COLLECTION_BINDING_UNVERIFIED'):
        startup_accounting.stage_accounting_inputs(
            capture, VALUES, environment_ref=ENV, target_sha256='b' * 64)
