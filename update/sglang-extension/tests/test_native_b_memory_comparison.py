"""Query metadata comparison, not a device/allocation measurement."""
from copy import deepcopy
import pytest
from guard_sglang.native_b import initialization_analysis as analysis, startup_budget
from test_native_b_live import world, ENV
from test_native_b_startup_budget import VALUES


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('scope', ['known', 'device', 'gpu_id', 'distributed',
    'empty_cache_requested', 'distributed_minimum', 'changed', 'unbound', 'single'])
def test_original_samples_survive_unknown_or_different_query_scope(version, scope, tmp_path, monkeypatch):
    # The owned producer/reader supplies a real codec-shaped EXAMPLE. Changes
    # below exercise consumer boundaries, never stand for an engine recording.
    recipe, envelope = world(tmp_path, monkeypatch, version)
    capture = recipe['project'](envelope)
    record, = capture['projection']['recordings']
    summary = record['summary']; call, = summary['calls']
    observed = summary['memory_query_observations']
    if scope in ('device', 'gpu_id', 'distributed', 'empty_cache_requested'):
        for row in observed['calls']: row[scope] = None
    elif scope == 'distributed_minimum':
        for row in observed['calls']: row['distributed'] = True
    elif scope == 'changed': observed['calls'][-1]['gpu_id'] = 1
    elif scope == 'unbound': summary['physical_process_binding_verified'] = False
    elif scope == 'single': observed['calls'] = observed['calls'][:1]
    before = deepcopy(record)
    fact = analysis.sglang_reuse_b_memory_query_inventory(record, call['operation'])
    assert record == before and fact['queries'] == observed['calls']
    assert fact['sample_query_arguments_comparable'] is (scope == 'known')
    assert fact['available_memory_sample_delta_gib'] == (1.0 if scope == 'known' else None)
    assert bool(fact['sample_comparison_missing']) is (scope != 'known')
    assert fact['physical_device_identity_verified'] is False
    assert not any(fact[k] for k in ('gpu_completion_verified', 'delta_is_owned_allocation',
        'stage_peak_verified', 'budget_enforcement_verified', 'cleanup_verified'))
    if scope != 'unbound':
        result = startup_budget.startup_evidence_inputs(capture, VALUES,
            environment_ref=ENV, target_sha256='b'*64)
        row, = result['policy_bound_load_costs']
        assert row['original_memory_queries'] == fact
        assert result['observations']['supply_boot_sessions']['value'][0]['original_memory_queries'] == fact
        assert not result['observations']['supply_boot_complete']['value']
