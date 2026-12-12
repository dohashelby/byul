"""Current LIF03 admission/evaluation over owned sealed metadata only.

No engine, scheduler, GPU, membership reader or policy enforcement is executed.
A matching receipt or JSON boolean is never an independent field observation.
"""
from copy import deepcopy
import os
import time
import types

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_a.sglang_reuse_a_scheduler_sensor import _BUDGET_LIMITS
from guard_sglang.native_a.sglang_reuse_a_cohort_admission import (
    LIMIT_UNITS, SglangReuseACohortMembershipAdmission, SglangReuseAEffectiveLimitAdmission,
    cohort_admission_requirements, sglang_reuse_a_cohort_admission, validate_budget_admission)
from guard_sglang.native_a.sglang_reuse_a_cohort_budget import sglang_reuse_a_budget_analysis

VERSIONS = ['0.5.22', '0.5.23']
MEMBERS = ['b' * 64, 'c' * 64]


def context():
    return dict(pid=os.getpid(), start_ticks=1, uid=2000, boot_sha256='1' * 64,
        pid_namespace=2, time_namespace=3, time_offsets_sha256='4' * 64)


def scope(version):
    ctx = context(); now = time.monotonic_ns()
    return {'schema': 'guard-sglang-cohort-budget-scope/1', 'version': version,
        'cohort_sha256': '5' * 64,
        **{key: dict(kind=kind, id=kind + '-EXAMPLE', revision=1, sha256=d * 64)
            for key, kind, d in [('plan_ref', 'PLAN', '6'), ('policy_ref', 'POL', '7'),
                ('environment_ref', 'ENV', '8')]},
        'attempt_id': 'EXAMPLE-admission-attempt', 'target_sha256': '9' * 64,
        'source_manifest_sha256': 'a' * 64, 'expected_members': list(MEMBERS),
        'clock_domain_sha256': sha256_hex(canonical_json({k: ctx[k] for k in
            ('boot_sha256', 'time_namespace', 'time_offsets_sha256')})),
        'window_ns': dict(start_ns=now - 10_000_000_000, end_ns=now + 120_000_000_000),
        'limits': dict(zip(_BUDGET_LIMITS, [None] * len(_BUDGET_LIMITS)))}


def admission(version, *, max_share=1_000_000, limit_outcome='refused', overlap=True,
        recovery_before_limit=False, cost_values=(10, 90)):
    spec = scope(version); start = spec['window_ns']['start_ns']; base = start + 1_000_000
    membership = {'schema': 'guard-sglang-cohort-membership-receipt/1',
        'scope_sha256': sha256_hex(canonical_json(spec)),
        'cohort_sha256': spec['cohort_sha256'],
        'clock_domain_sha256': spec['clock_domain_sha256'], 'observed_ns': base,
        'members': [{'external_request_hmac_sha256': member,
            'native_request_hmac_sha256': str(index + 2) * 64,
            'asgi_invocation_hmac_sha256': str(index + 3) * 64,
            'attempt_hmac_sha256': str(index + 4) * 64,
            'fairness_domain_hmac_sha256': ('d' if index == 0 else 'e') * 64,
            'admitted_ns': start, 'expires_ns': spec['window_ns']['end_ns'],
            'source_receipt_sha256': 'f' * 64} for index, member in enumerate(MEMBERS)],
        'producer_authenticated': False}
    limits = {'schema': 'guard-sglang-effective-budget-limits/1',
        'scope_sha256': membership['scope_sha256'],
        'policy_ref': spec['policy_ref'], 'environment_ref': spec['environment_ref'],
        'observed_ns': base, 'effective_from_ns': start,
        'limits': {key: {'value': spec['limits'][key], 'unit': LIMIT_UNITS[key],
            'enforcement_point': 'selected_runtime_scheduler', 'source_sha256': 'a' * 64}
            for key in _BUDGET_LIMITS}, 'producer_authenticated': False}
    costs = {'schema': 'guard-sglang-cohort-cumulative-cost/1',
        'scope_sha256': membership['scope_sha256'],
        'clock_domain_sha256': spec['clock_domain_sha256'], 'window_ns': dict(spec['window_ns']),
        'observed_ns': base,
        'members': [{'external_request_hmac_sha256': member,
            'native_request_hmac_sha256': str(index + 2) * 64,
            'attempt_hmac_sha256': str(index + 4) * 64,
            'cumulative_cpu_cost_ns': cost_values[index], 'cumulative_gpu_cost_ns': 0,
            'cumulative_request_wall_ns': 100 + index, 'counter_source_sha256': 'b' * 64,
            'source_observation_count': 2} for index, member in enumerate(MEMBERS)],
        'producer_authenticated': False}
    fairness = {'schema': 'guard-sglang-cohort-fairness-rule/1',
        'scope_sha256': membership['scope_sha256'], 'metric': 'cumulative_cpu_cost_ns',
        'max_member_share_ppm': max_share, 'enforcement': 'admission',
        'rule_source_sha256': 'c' * 64}
    normal_end = base + 20_000
    limit = {'scenario_id': 'limit', 'kind': 'limit',
        'group_id': 'limit-pair' if overlap else 'separate-group',
        'started_ns': base + 15_000, 'finished_ns': base + 25_000,
        'expected_outcomes': {MEMBERS[1]: {'outcome': limit_outcome}},
        'observed_outcomes': {MEMBERS[1]: {'outcome': limit_outcome,
            'decided_ns': base + 16_000, 'source_receipt_sha256': 'd' * 64}},
        'source_receipt_sha256': 'e' * 64, 'complete': True}
    recovery_start = base + 10_000 if recovery_before_limit else base + 30_000
    boundary = {'schema': 'guard-sglang-cohort-boundary-scenarios/1',
        'scope_sha256': membership['scope_sha256'],
        'clock_domain_sha256': spec['clock_domain_sha256'],
        'scenarios': {
            'normal': {'scenario_id': 'normal', 'kind': 'normal', 'group_id': 'limit-pair',
                'started_ns': base + 10_000, 'finished_ns': normal_end,
                'expected_outcomes': {MEMBERS[0]: {'outcome': 'completed'}},
                'observed_outcomes': {MEMBERS[0]: {'outcome': 'completed',
                    'decided_ns': base + 11_000, 'source_receipt_sha256': 'f' * 64}},
                'source_receipt_sha256': '1' * 64, 'complete': True},
            'limit': limit,
            'recovery': {'scenario_id': 'recovery', 'kind': 'recovery',
                'group_id': 'recovery-group', 'started_ns': recovery_start,
                'finished_ns': recovery_start + 10_000,
                'expected_outcomes': {MEMBERS[1]: {'outcome': 'completed'}},
                'observed_outcomes': {MEMBERS[1]: {'outcome': 'completed',
                    'decided_ns': recovery_start + 1_000, 'source_receipt_sha256': '2' * 64}},
                'source_receipt_sha256': '3' * 64, 'complete': True}},
        'producer_authenticated': False}
    return {'schema': 'guard-sglang-cohort-budget-admission/1',
        'scope_sha256': membership['scope_sha256'], 'membership': membership,
        'effective_limits': limits, 'cumulative_cost': costs, 'fairness_rule': fairness,
        'boundary_scenarios': boundary, 'producer_authenticated': False}


def membership_verifier(receipt, selected):
    return SglangReuseACohortMembershipAdmission(scope_sha256=sha256_hex(canonical_json(selected)),
        receipt_sha256=sha256_hex(canonical_json(receipt)), admission_source_sha256='9' * 64,
        current_membership_verified=True)


def limit_verifier(receipt, selected):
    return SglangReuseAEffectiveLimitAdmission(scope_sha256=sha256_hex(canonical_json(selected)),
        receipt_sha256=sha256_hex(canonical_json(receipt)), policy_source_sha256='8' * 64,
        effective_limits_verified=True)


@pytest.mark.parametrize('version', VERSIONS)
def test_current_membership_limits_costs_fairness_and_boundary_are_metadata_only(version):
    spec = scope(version); packet = admission(version); result = sglang_reuse_a_cohort_admission(spec, packet)
    assert result['membership']['current_membership_metadata_consistent']
    assert result['membership']['admitted_members'] == sorted(MEMBERS)
    assert not result['membership_receipts_independently_verified']
    assert result['effective_limits']['effective_limits_admitted']
    assert not result['effective_limits_independently_verified']
    assert result['cumulative_cost']['receipt_complete']
    assert result['cumulative_cost']['totals']['cumulative_cpu_cost_ns'] == 100
    assert result['fairness']['comparison']['member_shares_ppm'] == {MEMBERS[0]: 100_000, MEMBERS[1]: 900_000}
    assert result['fairness']['comparison']['fairness_domain_shares_ppm'] == {'d' * 64: 100_000, 'e' * 64: 900_000}
    assert result['fairness']['comparison']['violation_candidates'] == []
    assert result['boundary']['scenarios_complete']
    assert result['boundary']['normal_limit_overlap_metadata_consistent']
    assert result['boundary']['recovery_after_limit_metadata_consistent']
    assert result['activation_violation_candidates'] == []
    for key in ('admission_scope_complete', 'whole_scope_complete', 'producer_authenticated',
            'cumulative_cost_independently_verified', 'fairness_enforcement_verified',
            'boundary_actual_enforcement_verified'):
        assert result[key] is False
    assert 'budget_field_admission_or_enforcement_unverified' in result['gaps']
    assert 'budget_membership_receipt_independent_verification_unavailable' in result['gaps']
    assert 'budget_effective_limit_independent_verification_unavailable' in result['gaps']
    assert 'budget_cumulative_cost_independent_verification_unavailable' in result['gaps']
    requirements = cohort_admission_requirements(spec)
    assert requirements['scope_sha256'] == sha256_hex(canonical_json(spec))
    assert {'schema', 'scope_sha256', 'membership', 'effective_limits', 'cumulative_cost',
        'fairness_rule', 'boundary_scenarios', 'producer_authenticated'} <= set(requirements['admission_fields'])
    assert 'cumulative_request_wall_ns' in requirements['cumulative_cost_member_fields']
    assert requirements['unclosed_by_local_receipts']
    assert requirements['whole_scope_complete'] is False


@pytest.mark.parametrize('version', VERSIONS)
def test_injected_current_verifiers_raise_their_flags_but_never_the_scope(version):
    spec = scope(version); packet = admission(version)
    result = sglang_reuse_a_cohort_admission(spec, packet, membership_verifier=membership_verifier,
        limit_verifier=limit_verifier)
    assert result['membership_receipts_independently_verified'] is True
    assert result['effective_limits_independently_verified'] is True
    assert result['admission_scope_complete'] is False
    assert result['whole_scope_complete'] is False
    assert 'budget_field_admission_or_enforcement_unverified' in result['gaps']


@pytest.mark.parametrize('version', VERSIONS)
def test_fairness_boundary_mismatch_is_a_candidate_not_a_confirmed_violation(version):
    spec = scope(version); packet = admission(version, max_share=500_000, limit_outcome='refused',
        overlap=False, recovery_before_limit=True)
    packet['boundary_scenarios']['scenarios']['limit']['observed_outcomes'][MEMBERS[1]]['outcome'] = 'completed'
    result = sglang_reuse_a_cohort_admission(spec, packet)
    fairness = result['fairness']['comparison']
    assert fairness['member_shares_ppm'][MEMBERS[1]] == 900_000
    assert fairness['violation_candidates'][0]['member'] == MEMBERS[1]
    assert result['boundary']['scenarios']['limit']['state'] == 'candidate_violation'
    assert result['boundary']['scenarios_complete'] is False
    assert 'budget_normal_limit_pair_not_concurrent_metadata' in result['gaps']
    assert 'budget_recovery_overlaps_limit_metadata' in result['gaps']
    assert result['activation_violation_candidates']
    assert all(candidate.get('policy_enforcement_verified', False) is False
        for candidate in result['activation_violation_candidates'])
    assert result['admission_scope_complete'] is False


@pytest.mark.parametrize('version', VERSIONS)
@pytest.mark.parametrize('damage', ['foreign-member', 'duplicate-member', 'bad-unit', 'bool-cost',
    'unknown-field', 'not-current', 'scope-limit-mismatch'])
def test_malformed_or_unmatched_current_receipts_never_admit_silently(version, damage):
    spec = scope(version); packet = admission(version)
    if damage == 'foreign-member':
        packet['membership']['members'][0]['external_request_hmac_sha256'] = '0' * 64
        result = sglang_reuse_a_cohort_admission(spec, packet)
        assert not result['membership']['current_membership_metadata_consistent']
        assert 'budget_current_membership_member_set_mismatch' in result['membership']['gaps']
        return
    if damage == 'duplicate-member':
        packet['membership']['members'][1] = deepcopy(packet['membership']['members'][0])
        result = sglang_reuse_a_cohort_admission(spec, packet)
        assert not result['membership']['current_membership_metadata_consistent']
        return
    if damage == 'bad-unit':
        packet['effective_limits']['limits']['max_prompt_tokens']['unit'] = 'bytes'
    elif damage == 'bool-cost':
        packet['cumulative_cost']['members'][0]['cumulative_cpu_cost_ns'] = True
    elif damage == 'unknown-field':
        packet['cumulative_cost']['members'][0]['native_token_body'] = 'OWN-NEVER-READ'
    elif damage == 'not-current':
        packet['membership']['members'][0]['expires_ns'] = packet['membership']['observed_ns']
    elif damage == 'scope-limit-mismatch':
        packet['effective_limits']['limits']['max_prompt_tokens']['value'] = 4
    if damage in {'not-current', 'scope-limit-mismatch'}:
        result = sglang_reuse_a_cohort_admission(spec, packet)
        if damage == 'not-current':
            assert 'budget_current_membership_not_current_at_observation' in result['membership']['gaps']
        else:
            assert 'budget_effective_limit_receipt_scope_mismatch' in result['effective_limits']['gaps']
            assert not result['effective_limits']['effective_limits_admitted']
    else:
        with pytest.raises(ValueError):
            sglang_reuse_a_cohort_admission(spec, packet)


@pytest.mark.parametrize('version', VERSIONS)
def test_analysis_merges_admission_and_keeps_scope_incomplete(version):
    spec = scope(version); packet = admission(version)
    result = sglang_reuse_a_budget_analysis([], spec, admission=packet)
    assert result['admission']['membership']['current_membership_metadata_consistent']
    assert result['actual_cumulative_gpu_cost_ns'] == 0
    assert result['fairness_comparison']['metric'] == 'cumulative_cpu_cost_ns'
    assert result['boundary_scenario_evaluation']['normal']['state'] == 'metadata_consistent'
    assert result['activation_scope_complete'] is False
    assert result['activation_violations'] == []
    assert 'budget_field_admission_or_enforcement_unverified' in result['activation_missing']
    assert 'budget_actual_cumulative_cost_unobserved' in result['activation_missing']
    assert 'budget_fairness_and_normal_boundary_comparison_unprovided' not in result['activation_missing']
    old = sglang_reuse_a_budget_analysis([], spec)
    assert 'budget_effective_policy_and_membership_receipt_admission_unverified' in old['activation_missing']
    assert old['admission'] is None


@pytest.mark.parametrize('version', VERSIONS)
def test_executor_accepts_only_an_optional_strict_admission_and_never_promotes(tmp_path, version):
    from guard.models import Ref, ExecStatus, DataOrigin
    from guard_sglang.native_a.sglang_reuse_a_cohort_budget import SglangReuseACohortBudgetExecutor
    spec = scope(version); packet = admission(version); values = {'buffer_max_write_bytes': None}
    check = types.SimpleNamespace(id='LIF-03', executor='stream_buffer', challenge_steps=['EXAMPLE boundary'])
    env = types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang', version=version),
        ref=lambda: Ref.model_validate(spec['environment_ref']))
    capture = {'schema': 'guard-sglang-cohort-budget-capture/1',
        'scope_sha256': sha256_hex(canonical_json(spec)),
        'policy_values_sha256': sha256_hex(canonical_json(values)), 'data_origin': 'EXAMPLE',
        'records': [], 'admission': packet, 'producer_authenticated': False,
        'whole_scope_complete': False}
    executor = SglangReuseACohortBudgetExecutor(spec,
        policy_values_sha256=sha256_hex(canonical_json(values)),
        collector=lambda prepared: canonical_json(capture))
    draft = executor.run(check, env, values, None, tmp_path / 'draft')
    analysis = __import__('json').loads((tmp_path / 'draft' / 'sglang_cohort_budget.analysis.json').read_bytes())
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert analysis['admission']['scope_sha256'] == sha256_hex(canonical_json(spec))
    assert analysis['activation_scope_complete'] is False
    assert draft.observations['activation_scope_complete'].value is False
    assert draft.config['cohort_admission_sha256'] == sha256_hex(canonical_json(packet))
    assert validate_budget_admission(spec, packet) == packet
    capture['unexpected_authority'] = True
    with pytest.raises(ValueError, match='SGLANG_BUDGET_CAPTURE_SCOPE_INVALID'):
        executor.run(check, env, values, None, tmp_path / 'changed')
    assert not (tmp_path / 'changed').exists()
