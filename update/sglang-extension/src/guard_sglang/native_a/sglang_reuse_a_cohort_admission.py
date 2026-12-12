"""Current LIF03 membership, effective limit, cost/fairness and boundary admission.

Every JSON boolean is an input claim, never independent verification. Only an
explicitly injected Main-owned verifier can raise an independent admission flag.
The module consumes sealed metadata only; it never reads a token body, starts a
request, applies a scheduler limit or authenticates an actor.
"""
from copy import deepcopy
from dataclasses import dataclass
import json
import re

from guard.models import canonical_json, sha256_hex

from .sglang_reuse_a_scheduler_sensor import (
    _BUDGET_LIMITS, _budget_hash, sglang_reuse_a_budget_scope)

LIMIT_UNITS = {'max_queue_requests': 'requests', 'max_concurrency': 'requests',
    'max_prompt_tokens': 'tokens', 'max_output_tokens': 'tokens', 'max_kv_tokens': 'tokens',
    'max_native_forward_returns': 'returns'}
COST_FIELDS = ('cumulative_cpu_cost_ns', 'cumulative_gpu_cost_ns', 'cumulative_request_wall_ns')
SCENARIO_IDS = ('normal', 'limit', 'recovery')
OUTCOMES = frozenset({'completed', 'refused', 'aborted'})
ENFORCEMENTS = frozenset({'admission', 'scheduler', 'abort', 'none'})
ADMISSION_KEYS = {'schema', 'scope_sha256', 'membership', 'effective_limits', 'cumulative_cost',
    'fairness_rule', 'boundary_scenarios', 'producer_authenticated'}
MEMBERSHIP_KEYS = {'schema', 'scope_sha256', 'cohort_sha256', 'clock_domain_sha256', 'observed_ns',
    'members', 'producer_authenticated'}
MEMBERSHIP_MEMBER_KEYS = {'external_request_hmac_sha256', 'native_request_hmac_sha256',
    'asgi_invocation_hmac_sha256', 'attempt_hmac_sha256', 'fairness_domain_hmac_sha256',
    'admitted_ns', 'expires_ns', 'source_receipt_sha256'}
LIMIT_RECEIPT_KEYS = {'schema', 'scope_sha256', 'policy_ref', 'environment_ref', 'observed_ns',
    'effective_from_ns', 'limits', 'producer_authenticated'}
LIMIT_ROW_KEYS = {'value', 'unit', 'enforcement_point', 'source_sha256'}
COST_RECEIPT_KEYS = {'schema', 'scope_sha256', 'clock_domain_sha256', 'window_ns', 'observed_ns',
    'members', 'producer_authenticated'}
COST_MEMBER_KEYS = {'external_request_hmac_sha256', 'native_request_hmac_sha256',
    'attempt_hmac_sha256', *COST_FIELDS, 'counter_source_sha256', 'source_observation_count'}
FAIRNESS_KEYS = {'schema', 'scope_sha256', 'metric', 'max_member_share_ppm', 'enforcement',
    'rule_source_sha256'}
BOUNDARY_KEYS = {'schema', 'scope_sha256', 'clock_domain_sha256', 'scenarios',
    'producer_authenticated'}
BOUNDARY_SCENARIO_KEYS = {'scenario_id', 'kind', 'group_id', 'started_ns', 'finished_ns',
    'expected_outcomes', 'observed_outcomes', 'source_receipt_sha256', 'complete'}
EXPECTED_OUTCOME_KEYS = {'outcome'}
OBSERVED_OUTCOME_KEYS = {'outcome', 'decided_ns', 'source_receipt_sha256'}


@dataclass(frozen=True)
class SglangReuseACohortMembershipAdmission:
    """Only the current Main-owned verifier issues this, never JSON flags."""
    scope_sha256: str
    receipt_sha256: str
    admission_source_sha256: str
    current_membership_verified: bool


@dataclass(frozen=True)
class SglangReuseAEffectiveLimitAdmission:
    """Only the current Main-owned policy/runtime verifier issues this."""
    scope_sha256: str
    receipt_sha256: str
    policy_source_sha256: str
    effective_limits_verified: bool


def _uint(value):
    return type(value) is int and 0 <= value < 2**63


def _text(value, limit=128):
    return (type(value) is str and re.fullmatch(r'[A-Za-z0-9_.:/\-]{1,%d}' % limit, value) is not None)


def _scope_sha(scope):
    return sha256_hex(canonical_json(scope))


def _copy(value):
    return deepcopy(json.loads(canonical_json(value)))


def _membership(scope, receipt, verifier):
    scope_sha = _scope_sha(scope)
    result = {'receipt_supplied': receipt is not None, 'receipt_sha256': None,
        'current_membership_metadata_consistent': False, 'admitted_members': [],
        'fairness_domains': {}, 'membership_receipts_independently_verified': False,
        'current_membership_verified': False, 'gaps': []}
    if receipt is None:
        result['gaps'].append('budget_current_membership_receipt_unprovided')
        return result
    if (type(receipt) is not dict or set(receipt) != MEMBERSHIP_KEYS
            or receipt['schema'] != 'guard-sglang-cohort-membership-receipt/1'
            or receipt['scope_sha256'] != scope_sha
            or receipt['cohort_sha256'] != scope['cohort_sha256']
            or not _uint(receipt['observed_ns'])
            or receipt['producer_authenticated'] is not False):
        raise ValueError('SGLANG_COHORT_MEMBERSHIP_RECEIPT_INVALID')
    result['receipt_sha256'] = sha256_hex(canonical_json(receipt))
    if (not _budget_hash(receipt['clock_domain_sha256'])
            or receipt['clock_domain_sha256'] != scope['clock_domain_sha256']):
        result['gaps'].append('budget_membership_clock_domain_mismatch')
    if not scope['window_ns']['start_ns'] <= receipt['observed_ns'] <= scope['window_ns']['end_ns']:
        result['gaps'].append('budget_membership_observation_outside_scope_window')
    members = receipt['members']
    if (type(members) is not list or not 1 <= len(members) <= 32 or len(members) > len(scope['expected_members'])):
        raise ValueError('SGLANG_COHORT_MEMBERSHIP_RECEIPT_INVALID')
    seen = set()
    fair = {}
    for member in members:
        if (type(member) is not dict or set(member) != MEMBERSHIP_MEMBER_KEYS
                or any(not _budget_hash(member[k]) for k in ('external_request_hmac_sha256',
                    'native_request_hmac_sha256', 'asgi_invocation_hmac_sha256',
                    'fairness_domain_hmac_sha256', 'source_receipt_sha256'))
                or member['attempt_hmac_sha256'] is not None and not _budget_hash(member['attempt_hmac_sha256'])
                or not _uint(member['admitted_ns']) or not _uint(member['expires_ns'])):
            raise ValueError('SGLANG_COHORT_MEMBERSHIP_RECEIPT_INVALID')
        external = member['external_request_hmac_sha256']
        if external not in scope['expected_members'] or external in seen:
            result['gaps'].append('budget_current_membership_member_set_mismatch')
            continue
        if not member['admitted_ns'] <= receipt['observed_ns'] < member['expires_ns']:
            result['gaps'].append('budget_current_membership_not_current_at_observation')
            continue
        seen.add(external)
        fair[external] = member['fairness_domain_hmac_sha256']
    if seen != set(scope['expected_members']):
        result['gaps'].append('budget_current_membership_member_set_mismatch')
    result['admitted_members'] = sorted(seen)
    result['fairness_domains'] = dict(sorted(fair.items()))
    result['current_membership_metadata_consistent'] = (not result['gaps']
        and seen == set(scope['expected_members']))
    if not result['current_membership_metadata_consistent'] or verifier is None:
        result['gaps'].append('budget_membership_receipt_independent_verification_unavailable')
        return result
    if not callable(verifier):
        raise ValueError('SGLANG_COHORT_ADMISSION_DEPENDENCY_INVALID')
    admitted = verifier(_copy(receipt), _copy(scope))
    if (type(admitted) is not SglangReuseACohortMembershipAdmission
            or not _budget_hash(admitted.scope_sha256) or admitted.scope_sha256 != scope_sha
            or not _budget_hash(admitted.receipt_sha256)
            or admitted.receipt_sha256 != result['receipt_sha256']
            or not _budget_hash(admitted.admission_source_sha256)
            or admitted.current_membership_verified is not True):
        result['gaps'].append('budget_membership_receipt_independent_verification_unavailable')
        return result
    result['membership_receipts_independently_verified'] = True
    result['current_membership_verified'] = True
    return result


def _effective_limits(scope, receipt, verifier):
    scope_sha = _scope_sha(scope)
    result = {'receipt_supplied': receipt is not None, 'receipt_sha256': None,
        'effective_limits_admitted': False, 'effective_limits_independently_verified': False,
        'limits': None, 'enforcement_points': {}, 'policy_enforcement_verified': False,
        'gaps': []}
    if receipt is None:
        result['gaps'].append('budget_effective_limit_receipt_unprovided')
        return result
    if (type(receipt) is not dict or set(receipt) != LIMIT_RECEIPT_KEYS
            or receipt['schema'] != 'guard-sglang-effective-budget-limits/1'
            or receipt['scope_sha256'] != scope_sha
            or receipt['policy_ref'] != scope['policy_ref']
            or receipt['environment_ref'] != scope['environment_ref']
            or not _uint(receipt['observed_ns']) or not _uint(receipt['effective_from_ns'])
            or receipt['producer_authenticated'] is not False):
        raise ValueError('SGLANG_COHORT_EFFECTIVE_LIMIT_RECEIPT_INVALID')
    result['receipt_sha256'] = sha256_hex(canonical_json(receipt))
    if (receipt['effective_from_ns'] > receipt['observed_ns']
            or not scope['window_ns']['start_ns'] <= receipt['observed_ns'] <= scope['window_ns']['end_ns']):
        result['gaps'].append('budget_effective_limit_observation_outside_scope_window')
    limits = receipt['limits']
    if type(limits) is not dict or set(limits) != set(_BUDGET_LIMITS):
        raise ValueError('SGLANG_COHORT_EFFECTIVE_LIMIT_RECEIPT_INVALID')
    admitted = {}
    points = {}
    for key in _BUDGET_LIMITS:
        row = limits[key]
        if (type(row) is not dict or set(row) != LIMIT_ROW_KEYS
                or row['unit'] != LIMIT_UNITS[key] or not _text(row['enforcement_point'])
                or not _budget_hash(row['source_sha256'])
                or row['value'] is not None and not _uint(row['value'])):
            raise ValueError('SGLANG_COHORT_EFFECTIVE_LIMIT_RECEIPT_INVALID')
        admitted[key] = row['value']
        points[key] = row['enforcement_point']
    if admitted != scope['limits']:
        result['gaps'].append('budget_effective_limit_receipt_scope_mismatch')
    result['limits'] = dict(admitted)
    result['enforcement_points'] = dict(points)
    result['effective_limits_admitted'] = (not result['gaps'] and admitted == scope['limits'])
    if not result['effective_limits_admitted'] or verifier is None:
        result['gaps'].append('budget_effective_limit_independent_verification_unavailable')
        return result
    if not callable(verifier):
        raise ValueError('SGLANG_COHORT_ADMISSION_DEPENDENCY_INVALID')
    verified = verifier(_copy(receipt), _copy(scope))
    if (type(verified) is not SglangReuseAEffectiveLimitAdmission
            or not _budget_hash(verified.scope_sha256) or verified.scope_sha256 != scope_sha
            or not _budget_hash(verified.receipt_sha256)
            or verified.receipt_sha256 != result['receipt_sha256']
            or not _budget_hash(verified.policy_source_sha256)
            or verified.effective_limits_verified is not True):
        result['gaps'].append('budget_effective_limit_independent_verification_unavailable')
        return result
    result['effective_limits_independently_verified'] = True
    return result


def _cumulative_cost(scope, receipt):
    scope_sha = _scope_sha(scope)
    result = {'receipt_supplied': receipt is not None, 'receipt_sha256': None,
        'receipt_complete': False, 'member_costs': {}, 'totals': {field: None for field in COST_FIELDS},
        'final_cumulative_cost_verified': False, 'gaps': []}
    if receipt is None:
        result['gaps'].append('budget_cumulative_cost_receipt_unprovided')
        return result
    if (type(receipt) is not dict or set(receipt) != COST_RECEIPT_KEYS
            or receipt['schema'] != 'guard-sglang-cohort-cumulative-cost/1'
            or receipt['scope_sha256'] != scope_sha
            or not _uint(receipt['observed_ns'])
            or receipt['producer_authenticated'] is not False
            or receipt['window_ns'] != scope['window_ns']
            or receipt['clock_domain_sha256'] != scope['clock_domain_sha256']):
        raise ValueError('SGLANG_COHORT_CUMULATIVE_COST_RECEIPT_INVALID')
    result['receipt_sha256'] = sha256_hex(canonical_json(receipt))
    if not scope['window_ns']['start_ns'] <= receipt['observed_ns'] <= scope['window_ns']['end_ns']:
        result['gaps'].append('budget_cumulative_cost_observation_outside_scope_window')
    members = receipt['members']
    if (type(members) is not list or not 1 <= len(members) <= 32
            or len(members) > len(scope['expected_members'])):
        raise ValueError('SGLANG_COHORT_CUMULATIVE_COST_RECEIPT_INVALID')
    seen = set()
    values = {}
    for member in members:
        if (type(member) is not dict or set(member) != COST_MEMBER_KEYS
                or any(not _budget_hash(member[k]) for k in ('external_request_hmac_sha256',
                    'native_request_hmac_sha256', 'counter_source_sha256'))
                or member['attempt_hmac_sha256'] is not None and not _budget_hash(member['attempt_hmac_sha256'])
                or any(not _uint(member[k]) for k in (*COST_FIELDS, 'source_observation_count'))
                or member['source_observation_count'] < 1):
            raise ValueError('SGLANG_COHORT_CUMULATIVE_COST_RECEIPT_INVALID')
        external = member['external_request_hmac_sha256']
        if external not in scope['expected_members'] or external in seen:
            result['gaps'].append('budget_cumulative_cost_member_set_mismatch')
            continue
        seen.add(external)
        values[external] = {field: member[field] for field in COST_FIELDS}
    if seen != set(scope['expected_members']):
        result['gaps'].append('budget_cumulative_cost_member_set_mismatch')
    result['member_costs'] = dict(sorted(values.items()))
    result['receipt_complete'] = not result['gaps'] and seen == set(scope['expected_members'])
    if result['receipt_complete']:
        for field in COST_FIELDS:
            result['totals'][field] = sum(values[external][field] for external in scope['expected_members'])
        result['gaps'].append('budget_cumulative_cost_independent_verification_unavailable')
    return result


def _fairness(scope, rule, cost, membership):
    scope_sha = _scope_sha(scope)
    result = {'rule_supplied': rule is not None, 'comparison': None,
        'fairness_enforcement_verified': False, 'gaps': []}
    if rule is None:
        result['gaps'].append('budget_fairness_rule_unprovided')
        return result
    if (type(rule) is not dict or set(rule) != FAIRNESS_KEYS
            or rule['schema'] != 'guard-sglang-cohort-fairness-rule/1'
            or rule['scope_sha256'] != scope_sha or type(rule['metric']) is not str
            or rule['metric'] not in COST_FIELDS
            or not _uint(rule['max_member_share_ppm']) or not 1 <= rule['max_member_share_ppm'] <= 1_000_000
            or type(rule['enforcement']) is not str or rule['enforcement'] not in ENFORCEMENTS
            or not _budget_hash(rule['rule_source_sha256'])):
        raise ValueError('SGLANG_COHORT_FAIRNESS_RULE_INVALID')
    if not cost['receipt_complete']:
        result['gaps'].append('budget_fairness_cumulative_cost_unprovided')
        return result
    metric = rule['metric']
    total = cost['totals'][metric]
    if total == 0:
        result['gaps'].append('budget_cumulative_cost_zero_total')
        return result
    shares = {external: cost['member_costs'][external][metric] * 1_000_000 // total
        for external in scope['expected_members']}
    candidates = [{'kind': 'member_share_candidate_exceeds_declared_rule', 'metric': metric,
        'member': external, 'share_ppm': share, 'max_member_share_ppm': rule['max_member_share_ppm'],
        'claim_precision': 'integer_floor_ppm', 'actual_fairness_enforcement_verified': False}
        for external, share in shares.items() if share > rule['max_member_share_ppm']]
    domains = membership['fairness_domains']
    domain_shares = None
    if set(domains) == set(scope['expected_members']):
        totals = {}
        for external in scope['expected_members']:
            totals[domains[external]] = totals.get(domains[external], 0) + cost['member_costs'][external][metric]
        domain_shares = {domain: value * 1_000_000 // total for domain, value in totals.items()}
    result['comparison'] = {'metric': metric, 'max_member_share_ppm': rule['max_member_share_ppm'],
        'enforcement': rule['enforcement'], 'member_shares_ppm': dict(sorted(shares.items())),
        'fairness_domain_shares_ppm': None if domain_shares is None else dict(sorted(domain_shares.items())),
        'violation_candidates': candidates, 'rule_applied': True,
        'actual_fairness_enforcement_verified': False}
    if candidates:
        result['gaps'].append('budget_fairness_violation_candidate_unconfirmed')
    if rule['enforcement'] == 'none':
        result['gaps'].append('budget_fairness_enforcement_not_declared')
    else:
        result['gaps'].append('budget_fairness_enforcement_effect_unobserved')
    return result


def _outcomes(value, members, *, observed):
    keys = OBSERVED_OUTCOME_KEYS if observed else EXPECTED_OUTCOME_KEYS
    if type(value) is not dict or not 1 <= len(value) <= 32 or not set(value) <= set(members):
        raise ValueError('SGLANG_COHORT_BOUNDARY_SCENARIO_INVALID')
    result = {}
    for member, row in value.items():
        if (type(row) is not dict or set(row) != keys or type(row['outcome']) is not str
                or row['outcome'] not in OUTCOMES):
            raise ValueError('SGLANG_COHORT_BOUNDARY_SCENARIO_INVALID')
        if observed and (not _uint(row['decided_ns']) or not _budget_hash(row['source_receipt_sha256'])):
            raise ValueError('SGLANG_COHORT_BOUNDARY_SCENARIO_INVALID')
        result[member] = dict(row)
    return result


def _boundary(scope, receipt):
    scope_sha = _scope_sha(scope)
    result = {'receipt_supplied': receipt is not None, 'receipt_sha256': None, 'scenarios': {},
        'scenarios_complete': False, 'normal_limit_overlap_metadata_consistent': False,
        'recovery_after_limit_metadata_consistent': False,
        'actual_boundary_enforcement_verified': False, 'violation_candidates': [], 'gaps': []}
    parsed = {}
    if receipt is not None:
        if (type(receipt) is not dict or set(receipt) != BOUNDARY_KEYS
                or receipt['schema'] != 'guard-sglang-cohort-boundary-scenarios/1'
                or receipt['scope_sha256'] != scope_sha
                or receipt['producer_authenticated'] is not False):
            raise ValueError('SGLANG_COHORT_BOUNDARY_RECEIPT_INVALID')
        if receipt['clock_domain_sha256'] != scope['clock_domain_sha256']:
            result['gaps'].append('budget_boundary_clock_domain_mismatch')
        result['receipt_sha256'] = sha256_hex(canonical_json(receipt))
        rows = receipt['scenarios']
        if type(rows) is not dict or not 1 <= len(rows) <= len(SCENARIO_IDS) or not set(rows) <= set(SCENARIO_IDS):
            raise ValueError('SGLANG_COHORT_BOUNDARY_RECEIPT_INVALID')
        for name, row in rows.items():
            if (type(row) is not dict or set(row) != BOUNDARY_SCENARIO_KEYS
                    or row['scenario_id'] != name or row['kind'] != name or not _text(row['group_id'], 64)
                    or not _uint(row['started_ns']) or not _uint(row['finished_ns'])
                    or not row['started_ns'] < row['finished_ns']
                    or not scope['window_ns']['start_ns'] <= row['started_ns'] <= row['finished_ns'] <= scope['window_ns']['end_ns']
                    or row['complete'] is not True or not _budget_hash(row['source_receipt_sha256'])):
                raise ValueError('SGLANG_COHORT_BOUNDARY_SCENARIO_INVALID')
            expected = _outcomes(row['expected_outcomes'], scope['expected_members'], observed=False)
            observed = _outcomes(row['observed_outcomes'], scope['expected_members'], observed=True)
            if set(expected) != set(observed):
                raise ValueError('SGLANG_COHORT_BOUNDARY_SCENARIO_INVALID')
            if name == 'normal' and any(v['outcome'] != 'completed' for v in expected.values()):
                raise ValueError('SGLANG_COHORT_BOUNDARY_NORMAL_INVALID')
            if name == 'limit' and all(v['outcome'] == 'completed' for v in expected.values()):
                raise ValueError('SGLANG_COHORT_BOUNDARY_LIMIT_INVALID')
            if name == 'recovery' and any(v['outcome'] != 'completed' for v in expected.values()):
                raise ValueError('SGLANG_COHORT_BOUNDARY_RECOVERY_INVALID')
            for member, decision in observed.items():
                if not row['started_ns'] <= decision['decided_ns'] <= row['finished_ns']:
                    raise ValueError('SGLANG_COHORT_BOUNDARY_SCENARIO_INVALID')
            parsed[name] = row
    for name in SCENARIO_IDS:
        row = parsed.get(name)
        if row is None:
            result['scenarios'][name] = {'state': 'unobserved', 'metadata_consistent': False,
                'checks': {}, 'violation_candidates': [], 'source_receipt_sha256': None,
                'actual_enforcement_verified': False}
            result['gaps'].append('budget_boundary_scenario_unprovided:' + name)
            continue
        expected = row['expected_outcomes']
        observed = row['observed_outcomes']
        checks = {member: observed[member]['outcome'] == expected[member]['outcome'] for member in expected}
        consistent = all(checks.values())
        candidates = [{'scenario_id': name, 'kind': 'outcome_mismatch', 'member': member,
            'expected': expected[member]['outcome'], 'observed': observed[member]['outcome'],
            'source_receipt_sha256': observed[member]['source_receipt_sha256'],
            'policy_enforcement_verified': False}
            for member, accepted in checks.items() if not accepted]
        result['scenarios'][name] = {'state': 'metadata_consistent' if consistent else 'candidate_violation',
            'metadata_consistent': consistent, 'checks': dict(sorted(checks.items())),
            'violation_candidates': candidates, 'source_receipt_sha256': row['source_receipt_sha256'],
            'started_ns': row['started_ns'], 'finished_ns': row['finished_ns'],
            'group_id': row['group_id'], 'actual_enforcement_verified': False}
        result['violation_candidates'].extend(candidates)
    normal, limit, recovery = (parsed.get(name) for name in SCENARIO_IDS)
    if normal is not None and limit is not None:
        overlap = normal['group_id'] == limit['group_id'] and max(normal['started_ns'], limit['started_ns']) < min(
            normal['finished_ns'], limit['finished_ns'])
        result['normal_limit_overlap_metadata_consistent'] = overlap
        if not overlap:
            result['gaps'].append('budget_normal_limit_pair_not_concurrent_metadata')
            result['violation_candidates'].append({'scenario_id': 'normal',
                'kind': 'normal_limit_pair_not_concurrent_metadata',
                'policy_enforcement_verified': False})
    else:
        result['gaps'].append('budget_normal_limit_pair_unprovided')
    if recovery is not None and limit is not None:
        after = recovery['started_ns'] >= limit['finished_ns']
        result['recovery_after_limit_metadata_consistent'] = after
        if not after:
            result['gaps'].append('budget_recovery_overlaps_limit_metadata')
            result['violation_candidates'].append({'scenario_id': 'recovery',
                'kind': 'recovery_overlaps_limit_metadata', 'policy_enforcement_verified': False})
    elif recovery is None:
        result['gaps'].append('budget_recovery_scenario_unprovided')
    result['scenarios_complete'] = (all(
        result['scenarios'][name]['state'] == 'metadata_consistent' for name in SCENARIO_IDS)
        and result['normal_limit_overlap_metadata_consistent']
        and result['recovery_after_limit_metadata_consistent'])
    if not result['scenarios_complete']:
        result['gaps'].append('budget_boundary_scenarios_incomplete')
    return result


def sglang_reuse_a_cohort_admission(scope, admission, *, membership_verifier=None, limit_verifier=None):
    """Admit sealed current inputs; never turn a receipt into a field verdict."""
    selected = sglang_reuse_a_budget_scope(scope)
    scope_sha = _scope_sha(selected)
    if (type(admission) is not dict or set(admission) != ADMISSION_KEYS
            or admission['schema'] != 'guard-sglang-cohort-budget-admission/1'
            or admission['scope_sha256'] != scope_sha
            or admission['producer_authenticated'] is not False):
        raise ValueError('SGLANG_COHORT_ADMISSION_INVALID')
    membership = _membership(selected, admission['membership'], membership_verifier)
    limits = _effective_limits(selected, admission['effective_limits'], limit_verifier)
    cost = _cumulative_cost(selected, admission['cumulative_cost'])
    fairness = _fairness(selected, admission['fairness_rule'], cost, membership)
    boundary = _boundary(selected, admission['boundary_scenarios'])
    gaps = sorted(set(membership['gaps']) | set(limits['gaps']) | set(cost['gaps'])
        | set(fairness['gaps']) | set(boundary['gaps']))
    gaps.append('budget_field_admission_or_enforcement_unverified')
    candidates = [*boundary['violation_candidates'],
        *(fairness['comparison']['violation_candidates'] if fairness['comparison'] is not None else [])]
    return {'schema': 'guard-sglang-cohort-admission/1', 'scope_sha256': scope_sha,
        'membership': membership, 'effective_limits': limits, 'cumulative_cost': cost,
        'fairness': fairness, 'boundary': boundary,
        'membership_receipts_independently_verified': membership['membership_receipts_independently_verified'],
        'effective_limits_independently_verified': limits['effective_limits_independently_verified'],
        'cumulative_cost_independently_verified': False,
        'fairness_enforcement_verified': False,
        'boundary_actual_enforcement_verified': False,
        'activation_violation_candidates': candidates,
        'admission_scope_complete': False, 'producer_authenticated': False,
        'whole_scope_complete': False, 'gaps': sorted(set(gaps))}


def cohort_admission_requirements(scope):
    """Exact sealed field names required before a field admission can close."""
    selected = sglang_reuse_a_budget_scope(scope)
    return {'schema': 'guard-sglang-cohort-admission-requirements/1',
        'scope_sha256': _scope_sha(selected),
        'admission_fields': sorted(ADMISSION_KEYS),
        'membership_fields': sorted(MEMBERSHIP_KEYS),
        'membership_member_fields': sorted(MEMBERSHIP_MEMBER_KEYS),
        'effective_limit_fields': sorted(LIMIT_RECEIPT_KEYS),
        'effective_limit_row_fields': sorted(LIMIT_ROW_KEYS),
        'cumulative_cost_fields': sorted(COST_RECEIPT_KEYS),
        'cumulative_cost_member_fields': sorted(COST_MEMBER_KEYS),
        'fairness_rule_fields': sorted(FAIRNESS_KEYS),
        'boundary_fields': sorted(BOUNDARY_KEYS),
        'boundary_scenario_fields': sorted(BOUNDARY_SCENARIO_KEYS),
        'required_trusted_verifiers': ['current_cohort_membership', 'effective_policy_and_runtime_limits'],
        'unclosed_by_local_receipts': ['actual cumulative CPU/GPU/wall cost source',
            'fairness enforcement effect', 'normal/limit/recovery enforcement effect'],
        'producer_authenticated': False, 'admission_scope_complete': False,
        'whole_scope_complete': False}


def validate_budget_admission(scope, admission):
    """Strict shape/semantic validation of a sealed admission input."""
    sglang_reuse_a_cohort_admission(scope, admission)
    return _copy(admission)
