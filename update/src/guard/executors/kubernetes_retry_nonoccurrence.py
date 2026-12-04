"""LIF-12 on the engine path: engine request assignments per client call.

Runs the closed REQ-12 procedure (two normal calls sharing one external ID, a
client disconnect and its replacement sharing another, one call after) on the
campaign's single engine boot, and counts the engine-side input assignments
linked to each external ID.  An engine automatic retry would appear as more
assignments than client calls (2026-11-30 user decision, option 2).

Scope: retries inside the engine for the normal and client-close triggers only.
Retries by an app, SDK or Gateway outside the engine, retries that take a new
external ID, timeout or server-failure triggers, overlap, remaining work and
cost are not observed here and stay out of the verdict.
"""
from __future__ import annotations

import re

from guard.configuration import RETRY_NONOCCURRENCE_OPTION
from . import retry_record_contract as contract
from .kubernetes_request_attempts import CASES, KubernetesRequestAttemptsExecutor
from .kubernetes_request_termination import _time

_BOUND = ('environment_sha256', 'target_sha256', 'validity_start', 'validity_end')
_DECLARED_KEYS = {'retry_policy_mode', contract.DECISION_KEY, 'retry_max_record_delay_ms'}
POLICY_KEYS = frozenset({*(f'retry_{name}' for name in _BOUND), *_DECLARED_KEYS})
SCOPE = ('engine request assignments per client call of the closed REQ-12 procedure; '
         'retries outside the engine, under a new external ID, or for timeout/server-failure triggers are not observed')


def validate_declared_policy(values):
    if (type(values) is not dict or set(values) != _DECLARED_KEYS or type(values['retry_policy_mode']) is not str
            or values['retry_policy_mode'] not in contract.MODES
            or not contract.uint(values['retry_max_record_delay_ms'], 600000)):
        raise ValueError('RETRY_NONOCCURRENCE_POLICY_INVALID')
    contract.validate_limits(values[contract.DECISION_KEY])


def normalize_policy(values):
    try:
        if type(values) is not dict or set(values) != POLICY_KEYS:
            raise ValueError
        if any(type(values[k]) is not str or re.fullmatch(r'[0-9a-f]{64}', values[k]) is None
               for k in ('retry_environment_sha256', 'retry_target_sha256')):
            raise ValueError
        validate_declared_policy({key: values[key] for key in _DECLARED_KEYS})
        start, end = (_time(values[k]) for k in ('retry_validity_start', 'retry_validity_end'))
        if not 0 < (end - start).total_seconds() <= 600:
            raise ValueError
        return start, end
    except (KeyError, TypeError, ValueError):
        raise ValueError('RETRY_NONOCCURRENCE_POLICY_INVALID') from None


def attempt_values(values):
    """The REQ-12 procedure's own policy shape, from this check's bound values."""
    return {f'attempt_{name}': values[f'retry_{name}'] for name in _BOUND}


def judge_inputs(trials, match_rows, *, mode, limits, gap):
    """Pure projection of the observed counts onto the pack's activation_* observations."""
    groups = {}
    for trial in trials:
        if not trial.get('attempted') or trial.get('external_request_sha256') is None:
            continue
        group = groups.setdefault(trial['external_request_sha256'], {'cases': [], 'rows': set()})
        group['cases'].append(trial['case_id'])
        group['rows'].update(tuple(row) for row in match_rows.get(trial['case_id'], ()))
    per_call = 1 if mode == 'FORBID' else limits.get('max_attempts')
    steps, violations, missing = [], [], []
    for external, group in sorted(groups.items()):
        calls, assigned = len(group['cases']), len(group['rows'])
        step = {'external_request_sha256': external, 'cases': sorted(group['cases']), 'client_calls': calls,
                'engine_assignments': assigned, 'attempts_per_call_limit': per_call}
        steps.append(step)
        if per_call is not None and assigned > calls * per_call:
            violations.append({**step, 'kind': 'ENGINE_ASSIGNMENTS_EXCEED_CLIENT_CALLS', 'policy_mode': mode})
        elif assigned < calls:
            missing.append({'kind': 'ENGINE_ASSIGNMENT_UNOBSERVED', 'cases': step['cases']})
    attempted = {case for group in groups.values() for case in group['cases']}
    for case in CASES:
        if 'req12-' + case not in attempted:
            missing.append({'kind': 'CLIENT_CALL_NOT_ATTEMPTED', 'cases': ['req12-' + case]})
    if mode != 'FORBID':
        # Allowed retries need overlap, remaining-work and cost evidence this path does not collect.
        missing.append({'kind': 'RETRY_ALLOWED_LIMITS_UNOBSERVED' if mode == 'ALLOW' else 'RETRY_POLICY_UNRESOLVED',
                        'cases': []})
    if gap:
        missing.append({'kind': 'ENGINE_OBSERVATION_INCOMPLETE', 'cases': []})
    return {'activation_steps': steps, 'activation_violations': violations, 'activation_missing': missing,
            'activation_scope_complete': not missing}


class KubernetesRetryNonoccurrenceExecutor(KubernetesRequestAttemptsExecutor):
    version = '0.3.0+retry-nonoccurrence'
    check_id = 'LIF-12'
    collection_profile = contract.PROFILE
    policy_prefix = 'retry'
    policy_normalizer = staticmethod(normalize_policy)
    configuration_keys = KubernetesRequestAttemptsExecutor.configuration_keys | {RETRY_NONOCCURRENCE_OPTION}

    def validate_policy(self, check, values):
        if (check.id != self.check_id or getattr(check, 'collection_profile', None) != self.collection_profile
                or self.cfg.get(RETRY_NONOCCURRENCE_OPTION) is not True or 'retry_scope' in self.cfg):
            raise ValueError('RETRY_PROFILE_UNSUPPORTED')
        normalize_policy(values)

    def collect(self, ctx):
        values = ctx.policy_values
        ctx.policy_values = attempt_values(values)
        try:
            observed, normal, challenges, summary = super().collect(ctx)
        finally:
            ctx.policy_values = values
        projected = summary.get('native_projection') or {}
        result = judge_inputs(observed['request_attempt_trials']['value'], projected.get('match_rows', {}),
                              mode=values['retry_policy_mode'], limits=values[contract.DECISION_KEY],
                              gap=bool(ctx._termination_gap))
        summary = {**summary, 'profile': self.collection_profile, 'scope': SCOPE,
                   'fixture': {'profile': self.collection_profile}, 'retry_nonoccurrence': result}
        normal = {**normal, 'detail': 'Two explicit calls share an external ID; each must reach the engine once.'}
        return {k: {'value': v, 'collected': True} for k, v in result.items()}, normal, challenges, summary
