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

Retry subjects (2026-12-04 user decision): the engine subject is observed (assignments
per call) with its source basis (verified engine MODULE rows); Gateway, SDK and app are
read from the enterprise declaration named by `retry_subjects` (forbidden or not
configured, DECLARED, `retry_subjects.validate`). Without a valid declaration the scope
stays incomplete and the subject step is not attempted.
"""
from __future__ import annotations

import re

from guard.configuration import RETRY_NONOCCURRENCE_OPTION
from . import declared_record_absence
from . import retry_record_contract as contract
from . import retry_subjects
from .kubernetes_request_attempts import CASES, KubernetesRequestAttemptsExecutor
from .kubernetes_request_termination import _time

# Executor setting: path of the enterprise retry-subject declaration (`retry_subjects.SCHEMA`).
SUBJECTS_KEY = 'retry_subjects'
_BOUND = ('environment_sha256', 'target_sha256', 'validity_start', 'validity_end')
POLICY_KEYS = frozenset({*(f'retry_{name}' for name in _BOUND), 'retry_policy_mode',
                         contract.DECISION_KEY, 'retry_max_record_delay_ms'})
SCOPE = ('engine request assignments per client call of the closed REQ-12 procedure; '
         'retries outside the engine, under a new external ID, or for timeout/server-failure triggers are not observed')


def normalize_policy(values):
    try:
        if type(values) is not dict or set(values) != POLICY_KEYS:
            raise ValueError
        if any(type(values[k]) is not str or re.fullmatch(r'[0-9a-f]{64}', values[k]) is None
               for k in ('retry_environment_sha256', 'retry_target_sha256')):
            raise ValueError
        if values['retry_policy_mode'] not in contract.MODES:
            raise ValueError
        contract.validate_limits(values[contract.DECISION_KEY])
        if not contract.uint(values['retry_max_record_delay_ms'], 600000):
            raise ValueError
        start, end = (_time(values[k]) for k in ('retry_validity_start', 'retry_validity_end'))
        if not 0 < (end - start).total_seconds() <= 600:
            raise ValueError
        return start, end
    except (KeyError, TypeError, ValueError):
        raise ValueError('RETRY_NONOCCURRENCE_POLICY_INVALID') from None


def attempt_values(values):
    """The REQ-12 procedure's own policy shape, from this check's bound values."""
    return {f'attempt_{name}': values[f'retry_{name}'] for name in _BOUND}


def judge_inputs(trials, match_rows, *, mode, limits, gap, subjects):
    """Pure projection of the observed counts onto the pack's activation_* observations.

    `subjects`: `retry_subjects.subject_step(...)` result (its step row and missing kinds).
    """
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
    subject_row, subject_missing = subjects
    steps.append(subject_row)
    missing.extend({'kind': kind, 'cases': []} for kind in subject_missing)
    if gap:
        missing.append({'kind': 'ENGINE_OBSERVATION_INCOMPLETE', 'cases': []})
    return {'activation_steps': steps, 'activation_violations': violations, 'activation_missing': missing,
            'activation_scope_complete': not missing}


def declared_judge_inputs(trials, *, mode, limits, gap, declaration, cause):
    """activation_* of the declared engine-record absence branch (2026-12-13).

    Client calls per external ID are what the normal requests really were; engine assignments are not
    observed (None, never 0). The subjects outside the engine stay the enterprise declaration
    (DECLARED); the engine subject is not observed, with the declared cause. No violation can be shown.
    """
    groups = {}
    for trial in trials:
        if not trial.get('attempted') or trial.get('external_request_sha256') is None:
            continue
        groups.setdefault(trial['external_request_sha256'], []).append(trial['case_id'])
    per_call = 1 if mode == 'FORBID' else limits.get('max_attempts')
    steps, missing = [], [{'kind': cause, 'cases': []}]
    for external, cases in sorted(groups.items()):
        steps.append({'external_request_sha256': external, 'cases': sorted(cases), 'client_calls': len(cases),
                      'engine_assignments': None, 'engine_assignments_observed': False, 'cause': cause,
                      'attempts_per_call_limit': per_call})
        missing.append({'kind': 'ENGINE_ASSIGNMENT_UNOBSERVED', 'cases': sorted(cases)})
    attempted = {case for cases in groups.values() for case in cases}
    for case in CASES:
        if 'req12-' + case not in attempted:
            missing.append({'kind': 'CLIENT_CALL_NOT_ATTEMPTED', 'cases': ['req12-' + case]})
    if mode != 'FORBID':
        missing.append({'kind': 'RETRY_ALLOWED_LIMITS_UNOBSERVED' if mode == 'ALLOW' else 'RETRY_POLICY_UNRESOLVED',
                        'cases': []})
    subject_missing = []
    if declaration is None:
        subject_missing.append('RETRY_SUBJECT_DECLARATION_UNAVAILABLE')
    elif any(row['automatic_retry'] not in retry_subjects.DECLARED_ABSENT for row in declaration['subjects']):
        subject_missing.append('RETRY_SUBJECT_OUTSIDE_ENGINE_UNOBSERVED')
    steps.append({'kind': 'RETRY_SUBJECTS',
                  'engine': {'automatic_retry': 'NOT_OBSERVED', 'cause': cause, 'source_modules': [],
                             'origin_ceiling': 'DECLARED', 'producer_authenticated': False},
                  'declared': None if declaration is None else {
                      'declared_by': declaration['declared_by'],
                      'policy_document_sha256': declaration['policy_document_sha256'],
                      'measured_path': declaration['measured_path'], 'subjects': declaration['subjects'],
                      'origin': 'DECLARED'},
                  'trigger': None})
    missing.extend({'kind': kind, 'cases': []} for kind in subject_missing)
    if gap:
        missing.append({'kind': 'CLIENT_PROCEDURE_INCOMPLETE', 'cases': []})
    return {'activation_steps': steps, 'activation_violations': [], 'activation_missing': missing,
            'activation_scope_complete': False}


def declared_retry_challenges(steps, trials, *, declared, cause):
    """LIF-12 challenge records on the declared branch: no step is attempted.

    1. The baseline needs the engine attempt records (declared absent).
    2. No condition is injected: the close exists only to be measured in those records.
    3. No original/new attempt linking without them.
    """
    steps = tuple(steps or ())
    if len(steps) != 3:
        return []
    bycase = {t['case_id']: t for t in trials}
    answered = [case for case in ('req12-normal-first', 'req12-normal-repeat')
                if bycase.get(case, {}).get('attempted') and bycase[case].get('outcome') is not None]
    return [
        {'step': steps[0], 'attempted': False,
         'observations': {'cases_answered': answered, 'engine_records_read': False, 'cause': cause}},
        {'step': steps[1], 'attempted': False,
         'observations': {'subject_declaration': bool(declared), 'injected_trigger': None,
                          'client_close_verified': False, 'cause': cause}},
        {'step': steps[2], 'attempted': False,
         'observations': {'cases': ['req12-disconnect', 'req12-replacement'], 'engine_records_read': False,
                          'cause': cause}},
    ]


class KubernetesRetryNonoccurrenceExecutor(KubernetesRequestAttemptsExecutor):
    version = '0.3.0+retry-nonoccurrence'
    check_id = 'LIF-12'
    collection_profile = contract.PROFILE
    policy_prefix = 'retry'
    policy_normalizer = staticmethod(normalize_policy)
    configuration_keys = KubernetesRequestAttemptsExecutor.configuration_keys | {RETRY_NONOCCURRENCE_OPTION, SUBJECTS_KEY}
    declared_procedures = {contract.PROFILE: 'req12'}

    def _collect_declared(self, ctx):
        """LIF-12 on the declared engine-record absence branch (2026-12-13).

        The REQ-12 normal calls run (one external ID twice, one after call); engine assignments per
        call cannot be counted because the release declares the engine records absent, so no count is
        recorded (never a zero) and every engine step stays missing with the declared cause.
        """
        values = ctx.policy_values
        ctx.policy_values = attempt_values(values)
        try:
            observed, normal, _, summary = KubernetesRequestAttemptsExecutor._collect_declared(self, ctx)
        finally:
            ctx.policy_values = values
        declaration, declaration_sha256, code = self._declaration()
        trials = observed['request_attempt_trials']['value']
        result = declared_judge_inputs(trials, mode=values['retry_policy_mode'], limits=values[contract.DECISION_KEY],
                                       gap=bool(ctx._termination_gap), declaration=declaration,
                                       cause=ctx._declared_absence['cause'])
        summary = {**summary, 'profile': self.collection_profile, 'scope': SCOPE,
                   'fixture': declared_record_absence.fixture(self.collection_profile, 'req12'),
                   'retry_nonoccurrence': result, 'retry_subject_declaration_sha256': declaration_sha256}
        if code is not None:
            summary['diagnostic_codes'] = sorted({*summary.get('diagnostic_codes', []), code})
        normal = {**normal, 'detail': 'Two explicit calls share an external ID; engine assignments are declared absent.'}
        challenges = declared_retry_challenges(getattr(getattr(ctx, 'check', None), 'challenge_steps', ()), trials,
                                               declared=declaration is not None, cause=ctx._declared_absence['cause'])
        return {k: {'value': v, 'collected': True} for k, v in result.items()}, normal, challenges, summary

    def validate_policy(self, check, values):
        if (check.id != self.check_id or getattr(check, 'collection_profile', None) != self.collection_profile
                or self.cfg.get(RETRY_NONOCCURRENCE_OPTION) is not True or 'retry_scope' in self.cfg):
            raise ValueError('RETRY_PROFILE_UNSUPPORTED')
        normalize_policy(values)

    def collect(self, ctx):
        if getattr(ctx, '_declared_absence', None) is not None:
            return self._collect_declared(ctx)
        values = ctx.policy_values
        ctx.policy_values = attempt_values(values)
        try:
            observed, normal, challenges, summary = super().collect(ctx)
        finally:
            ctx.policy_values = values
        projected = summary.get('native_projection') or {}
        declaration, declaration_sha256, code = self._declaration()
        subjects = retry_subjects.subject_step(declaration, projected.get('source_modules'))
        trials = observed['request_attempt_trials']['value']
        result = judge_inputs(trials, projected.get('match_rows', {}),
                              mode=values['retry_policy_mode'], limits=values[contract.DECISION_KEY],
                              gap=bool(ctx._termination_gap), subjects=subjects)
        summary = {**summary, 'profile': self.collection_profile, 'scope': SCOPE,
                   'fixture': {'profile': self.collection_profile}, 'retry_nonoccurrence': result,
                   'retry_subject_declaration_sha256': declaration_sha256}
        if code is not None:
            summary['diagnostic_codes'] = sorted({*summary.get('diagnostic_codes', []), code})
        normal = {**normal, 'detail': 'Two explicit calls share an external ID; each must reach the engine once.'}
        challenges = retry_challenges(getattr(getattr(ctx, 'check', None), 'challenge_steps', ()), trials,
                                      captured=summary.get('captured') is True, declared=declaration is not None)
        return {k: {'value': v, 'collected': True} for k, v in result.items()}, normal, challenges, summary

    def _declaration(self):
        """(validated declaration, file SHA-256, diagnostic code); the file is read only when configured."""
        if SUBJECTS_KEY not in self.cfg:
            return None, None, 'RETRY_SUBJECT_DECLARATION_UNAVAILABLE'
        try:
            from guard.collectors.file import load_bounded_json
            from guard.models import canonical_json, sha256_hex
            value = load_bounded_json(self.cfg[SUBJECTS_KEY])
            return retry_subjects.validate(value), sha256_hex(canonical_json(value)), None
        except Exception:
            return None, None, 'RETRY_SUBJECT_DECLARATION_INVALID'


def retry_challenges(steps, trials, *, captured, declared):
    """LIF-12 challenge records in the pack's own step wording.

    1. Baseline: both normal calls (one external ID) sent and answered, engine records read.
    2. Subjects fixed and one condition injected: a valid subject declaration and the client
       close actually applied (the only trigger this path injects).
    3. Original/new attempt linking compared with the forbidden configuration: the close and
       its replacement sent and the engine records read.
    """
    steps = tuple(steps or ())
    if len(steps) != 3:
        return []
    bycase = {t['case_id']: t for t in trials}
    answered = lambda case: bool(bycase.get(case, {}).get('attempted') and bycase[case].get('outcome') is not None)
    closed = bool(bycase.get('req12-disconnect', {}).get('attempted')
                  and bycase['req12-disconnect'].get('expected_client_close') is True)
    baseline = answered('req12-normal-first') and answered('req12-normal-repeat') and captured
    return [
        {'step': steps[0], 'attempted': baseline,
         'observations': {'cases': ['req12-normal-first', 'req12-normal-repeat'], 'engine_records_read': bool(captured)}},
        {'step': steps[1], 'attempted': bool(declared and closed),
         'observations': {'subject_declaration': bool(declared), 'injected_trigger': 'CONNECTION_CLOSED',
                          'client_close_verified': closed}},
        {'step': steps[2], 'attempted': bool(closed and answered('req12-replacement') and captured),
         'observations': {'cases': ['req12-disconnect', 'req12-replacement'], 'engine_records_read': bool(captured)}},
    ]
