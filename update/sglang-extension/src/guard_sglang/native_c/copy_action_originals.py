"""Nonsecret copy declarations on the original Guard graph, never enforcement.

The existing action format has no PLAN/attempt/target or issuer proof. Selection
binds this collection only; it cannot attribute those actions to a live trial.
"""
import base64
from pathlib import Path
import re

from guard.executors.base import EvidenceDraft, DraftArtifact
from guard.models import DataOrigin, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .copy_inputs import prepare_copy_inputs, review_copy_action_inputs
from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report
from .log_collection import prepare_log_outputs, publish_log_original

ARTIFACT = 'sglang-copy-action-input-originals.json'
LIMIT = 2 * 1024**2
GATES = ('copy_records_collected', 'copy_producer_authenticated', 'copy_membership_verified',
    'copy_treatment_verified', 'copy_reuse_enforcer_verified', 'copy_issuer_verified', 'copy_scope_complete')


def _review(prepared, raws, *, env, policy):
    try:
        expected = prepare_copy_inputs(env=env, policy=policy, target_sha256=prepared['target_sha256'],
            session=prepared['session'], family_id=prepared['inventory']['credential_family_id'],
            issuer_ref=prepared['issuer_ref'], copies=prepared['inventory']['copies'],
            validity_start=prepared['validity_start'], validity_end=prepared['validity_end'])
    except (KeyError, TypeError):
        raise ValueError('C_COPY_ORIGINAL_PREPARATION_REQUIRED') from None
    if prepared != expected:
        raise ValueError('C_COPY_ORIGINAL_PREPARATION_CHANGED')
    return review_copy_action_inputs(prepared, raws)


def _scope(check, env, policy, plan, attempt_id, target_sha256, prepared):
    if (check.id != 'PLT-12' or check.executor != 'required_event_record'
            or not plan.hash_ok() or plan.data_origin is not DataOrigin.EXAMPLE
            or plan.inputs.policy != policy.ref() or env.ref() not in plan.inputs.environments
            or not plan.item(check.id).selected or plan.item(check.id).check_revision != check.revision
            or plan.item(check.id).executor != check.executor
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', attempt_id) is None
            or type(target_sha256) is not str or re.fullmatch('[0-9a-f]{64}', target_sha256) is None
            or prepared['target_sha256'] != target_sha256):
        raise ValueError('C_COPY_ORIGINAL_SELECTED_SCOPE_CHANGED')
    return {'schema': 'guard-sglang-copy-action-input-scope/1',
        'plan_ref': plan.ref().model_dump(mode='json'), 'environment_ref': env.ref().model_dump(mode='json'),
        'policy_ref': policy.ref().model_dump(mode='json'), 'attempt_id': attempt_id,
        'target_sha256': target_sha256, 'check_revision': check.revision,
        'action_attempt_or_target_attribution_verified': False, 'independent_clock_verified': False}


def collect_copy_action_inputs(*, check, env, policy, plan, attempt_id, target_sha256,
        prepared, raw_actions, workdir):
    reviewed = _review(prepared, raw_actions, env=env, policy=policy)
    scope = _scope(check, env, policy, plan, attempt_id, target_sha256, prepared)
    packet = {'schema': 'guard-sglang-copy-action-input-originals/1', 'scope': scope,
        'prepared': prepared, 'action_originals': [base64.b64encode(raw).decode() for raw in raw_actions],
        'review': reviewed}
    body = canonical_json(packet)
    if len(body) > LIMIT: raise ValueError('C_COPY_ACTION_ORIGINAL_LIMIT')
    path = prepare_log_outputs(workdir, [ARTIFACT])[ARTIFACT]; publish_log_original(path, body)
    # The gates are computed from the original action records; producer authentication
    # and external issuer authority remain unproven.
    observations = {o.key: {'value': None, 'collected': False} for o in check.required_observations}
    for gate, value in reviewed['gates'].items():
        observations[gate] = {'value': value, 'collected': True}
    for key in ('copy_missing', 'copy_conflicts'):
        observations[key] = {'value': reviewed[key], 'collected': True}
    return EvidenceDraft(status='COMPLETED', data_origin='EXAMPLE', observations=observations,
        normal_control={'attempted': False, 'succeeded': None},
        challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps],
        artifacts=[DraftArtifact(name=ARTIFACT, path=path, collector='sglang-copy-action-input-originals/1')])


def review_copy_action_report(store, report_ref, evidence_ref):
    report, plan, results = _report_graph(store, report_ref)
    evd = _reader_for_report(store, report, plan, evidence_ref); result = _result_for_report(report, results, evd)
    if evd.check_id != 'PLT-12': raise ValueError('C_COPY_ORIGINAL_REPORT_CHECK_CHANGED')
    raw, artifact = _original(store, evd, ARTIFACT, LIMIT); packet = strict_json(raw, limit=LIMIT)
    if (type(packet) is not dict or set(packet) != {'schema', 'scope', 'prepared', 'action_originals', 'review'}
            or packet['schema'] != 'guard-sglang-copy-action-input-originals/1'
            or type(packet['action_originals']) is not list or len(packet['action_originals']) > 256):
        raise ValueError('C_COPY_ORIGINAL_REPORT_CHANGED')
    try: actions = [base64.b64decode(a, validate=True) for a in packet['action_originals']]
    except (TypeError, ValueError): raise ValueError('C_COPY_ORIGINAL_ACTION_BYTES_CHANGED') from None
    env = store.resolve(evd.environment); policy = store.resolve(plan.inputs.policy)
    from guard.store.packs import get_pack
    check = get_pack(store, plan.inputs.pack).checks['PLT-12']
    reviewed = _review(packet['prepared'], actions, env=env, policy=policy)
    expected = _scope(check, env, policy, plan, evd.execution.attempt_id,
        packet['prepared']['target_sha256'], packet['prepared'])
    if (packet['scope'] != expected or packet['review'] != reviewed
            or evd.data_origin is not DataOrigin.EXAMPLE or evd.normal_control.attempted
            or evd.normal_control.succeeded is not None or any(c.attempted for c in evd.challenges)
            or set(evd.observations) != {o.key for o in check.required_observations}):
        raise ValueError('C_COPY_ORIGINAL_REPORT_SCOPE_CHANGED')
    for key, obs in evd.observations.items():
        if key in GATES:
            if not obs.collected or obs.value != reviewed['gates'][key]:
                raise ValueError('C_COPY_ORIGINAL_SCOPE_UPGRADED')
        elif key in ('copy_missing', 'copy_conflicts'):
            if not obs.collected or obs.value != reviewed[key]:
                raise ValueError('C_COPY_ORIGINAL_SCOPE_UPGRADED')
        elif obs.collected:
            raise ValueError('C_COPY_ORIGINAL_SCOPE_UPGRADED')
    return {'schema': 'guard-sglang-copy-action-report-supplement/1',
        'source_report_ref': report.ref().model_dump(mode='json'), 'evidence_ref': evd.ref().model_dump(mode='json'),
        'original_result_ref': result.ref().model_dump(mode='json'), 'original_security_verdict': result.verdicts.security.value,
        'source_original_sha256': artifact.sha256, 'selected_collection_graph_verified': True, 'action_input_review': reviewed,
        'verification_limits': reviewed['verification_limits'],
        'action_attempt_or_target_attribution_verified': False, 'actual_issuer_verified': False,
        'actual_treatment_or_reuse_enforcement_verified': False, 'independent_clock_verified': False,
        'official_report': False, 'whole_check_verified': False}


def recipe_files():
    from . import copy_inputs
    from .log_collection_report import recipe_files as parent
    return parent() | {Path(__file__), Path(copy_inputs.__file__)}
