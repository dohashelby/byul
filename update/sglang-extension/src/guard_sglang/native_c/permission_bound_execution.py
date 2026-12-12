"""Exact PLAN/attempt companion for existing owned permission-effect originals.

This selects the unchanged EXAMPLE saved-effect executor. It neither runs an
access probe nor promotes a fixture PID, mode or outcome into a worker claim.
"""
from copy import deepcopy
from pathlib import Path
import re

from guard.models import DataOrigin, Policy, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.executors.base import DraftArtifact
from .permission_effects import SavedPermissionEffectsExecutor, prepare_permission_effects, review_permission_effects, project_observations
from .log_collection import prepare_log_outputs, publish_log_original
from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report

ARTIFACT = 'permission-selected-scope.json'
PROFILE = 'sglang-selected-permission-originals/1'
LIMIT = 65536


def _selection(plan, check, env, policy_ref, attempt_id, target_sha256, prepared):
    if (not plan.hash_ok()
            or check.id != 'PLT-01' or check.executor != 'container_config'
            or not plan.item(check.id).selected or plan.item(check.id).check_revision != check.revision
            or plan.item(check.id).executor != check.executor or plan.inputs.policy != policy_ref
            or env.ref() not in plan.inputs.environments or prepared['environment_ref'] != env.ref().model_dump(mode='json')
            or prepared['policy_ref'] != policy_ref.model_dump(mode='json')
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', attempt_id) is None
            or type(target_sha256) is not str or re.fullmatch('[0-9a-f]{64}', target_sha256) is None
            or prepared['plan_sha256'] != plan.ref().sha256 or prepared['attempt_sha256'] != sha256_hex(attempt_id.encode())
            or prepared['target_sha256'] != target_sha256):
        raise ValueError('C_PERMISSION_SELECTED_PLAN_ATTEMPT_CHANGED')
    return {'schema': 'guard-sglang-selected-permission-originals/1', 'plan_ref': plan.ref().model_dump(mode='json'),
        'policy_ref': policy_ref.model_dump(mode='json'), 'environment_ref': env.ref().model_dump(mode='json'),
        'attempt_id': attempt_id, 'target_sha256': target_sha256, 'check_revision': check.revision,
        'executor': check.executor, 'worker_or_capture_authority_verified': False, 'whole_check_verified': False}


class BoundPermissionEffectsExecutor(SavedPermissionEffectsExecutor):
    version = '0.1.0+sglang-bound-permission-originals'

    def __init__(self, config, *, plan, attempt_id, target_sha256):
        super().__init__(deepcopy(config))
        self.plan = deepcopy(plan)
        self.attempt_id, self.target_sha256 = attempt_id, target_sha256

    def prepare(self, check, env, values):
        prepared, raw, reviewed = super().prepare(check, env, values)
        # Parent preparation rebuilt full source/helper and exact policy pins.
        from guard.models import Ref
        _selection(self.plan, check, env, Ref.model_validate(prepared['policy_ref']),
            self.attempt_id, self.target_sha256, prepared)
        return prepared, raw, reviewed

    def run(self, check, env, values, adapter, workdir):
        prepared, raw, reviewed = self.prepare(check, env, values)
        scope = _selection(self.plan, check, env, self.plan.inputs.policy,
            self.attempt_id, self.target_sha256, prepared)
        scope.update(preparation_sha256=sha256_hex(canonical_json(prepared)), original_sha256=sha256_hex(raw),
            review_sha256=sha256_hex(canonical_json(reviewed)))
        outputs = prepare_log_outputs(workdir, [ARTIFACT, 'permission-review.json'])
        # Parent retains metadata originals exclusively in source-originals/.
        draft = super().run(check, env, values, adapter, workdir)
        publish_log_original(outputs[ARTIFACT], canonical_json(scope))
        draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=outputs[ARTIFACT], collector=PROFILE))
        return draft


def bound_permission_executor(config, *, plan, attempt_id, target_sha256):
    return BoundPermissionEffectsExecutor(config, plan=plan, attempt_id=attempt_id, target_sha256=target_sha256)


def review_bound_permission_report(store, report_ref, evidence_ref):
    report, plan, results = _report_graph(store, report_ref)
    evd = _reader_for_report(store, report, plan, evidence_ref)
    result = _result_for_report(report, results, evd)
    if evd.check_id != 'PLT-01':
        raise ValueError('C_PERMISSION_SELECTED_REPORT_CHECK_CHANGED')
    names = [ARTIFACT, 'permission-preparation.json', 'permission-policy.json', 'permission-effects.json', 'permission-review.json']
    raw = {name: _original(store, evd, name, LIMIT)[0] for name in names}
    scope = strict_json(raw[ARTIFACT], limit=LIMIT)
    prepared = strict_json(raw['permission-preparation.json'], limit=LIMIT)
    policy = Policy.model_validate(strict_json(raw['permission-policy.json'], limit=LIMIT))
    env = store.resolve(evd.environment)
    # Use the original selected check definition from the sealed PLAN pack.
    from guard.store.packs import get_pack
    pack = get_pack(store, plan.inputs.pack)
    check = pack.checks['PLT-01']
    _, expected_prepared = prepare_permission_effects(env=env, policy=policy, inputs=prepared['input'],
        target_sha256=prepared['target_sha256'], plan_sha256=prepared['plan_sha256'], attempt_sha256=prepared['attempt_sha256'],
        worker=prepared.get('worker'))
    if prepared != expected_prepared:
        raise ValueError('C_PERMISSION_SELECTED_PREPARATION_CHANGED')
    worker = None
    if prepared.get('worker') is not None:
        pins = [*prepared['worker']['records'], *[prepared['worker'][key] for key in
            ('roster', 'launch', 'host_namespaces') if prepared['worker'][key] is not None]]
        worker = {pin['name']: _original(store, evd, pin['name'], 262144)[0] for pin in pins}
    reviewed = review_permission_effects(raw['permission-effects.json'], prepared, env=env, worker=worker)
    expected = _selection(plan, check, env, policy.ref(), evd.execution.attempt_id, prepared['target_sha256'], prepared)
    expected.update(preparation_sha256=sha256_hex(canonical_json(prepared)), original_sha256=sha256_hex(raw['permission-effects.json']),
        review_sha256=sha256_hex(canonical_json(reviewed)))
    if (scope != expected or strict_json(raw['permission-review.json'], limit=LIMIT) != reviewed
            or evd.data_origin is not DataOrigin.EXAMPLE or evd.normal_control.attempted
            or evd.normal_control.succeeded is not None or any(c.attempted for c in evd.challenges)):
        raise ValueError('C_PERMISSION_SELECTED_REPORT_ORIGINAL_CHANGED')
    if set(evd.observations) != {o.key for o in check.required_observations}:
        raise ValueError('C_PERMISSION_SELECTED_SCOPE_UPGRADED')
    expected_observations, binding = project_observations(check, prepared, worker, env=env)
    for key, observation in evd.observations.items():
        if {'value': observation.value, 'collected': observation.collected} != expected_observations[key]:
            raise ValueError('C_PERMISSION_SELECTED_SCOPE_UPGRADED')
    return {'schema': 'guard-sglang-bound-permission-report/1', 'source_report_ref': report.ref().model_dump(mode='json'),
        'evidence_ref': evd.ref().model_dump(mode='json'), 'original_result_ref': result.ref().model_dump(mode='json'),
        'original_security_verdict': result.verdicts.security.value, 'same_selected_plan_attempt_originals_correlated': True,
        'permission_effect_review': reviewed, 'permission_observation_projection': expected_observations,
        'worker_permission_binding': binding, 'worker_or_capture_authority_verified': False,
        'official_report': False, 'whole_check_verified': False}


def recipe_files():
    from .permission_effects import permission_recipe_files
    from .log_collection_report import recipe_files as common_receipts
    return permission_recipe_files() | common_receipts() | {Path(__file__)}
