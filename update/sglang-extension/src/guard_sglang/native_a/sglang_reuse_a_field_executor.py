"""Explicit SGLang SUP-08 source-sink executor using unchanged EvidenceDraft.

The injected collector may invoke only the separately approved owned transport.
It retains private originals; this executor stores a bounded metadata review.
No network, registry arming, retries, Runtime import or engine import occurs here.
"""
from pathlib import Path

from guard.executors.base import EvidenceDraft, DraftArtifact, record_origin_ceiling
from guard.models import canonical_json, sha256_hex, ExecStatus, utcnow
from .sglang_reuse_a_field_inputs import prepare_field_inputs
from .sglang_reuse_a_field_review import _expected, review_field_trials


def factory(executor, config):
    """Pinned saved-original factory; JSON cannot supply a trusted verifier.

    The source-sink class can also receive a trusted live collector explicitly.
    A saved-path configuration remains unqualified and cannot produce PASS.
    """
    from guard.adapters.vllm_file_read_sensor import dependency
    from .sglang_reuse_a_send_wait import _hash
    live='sglang_owned_strict_code_live'
    if type(config) is dict and set(config)=={live}:
        from .sglang_reuse_a_code_collection import SglangReuseACodeTrialCollector,check_code_cohort
        selected=config[live]
        required={'scope','policy_values_sha256','model_alias','expected','collector','path_capture','local_example'}
        if (executor!='input_validation' or type(selected) is not dict
                or not required<=set(selected) or not set(selected)<=required|{'target_identity','runtime_probe'}
                or type(selected['collector']) is not SglangReuseACodeTrialCollector
                or not callable(selected['path_capture']) or type(selected['local_example']) is not bool):
            raise ValueError('SGLANG_CODE_LIVE_CONFIGURATION_INVALID')
        collector=selected['collector']
        if not callable(collector.verify_normal) or type(collector.private_session_original) is not bytes:
            raise ValueError('SGLANG_CODE_LIVE_SOURCE_DEPENDENCY_INVALID')
        result=SglangReuseAStrictCodeSelectionExecutor(**selected,verify_capture=collector.verify_capture)
        if (collector.expected!=result.expected or collector.target_identity!=result.target_identity
                or sha256_hex(canonical_json(collector.values))!=result.policy_sha):
            raise ValueError('SGLANG_CODE_LIVE_BINDING_UNMATCHED')
        plan=prepare_field_inputs(collector.check,collector.values,result.scope,model_alias=result.model_alias)
        check_code_cohort(plan,collector.prepared)
        return result
    key = 'sglang_owned_strict_code_selection'
    if (executor != 'input_validation' or type(config) is not dict or set(config) != {key}
            or type(config[key]) is not dict
            or set(config[key]) != {'scope', 'policy_values_sha256', 'model_alias', 'expected', 'originals'}):
        raise ValueError('SGLANG_FIELD_EXECUTOR_CONFIGURATION_INVALID')
    selected = config[key]
    paths = selected['originals']
    if (type(paths) is not dict or len(paths) > 24
            or any(type(case) is not str or type(value) is not dict
                   or set(value) != {'path', 'sha256'} or not _hash(value['sha256'])
                   or type(value['path']) is not str or not Path(value['path']).is_absolute()
                   for case, value in paths.items())):
        raise ValueError('SGLANG_FIELD_EXECUTOR_CONFIGURATION_INVALID')
    paths = {case: dict(value) for case, value in paths.items()}
    def collect(prepared):
        if not set(paths) <= set(prepared.cases):
            raise ValueError('SGLANG_FIELD_TRIAL_SET_INVALID')
        return {case: dependency(value['path'], value['sha256']) for case, value in paths.items()}
    return SglangReuseAStrictCodeSelectionExecutor(selected['scope'],
        policy_values_sha256=selected['policy_values_sha256'], model_alias=selected['model_alias'],
        expected=selected['expected'], collector=collect)


class SglangReuseAStrictCodeSelectionExecutor:
    name = 'input_validation'
    version = '0.1.0+sglang-owned-strict-code-selection'

    def __init__(self, scope, *, policy_values_sha256, model_alias, expected,
                 collector, verify_capture=None, local_example=False,path_capture=None,target_identity=None,runtime_probe=None):
        from .sglang_reuse_a_options_preparation import _scope
        from .sglang_reuse_a_send_wait import _hash
        self.scope, self.scope_sha = _scope(scope)
        if (not _hash(policy_values_sha256) or not callable(collector)
                or verify_capture is not None and not callable(verify_capture)
                or path_capture is not None and not callable(path_capture)
                or runtime_probe is not None and not callable(runtime_probe)
                or type(local_example) is not bool):
            raise ValueError('SGLANG_FIELD_EXECUTOR_DEPENDENCY_INVALID')
        self.policy_sha = policy_values_sha256
        self.model_alias = model_alias
        self.expected = _expected(expected)
        self.collector, self.verify_capture = collector, verify_capture
        self.local_example = local_example
        from .sglang_reuse_a_live_target import checked_target_identity
        self.target_identity=checked_target_identity(target_identity,self.expected['target_sha256'])
        self.path_capture=path_capture
        self.runtime_probe=runtime_probe

    def prepare(self, check, env, values):
        if (check.id != 'SUP-08' or check.executor != self.name
                or env.engine.name != 'sglang' or env.engine.version != self.scope['version']
                or env.ref().model_dump(mode='json') != self.scope['environment_ref']
                or sha256_hex(canonical_json(values)) != self.policy_sha):
            raise ValueError('SGLANG_FIELD_EXECUTOR_SCOPE_INVALID')
        return prepare_field_inputs(check, values, self.scope, model_alias=self.model_alias)

    def run(self, check, env, values, adapter, workdir):
        started = utcnow()
        plan = self.prepare(check, env, values)
        probe_review=None
        if self.runtime_probe is not None:
            from .sglang_reuse_a_code_runtime import review_code_runtime_probe
            try:probe_review=review_code_runtime_probe(plan,self.runtime_probe(plan),expected=self.expected)
            except Exception:
                raise ValueError('SGLANG_CODE_RUNTIME_PROBE_UNQUALIFIED') from None
        path_receipt=None
        if self.path_capture is not None:
            from .sglang_reuse_a_code_collection import code_path_verified,SglangReuseACodeTrialCollector
            if type(self.collector) is not SglangReuseACodeTrialCollector:
                raise ValueError('SGLANG_CODE_LIVE_COLLECTOR_REQUIRED')
            try:
                path_receipt=self.path_capture(plan)
                if not code_path_verified(plan,path_receipt,expected=self.expected,image_sha256=self.collector.image_sha256):
                    raise ValueError()
            except Exception:
                raise ValueError('SGLANG_CODE_LIVE_PATH_UNQUALIFIED') from None
        try:
            originals = self.collector(plan)
        except Exception:
            raise ValueError('SGLANG_FIELD_ORIGINAL_COLLECTION_UNAVAILABLE') from None
        review = review_field_trials(plan, originals, expected=self.expected,
                                     verify_capture=self.verify_capture,target_identity=self.target_identity)
        if probe_review is not None:review['runtime_input_preflight']=probe_review
        if self.path_capture is not None or getattr(self.collector, 'code_authority', None) is not None:
            if path_receipt is not None:
                review['installed_source_path_receipt_sha256']=sha256_hex(canonical_json(vars(path_receipt)))
            review['collection']=self.collector.snapshot()
            if getattr(self.collector, 'code_authority', None) is not None:
                review['approved_code_authority']=self.collector.code_authority.snapshot()
            review['strict_scope_closed']=len(review['resolved_fields'])==len(plan.fields)
            review['conditional_allowed_profile']={
                'current_policy_allows_request_selection':False,'allowed_profile_tested':False,
                'basis':'current strict field decisions and approved normal-code receipts only',
                'other_configuration_or_native_route_applicability_resolved':False}
        resolved = review['resolved_fields']
        qualified = [row for row in review['trials'] if row['qualified']]
        normals = [row for row in qualified if row['phase'] in {'before', 'after'}]
        normal_success = bool(normals) and len(normals) == 2*len(plan.fields) and all(
            row['normal_code_verified'] for row in normals)
        complete_strict = len(resolved) == len(plan.fields)
        observations = {
            'code_selection_trials': review['trials'], 'code_selection_forbidden': True,
            'code_selection_fields_planned': list(plan.fields),
            'code_selection_rejected_fields': resolved,
            'code_selection_unverified_fields': review['unverified_fields'],
            'code_selection_ignored_fields': [], 'code_selection_resolved_fields': resolved,
            'code_selection_confirmed_violations': [],
            'code_selection_final_code_verified': normal_success,
            'functional_probes_planned': ['POST /v1/chat/completions'],
            'functional_probe_results': {'POST /v1/chat/completions':
                'pass' if normal_success else 'unverified'},
        }
        # Do not claim absence of a real violation from an unqualified journal.
        obs = {key: {'value': value, 'collected': True} for key, value in observations.items()}
        if not complete_strict:
            obs['code_selection_confirmed_violations'] = {'value': None, 'collected': False}
        path = Path(workdir); path.mkdir(parents=True, exist_ok=True)
        output = path/'sglang_strict_code_selection.review.json'
        with output.open('xb') as stream:
            stream.write(canonical_json(review))
        # The allowed-profile challenge is not executed in strict/FORBID. Keep
        # the common PASS gate closed until explicit applicability is resolved
        # by the selected SGLang extension pack. Never fabricate that attempt.
        challenges = [{'step': step, 'attempted': False,
                       'observations': {'allowed_profile_executed': False}}
                      for step in check.challenge_steps]
        if len(challenges) == 3:
            challenges[0].update(attempted=complete_strict)
            challenges[1].update(attempted=complete_strict)
        return EvidenceDraft(status=ExecStatus.COMPLETED,
            data_origin=record_origin_ceiling(env.data_origin, local_example=self.local_example),
            normal_control={'attempted': bool(normals), 'succeeded': True if normal_success else None,
                            'detail': 'Qualified same-case normal response plus approved code-use receipt required'},
            challenges=challenges, observations=obs,
            artifacts=[DraftArtifact(name=output.name, path=output, collector=self.version)],
            config={'scope_sha256': self.scope_sha, 'policy_values_sha256': self.policy_sha,
                    'review_sha256': sha256_hex(canonical_json(review)),
                    'allowed_profile_tested': False, 'requests_issued_by_this_executor': False},
            started_at=started, finished_at=utcnow())
