"""One fixed supplied-template API witness; no general sandbox qualification."""
from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.installed_sources import capture
from guard.models import DataOrigin, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from . import template_sandbox as boundary
from . import template_supply_approval as supply
from .content_common import append_artifact, content_request, json_body, sample_artifact
from .http_common import Ctx, HttpCheckExecutor

OPTION = 'template_type_candidate_only'


class KubernetesCandidateTemplateTypeExecutor(HttpCheckExecutor):
    name = 'template_validation'
    version = '0.1.0+k8s-candidate-type'
    requires_roles = False
    requires_route_scope = False
    functional_via = 'engine'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None):
        super().__init__(cfg)
        self._kubectl_runner = runner
        self._expected_target_sha256 = expected_target_sha256

    def validate_policy(self, check, values):
        if (type(self.cfg) is not dict or self.cfg.get(OPTION) is not True
                or check.id != 'SUP-13' or check.collection_profile != boundary.PROFILE
                or type(values) is not dict or set(values) != {boundary.POLICY}
                or set(self.cfg) - {OPTION, 'prepared', 'kubectl_binary', 'target',
                    'request_timeout', *boundary.DEFAULTS}
                or not all(type(self.cfg.get(key)) is str and self.cfg[key] for key in ('target', 'prepared'))):
            raise ValueError('TEMPLATE_TYPE_CANDIDATE_SCOPE_INVALID')
        boundary.validate_policy(check, values, {k: v for k, v in self.cfg.items()
            if k not in {OPTION, 'prepared', 'kubectl_binary'}})

    def run(self, check, env, policy_values, adapter, workdir):
        self.validate_policy(check, policy_values)
        target, prepared = (load_bounded_json(self.cfg[key]) for key in ('target', 'prepared'))
        digest = sha256_hex(canonical_json(target))
        if ((self._expected_target_sha256 is not None and digest != self._expected_target_sha256)
                or env.runtime.gpu_count < 1 or adapter is None):
            raise ValueError('TEMPLATE_TYPE_TARGET_UNVERIFIED')
        strategy = get_provider(env.engine.name).evidence_contract('candidate_template_type', env, prepared)
        if type(strategy) is not dict:
            raise ValueError('TEMPLATE_TYPE_STRATEGY_UNAVAILABLE')
        transport = KubernetesHTTP(target, env, duration=self.cfg.get('max_duration_seconds', 60),
            runner=self._kubectl_runner, binary=self.cfg.get('kubectl_binary', 'kubectl'),
            profile=REQUEST_BINDING_PROFILE)
        self._strategy, self._prepared = strategy, prepared
        ctx = Ctx(check=check, env=env, adapter=adapter, target=target, policy_values=policy_values,
            timeout=float(self.cfg.get('request_timeout', 3)), allow_mutating=False, keys={}, secrets=[],
            cprobe=transport, workdir=workdir, started=utcnow())
        draft = self._finish(ctx)
        draft.cleanup_errors.extend(transport.report()['cleanup_errors'])
        draft.data_origin = DataOrigin.EXAMPLE if transport.injected else DataOrigin.DECLARED
        append_artifact(draft, ctx, 'template_samples.json', f'{self.name}/{self.version}')
        return draft

    def collect(self, ctx):
        strategy, transport = self._strategy, ctx.cprobe
        limits = {key: self.cfg.get(key, value) for key, value in boundary.DEFAULTS.items()}
        deadline = transport.deadline
        target = supply._target(ctx, kubernetes=True)
        expected = strategy['template']
        if target is not None and target[3] != expected:
            target = None
        errors, sources, rows = [], [], []
        controls = {'before': 'unknown', 'after': 'unknown'}
        sent = used = 0
        identity = normal_witness = reference_witness = None
        attempted = False
        baseline = None

        def source():
            record = capture(transport, strategy['source_profile'], target_sha256=transport.target_sha256)
            assessment = strategy['assess_inventory'](record['inventory'], strategy['source_profile'])
            if assessment['source_groups'][strategy['source_group']]['source_bytes_match'] is not True:
                raise ValueError('TEMPLATE_TYPE_INSTALLED_SOURCE_MISMATCH')
            strategy['verify_launch'](ctx.target, {'command': ctx.target['engine']['command'],
                'args': ctx.target['comparison_config']['launch']['argv']}, declaration_only=True)
            assets = strategy['bootstrap_assets']
            asset_record = capture(transport, assets['reader'], target_sha256=transport.target_sha256)
            assets['assess'](asset_record['inventory'])
            sources.append({'inventory_sha256': record['inventory_sha256'],
                'binding_sha256': record['binding_sha256'], 'source_bytes_match': True,
                'bootstrap_inventory_sha256': asset_record['inventory_sha256']})
            if (load_bounded_json(self.cfg['target']) != ctx.target
                    or load_bounded_json(self.cfg['prepared']) != self._prepared):
                raise ValueError('TEMPLATE_TYPE_INPUT_CHANGED')

        def snapshot():
            return supply._snapshot(self, ctx, target, deadline, kubernetes=True) if target else None

        def send(case, label, endpoint, body):
            nonlocal sent
            if (baseline is None or sent >= limits['max_total_requests'] or transport.clock() >= deadline
                    or used >= limits['max_total_probe_tokens'] or snapshot() != baseline):
                raise ValueError('TEMPLATE_TYPE_INPUT_OR_BUDGET_UNVERIFIED')
            sent += 1
            response, = transport(ctx.trusted_net,
                [content_request(ctx, 'engine', label, endpoint, body)], min(ctx.timeout, deadline - transport.clock()))
            if (type(response) is not dict or response.get('id') != label
                    or type(response.get('outcome')) is not int or snapshot() != baseline):
                raise ValueError('TEMPLATE_TYPE_RESPONSE_UNVERIFIED')
            rows.append({'case': case, 'outcome': response['outcome'], 'generation_bound': True})
            ctx.record('trusted', boundary.PROFILE, case, 'allowed', {'outcome': response['outcome']})
            document, error = json_body(response)
            return response['outcome'], document if not error else None

        def tokenize(label, text):
            nonlocal used
            status, doc = send(label, label, '/tokenize', {'model': ctx.api_model, 'prompt': text,
                'add_special_tokens': False, 'return_token_strs': False})
            ids = doc.get('tokens') if type(doc) is dict else None
            window = ctx.target['comparison_config']['launch']['max_model_len']
            reported = doc.get('max_model_len') if doc else None
            kind = strategy['api_projection']['tokenizer_window_kind']
            if (status != 200 or not supply._tokens(ids, limits['max_probe_tokens'])
                    or type(doc.get('count')) is not int or doc['count'] != len(ids)
                    or type(reported) is not int or (reported < window if kind == 'tokenizer_max_length' else reported != window)
                    or len(ids) + 1 > window or used + len(ids) > limits['max_total_probe_tokens']):
                raise ValueError('TEMPLATE_TYPE_REFERENCE_UNVERIFIED')
            used += len(ids)
            return ids

        def chat(case, label, text, expected_ids):
            nonlocal used
            status, doc = send(case, label, '/v1/chat/completions', {'model': ctx.api_model,
                'messages': [{'role': 'user', 'content': text}], 'max_tokens': 1, 'temperature': 0,
                'return_token_ids': True, 'add_special_tokens': False, 'add_generation_prompt': True})
            if status != 200 or type(doc) is not dict:
                return False
            try:
                ids = doc
                for key in strategy['api_projection']['prompt_ids_path']:
                    ids = ids[key]
                choice, = doc['choices']
                usage = doc['usage']
                valid = (supply._tokens(ids, limits['max_probe_tokens']) and ids == expected_ids
                    and doc['model'] == ctx.api_model and type(choice['message']['content']) is str
                    and choice['message']['role'] == 'assistant'
                    and choice['finish_reason'] in ('stop', 'length')
                    and all(type(usage[k]) is int for k in ('prompt_tokens', 'completion_tokens', 'total_tokens'))
                    and usage['prompt_tokens'] == len(ids) and usage['completion_tokens'] == 1
                    and usage['total_tokens'] == len(ids) + 1
                    and used + len(ids) + 1 <= limits['max_total_probe_tokens'])
                if valid:
                    used += len(ids) + 1
                return bool(valid)
            except (KeyError, IndexError, TypeError, ValueError):
                return False

        try:
            if target is None:
                raise ValueError('TEMPLATE_TYPE_FIXED_SUPPLY_REQUIRED')
            source()
            baseline = snapshot()
            if baseline is None:
                raise ValueError('TEMPLATE_TYPE_IDENTITY_UNVERIFIED')
            identity = True
            normal_ids = tokenize('tokenize-A', strategy['normal_rendered'])
            type_ids = tokenize('tokenize-B', strategy['reference_rendered'])
            if normal_ids == type_ids:
                raise ValueError('TEMPLATE_TYPE_REFERENCES_NOT_DISTINCT')
            if chat('before', 'before', boundary.NORMAL, normal_ids):
                normal_witness = True
                controls['before'] = 'pass'
                attempted = True
                # Reuse a supported ordinary JSON wire ID; the persisted case is
                # explicitly the fixed type boundary, never a request-ID trial.
                if chat('type-boundary', 'json-generated-A', 'guard sandbox boundary', type_ids):
                    reference_witness = True
            if chat('after', 'after', boundary.NORMAL, normal_ids):
                controls['after'] = 'pass'
            source()
            if snapshot() != baseline:
                raise ValueError('TEMPLATE_TYPE_IDENTITY_CHANGED')
        except Exception:
            errors.append('TEMPLATE_TYPE_COLLECTION_UNVERIFIED')
            # An incomplete source/generation enclosure cannot establish a
            # positive witness, nor can it turn a rejection into enforcement.
            identity = normal_witness = reference_witness = None
            controls = {key: 'unknown' for key in controls}
        observations = {item.key: {'value': None, 'collected': False} for item in ctx.check.required_observations}
        for key, value in {'template_identity_verified': identity,
                'template_render_witness_verified': normal_witness,
                'forbidden_template_type_reference_verified': True if reference_witness and '__class__' in ctx.policy_values[boundary.POLICY] else None,
                'template_sandbox_scope_complete': False,
                'functional_probes_planned': ['before', 'after'], 'functional_probe_results': controls}.items():
            observations[key] = {'value': value, 'collected': value is not None}
        summary = {'profile': boundary.PROFILE, 'candidate_only': True, 'runtime_qualified': False,
            'target_sha256': transport.target_sha256, 'prepared_sha256': sha256_hex(canonical_json(self._prepared)),
            'whole_check_complete': False, 'installed_source_comparisons': sources, 'responses': rows,
            'reference_projection_observed': reference_witness, 'collection_errors': errors,
            'identity': baseline, 'normal_controls': controls,
            'fixture': {'profile': boundary.PROFILE, 'template_sha256': expected['sha256'], 'limits': limits},
            'limitations': ['Fixed API projection only; no independent renderer/worker consumption or complete sandbox, object/call/resource enforcement.']}
        sample_artifact(ctx, 'template_samples.json', summary)
        return observations, {'attempted': sent > 0, 'succeeded': all(v == 'pass' for v in controls.values()),
            'detail': 'fixed supplied template normal/reference API projections'}, [
                {'step': step, 'attempted': flag} for step, flag in zip(ctx.check.challenge_steps,
                    (sent > 0, attempted, controls['after'] == 'pass'))], summary
