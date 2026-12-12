"""Explicit SGLang REQ-13 selection around the original Kubernetes collector.

Existing request bounds, current Pod bindings, field/option semantics and
evidence/judge contracts stay in upstream. No Runtime or global registry edit.
"""
from importlib import import_module
from pathlib import Path
from guard.models import Plan, Policy, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .response_preparation import response_case_inputs
from .trial_scope import _scope

PROFILE = 'sglang-owned-response-source-cases/1'
UPSTREAM_SOURCE = {'guard.executors.kubernetes_response_content': '43d7353475694f6e009c5967fa93b3a9d0ef93b6acfb19dfc377dcb0a2c6599c', 'guard.executors.response_content': 'b76d0275158bb1f846c3c10b6a9d80cdda322314b7029c3afdde790bca3c622a', 'guard.runtime.kubernetes_http': 'adc2be3b3fc44337571b528985076ccbe2148a6dadcc86b6d9d09710dc1af0e3', 'guard.runtime.kubernetes_routes': '4ee60f0214409fda0b1c9accd956ce1499cdb320f0442e57b1def1cc3b5a28ba', 'guard.executors.content_common': '0f410e2ff6c91d77f411b1529023fc2d50fa1f2b8e502c6c2019fa375bcd2421', 'guard.executors.response_projection': '45a18fb73f6a378ffe67180271caca66c7627e3a9415eee3728cc25878f60c95', 'guard.executors.http_common': '380050bdee6d8729f36024bad7882886a5eaa5289badbb1d7ecb3c38351f2009'}


def upstream_response_executor():
    modules = {}
    for name, expected in UPSTREAM_SOURCE.items():
        module = import_module(name)
        if sha256_hex(Path(module.__file__).read_bytes()) != expected:
            raise ValueError('C_RESPONSE_UPSTREAM_SOURCE_CHANGED')
        modules[name] = module
    return modules['guard.executors.kubernetes_response_content'].KubernetesResponseContentExecutor


class OwnedResponseContentExecutor:
    name = 'response_content'
    version = '0.1.0+sglang-selected-upstream-cases'

    def __init__(self, config, *, runner=None, environ=None):
        self.config, self.runner, self.environ = config, runner, environ
        self._prepared = {}
        self.preparation_reuse = 0
        self.preparation_builds = 0

    def prepare(self, check, env, values):
        from copy import deepcopy
        from guard.executors.kubernetes_response_content import route_target_bytes
        _scope(env)
        cfg = self.config
        required = {'profile', 'policy', 'policy_sha256', 'selected_plan', 'selected_plan_raw_sha256',
                    'target_raw_sha256', 'target_sha256', 'protocol_source', 'protocol_source_sha256',
                    'attempt_id', 'route_target_raw_sha256', 'upstream'}
        if type(cfg) is not dict or set(cfg) != required or cfg['profile'] != PROFILE or type(cfg['upstream']) is not dict:
            raise ValueError('C_RESPONSE_EXPLICIT_SELECTION_REQUIRED')
        def document(path, digest):
            raw = route_target_bytes(path)
            if sha256_hex(raw) != digest:
                raise ValueError('C_RESPONSE_SELECTED_ORIGINAL_CHANGED')
            return raw
        # Read and authenticate every selected source on every call, including
        # cache hits. Expected hashes alone cannot detect changed file bytes.
        policy_raw = document(cfg['policy'], cfg['policy_sha256'])
        plan_raw = document(cfg['selected_plan'], cfg['selected_plan_raw_sha256'])
        target_raw = document(cfg['upstream'].get('target'), cfg['target_raw_sha256'])
        protocol_raw = document(cfg['protocol_source'], cfg['protocol_source_sha256'])
        key = (sha256_hex(canonical_json(check.model_dump(mode='json'))), env.ref().sha256,
               sha256_hex(canonical_json(values)), sha256_hex(canonical_json(cfg)))
        hit = self._prepared.get(key)
        if hit is not None:
            policy, plan, target, prepared, protocol_raw = deepcopy(hit)
            self.preparation_reuse += 1
            return (self._parent(check, env, values, policy, plan, target, prepared, protocol_raw),
                    policy, target, prepared, protocol_raw)
        policy = Policy.model_validate(strict_json(policy_raw, limit=262144))
        plan = Plan.model_validate(strict_json(plan_raw, limit=262144))
        if policy.values.get('REQ-13') != values:
            raise ValueError('C_RESPONSE_SELECTED_POLICY_INVALID')
        target = strict_json(target_raw, limit=262144)
        if sha256_hex(canonical_json(target)) != cfg['target_sha256']:
            raise ValueError('C_RESPONSE_TARGET_CHANGED')
        prepared = response_case_inputs(env=env, policy=policy, plan=plan, check=check, target=target,
            attempt_id=cfg['attempt_id'], endpoint=cfg['upstream'].get('endpoint', '/v1/completions'), protocol_raw=protocol_raw)
        self.preparation_builds += 1
        self._prepared[key] = deepcopy((policy, plan, target, prepared, protocol_raw))
        return (self._parent(check, env, values, policy, plan, target, prepared, protocol_raw),
                policy, target, prepared, protocol_raw)

    def _parent(self, check, env, values, policy, plan, target, prepared, protocol_raw):
        cfg = self.config
        from guard.executors.kubernetes_response_content import route_target_bytes
        upstream_response_executor()
        from .response_no_temperature import SGLangResponseContentExecutor
        cls = SGLangResponseContentExecutor
        route_pin = None
        if 'route_target' in cfg['upstream']:
            route_pin = cfg['route_target_raw_sha256']
            if type(route_pin) is not str or sha256_hex(route_target_bytes(cfg['upstream']['route_target'])) != route_pin:
                raise ValueError('C_RESPONSE_SELECTED_GATEWAY_TARGET_CHANGED')
        elif cfg['route_target_raw_sha256'] is not None:
            raise ValueError('C_RESPONSE_SELECTED_GATEWAY_TARGET_CHANGED')
        parent = cls(cfg['upstream'], runner=self.runner, environ=self.environ,
            expected_target_sha256=cfg['target_sha256'], expected_route_target_sha256=route_pin)
        binding=getattr(self,'_response_gateway_binding',None)
        header_binding=getattr(self,'_response_header_binding',None)
        if binding is not None and header_binding is not None:
            raise ValueError('C_RESPONSE_GATEWAY_OBSERVER_SELECTION_AMBIGUOUS')
        binding=binding or header_binding
        parent.first_normal_only = getattr(self, 'first_normal_only', False)
        if binding is not None:
            parent=binding.wrap_parent(parent,check=check,env=env,policy=policy,plan=plan,
                target=target,prepared=prepared,protocol_raw=protocol_raw)
        parent.first_normal_only = getattr(self, 'first_normal_only', False)
        parent.validate_policy(check, values)
        # Original constructor-only topology validation, no API call or key send.
        from guard.runtime.kubernetes_http import KubernetesHTTP, RESPONSE_CONTENT_PROFILE
        KubernetesHTTP(target, env, duration=cfg['upstream'].get('max_duration_seconds', 120),
            binary=cfg['upstream'].get('kubectl_binary', 'kubectl'), runner=self.runner, profile=RESPONSE_CONTENT_PROFILE)
        if 'gateway' in values['required_targets']:
            parent.prepared_gateway(env, expected_target_sha256=cfg['target_sha256'])
        return parent

    def run(self, check, env, values, adapter, workdir):
        if adapter is None or getattr(adapter, 'name', None) != 'sglang':
            raise ValueError('C_RESPONSE_SGLANG_ADAPTER_REQUIRED')
        parent, policy, target, prepared, protocol_raw = self.prepare(check, env, values)
        # The old executor generates/sends specimens, captures/transiently
        # inspects originals and emits the original typed observations.
        draft = parent.run(check, env, values, adapter, workdir)
        # The parent HTTP executor already derives the origin (EXAMPLE for
        # example/stub/synthetic targets, otherwise MEASURED). Do not force the
        # wrapper down to EXAMPLE: a measured field run must keep its origin.
        from guard.executors.base import DraftArtifact
        for name, body in [('sglang-response-case-inputs.json', canonical_json(prepared)),
                           ('sglang-response-protocol-source.py', protocol_raw),
                           ('sglang-response-target.json', canonical_json(target))]:
            path = Path(workdir) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
            draft.artifacts.append(DraftArtifact(name=path.name, path=path, collector=self.name + '/' + self.version))
        draft.config.update({'sglang_owned_profile': PROFILE, 'selected_policy_ref': policy.ref().model_dump(mode='json'),
            'selected_plan_ref': prepared['plan_ref'], 'selected_attempt_id': prepared['attempt_id'],
            'request_source_sha256': prepared['request_declarations']['source_sha256'],
            'whole_check_verified_by_this_wrapper': False, 'installed_source_verified_by_this_wrapper': False})
        return draft


def response_content_factory(config):
    if type(config) is not dict or type(config.get('response_content')) is not dict:
        raise ValueError('C_RESPONSE_EXPLICIT_SELECTION_REQUIRED')
    selected = config['response_content']
    expected = config.get('_kubernetes_target_sha256')
    if expected is not None and expected != selected.get('target_sha256'):
        raise ValueError('C_RESPONSE_TARGET_CHANGED')
    return OwnedResponseContentExecutor(selected, environ=config.get('_runtime_environ'))


def recipe_files():
    upstream_response_executor()
    from . import response_preparation, response_no_temperature, sglang_response_preparation, sglang_response_sensor, asset_sources, trial_scope
    modules = [response_preparation, response_no_temperature, sglang_response_preparation, sglang_response_sensor, asset_sources, trial_scope]
    original = import_module('guard.runtime.kubernetes_http')
    from guard import models
    from . import field_originals
    return field_originals.recipe_files() | {Path(__file__), *[Path(m.__file__) for m in modules],
        *[Path(import_module(name).__file__) for name in UPSTREAM_SOURCE],
        Path(response_preparation.__file__).parent / 'assets/sglang_response_sources.json',
        *Path(models.__file__).parent.rglob('*.py'),
        *Path(original.__file__).parent.rglob('*.py'),
        *[p for p in Path(original.__file__).parent.joinpath('assets').rglob('*')
          if p.is_file() and p.suffix in {'.py', '.txt', '.json'}]}
