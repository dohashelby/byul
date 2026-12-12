"""Explicit SGLang selection of the unchanged upstream full REQ03 path.

No new HTTP implementation, identity issuer, route subset or judge is invented.
The main session owns actual dispatch. prepare() is network/engine free.
"""
from importlib import import_module
from pathlib import Path
import math,os,re
from guard.models import Policy,DataOrigin,ORIGIN_STRENGTH,canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from guard.adapters.vllm_file_read_sensor import dependency
from .trial_scope import _scope
PROFILE='sglang-owned-upstream-role-route/1'
UPSTREAM_SOURCE={'guard.executors.kubernetes_routes': 'fed82f42fa36ec47fd5621529e68021b7814b6b3cdfd93c264150b266eed196a', 'guard.runtime.kubernetes_routes': '4ee60f0214409fda0b1c9accd956ce1499cdb320f0442e57b1def1cc3b5a28ba', 'guard.executors.role_route': 'c7b9d5e42931f9ca70d8e991d02aa2869a3c92edefc29c97ef1507c9c8c18d59', 'guard.executors.http_common': '380050bdee6d8729f36024bad7882886a5eaa5289badbb1d7ecb3c38351f2009', 'guard.runtime.kubernetes_http': 'adc2be3b3fc44337571b528985076ccbe2148a6dadcc86b6d9d09710dc1af0e3', 'guard.runtime.kubernetes_binding': '022e754eb252210ca1ae7dbc54575ef6d7755106876c0d48bfa74923d134f4f0', 'guard.executors.route_fixture': 'cc829a7629cc170ed36378b7c755cca02c10b6bd5b5d6ba3c903727abe8f53d7', 'guard.executors.http_probe': '83e8ea3cf4e18d23af9eadfebf3ad0fea9f858ce38ee416bb7c99f460786ce9e'}


MAIN_UPSTREAM_SOURCE = {
    **UPSTREAM_SOURCE,
    "guard.executors.kubernetes_routes": "6349e62d161c318b72361889fdd4f58a63a68102a169f0a77ff7588533862769",
    "guard.executors.http_common": "ad136c96cd171673436ddab4bb6fe11a9237dcd446176e41fd32f68a47da17f2",
    "guard.runtime.kubernetes_binding": "8284ab9ef20796d04588282f313e7d2d899dd8730c4a641510e099af0f341632",
}


def upstream_role_executor(*, with_sources=False):
    modules = {name: import_module(name) for name in UPSTREAM_SOURCE}
    observed = {name: sha256_hex(Path(module.__file__).read_bytes()) for name, module in modules.items()}
    if observed not in (UPSTREAM_SOURCE, MAIN_UPSTREAM_SOURCE):
        raise ValueError("C_ROLE_UPSTREAM_SOURCE_CHANGED")
    cls = modules["guard.executors.kubernetes_routes"].KubernetesRoleRouteExecutor
    return (cls, observed) if with_sources else cls


class OwnedRoleRouteExecutor:
    name='role_route';version='0.1.0+sglang-upstream-full-role-route'
    def __init__(self,config,*,runner=None,environ=None):
        self.config=config;self.runner=runner;self.environ=environ
    def prepare(self,check,env,values):
        _scope(env);c=self.config
        if (check.id!='REQ-03' or check.executor!=self.name or type(c) is not dict or set(c)!=
                {'profile','policy','policy_sha256','target_raw_sha256','target_sha256','upstream'} or c['profile']!=PROFILE
                or any(type(c[k]) is not str or re.fullmatch('[0-9a-f]{64}',c[k]) is None
                    for k in ('policy_sha256','target_raw_sha256','target_sha256'))
                or type(c['upstream']) is not dict):raise ValueError('C_ROLE_EXPLICIT_SELECTION_REQUIRED')
        cfg=c['upstream'];allowed={'target','roles','wrong_key_env','admin_role','request_timeout','kubectl_binary','max_duration_seconds'}
        if (set(cfg)-allowed or type(cfg.get('target')) is not str or not cfg['target'] or cfg.get('admin_role','admin')!='admin'
                or type(cfg.get('roles')) is not dict or set(cfg['roles'])!={'general','admin'}
                or any(type(v) is not str or re.fullmatch('[A-Z][A-Z0-9_]{0,127}',v) is None for v in cfg['roles'].values())
                or len(set(cfg['roles'].values()))!=2
                or type(cfg.get('wrong_key_env')) is not str or re.fullmatch('[A-Z][A-Z0-9_]{0,127}',cfg['wrong_key_env']) is None
                or cfg['wrong_key_env'] in cfg['roles'].values()
                or type(cfg.get('request_timeout',3)) not in (int,float) or not math.isfinite(cfg.get('request_timeout',3))
                or not 0<cfg.get('request_timeout',3)<=120):raise ValueError('C_ROLE_APPROVED_KEY_REFERENCES_REQUIRED')
        policy=Policy.model_validate(strict_json(dependency(c['policy'],c['policy_sha256']),limit=65536))
        if (not policy.hash_ok()
                or type(values) is not dict or set(values)!={'general_allowed_kinds'} or policy.values.get('REQ-03')!=values
                or type(values['general_allowed_kinds']) is not list or any(type(k) is not str for k in values['general_allowed_kinds'])):
            raise ValueError('C_ROLE_SELECTED_EXAMPLE_POLICY_REQUIRED')
        target=strict_json(dependency(cfg['target'],c['target_raw_sha256']),limit=262144)
        if (type(target) is not dict or sha256_hex(canonical_json(target))!=c['target_sha256']
                or target.get('schema')!='guard-kubernetes-request-binding-target/1'
                or target.get('environment_ref')!=env.ref().model_dump(mode='json')):
            raise ValueError('C_ROLE_ENV_TARGET_BINDING_REQUIRED')
        cls=upstream_role_executor()
        # Take only selected credential references once. Never export values or
        # verifiers, and do not let two distinct role labels hide the same key.
        source=os.environ if self.environ is None else self.environ
        names={*cfg['roles'].values(),cfg['wrong_key_env']}
        frozen={name:source[name] for name in names if name in source}
        executor=cls(cfg,runner=self.runner,environ=frozen,expected_target_sha256=c['target_sha256'])
        executor.keys()  # Existing missing/distinct key checks and exceptions.
        executor.validate_policy(check,values)
        # Constructor-only immutable topology/source validation: no Pod API,
        # subprocess, readiness request, key transmission or network access.
        from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
        KubernetesRoutesHTTP(target,env,duration=cfg.get('max_duration_seconds',300),
            binary=cfg.get('kubectl_binary','kubectl'),runner=self.runner)
        return executor,policy,target
    def run(self,check,env,values,adapter,workdir):
        executor,policy,target=self.prepare(check,env,values)
        # Existing immutable source handles registration, all role comparisons,
        # known safe probes, normal controls, Pod generations and raw capture.
        draft=executor.run(check,env,values,adapter,workdir)
        draft.data_origin=min(draft.data_origin,DataOrigin.EXAMPLE,key=lambda x:ORIGIN_STRENGTH[x])
        _, observed = upstream_role_executor(with_sources=True)
        draft.config.update({'sglang_owned_profile':PROFILE,'selected_policy_ref':policy.ref().model_dump(mode='json'),
            'target_sha256':self.config['target_sha256'],'upstream_source_sha256':observed,
            'new_identity_authority_issued':False,'native_key_classes_are_user_roles':False,
            'whole_check_verified_by_this_wrapper':False})
        return draft


def role_route_factory(config):
    if type(config) is not dict or type(config.get('role_route')) is not dict:raise ValueError('C_ROLE_EXPLICIT_SELECTION_REQUIRED')
    return OwnedRoleRouteExecutor(config['role_route'])


def role_route_recipe_files():
    upstream_role_executor()
    return {Path(__file__),*[Path(import_module(n).__file__) for n in UPSTREAM_SOURCE],
        Path(import_module('guard.runtime.kubernetes_routes').__file__).parent/'assets/http_probe_v1.py.txt'}
