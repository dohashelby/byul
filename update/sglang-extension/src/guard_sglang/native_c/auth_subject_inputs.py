"""Project approved EXISTING Runtime test principals without issuing credentials.

    Controller-only. Config bytes remain private in memory; neither tokens,
    verifiers, clear principal IDs nor exception details enter the projection.
    A metadata declaration is not an actual Gateway authorization decision.
"""
from pathlib import Path
import importlib,types,re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .trial_scope import _scope
from .gateway_auth_monitor import checked_runtime_sources,_child


def prepare_subject_inputs(*,env,target,auth_original,auth_original_sha256,principal_ids,approval_document_sha256,runtime_source=None):
    _scope(env)
    runtime_source=checked_runtime_sources(runtime_source)
    digest=lambda v:type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
    if (type(auth_original) is not bytes or not 0<len(auth_original)<=262144
            or not digest(auth_original_sha256) or sha256_hex(auth_original)!=auth_original_sha256
            or not digest(approval_document_sha256) or type(principal_ids) is not dict
            or set(principal_ids)!={'general','admin'}
            or any(type(v) is not str or re.fullmatch('[A-Za-z0-9][A-Za-z0-9._:-]{0,127}',v) is None for v in principal_ids.values())
            or len(set(principal_ids.values()))!=2):
        raise ValueError('C_ROLE_SUBJECT_EXISTING_APPROVED_INPUT_REQUIRED')
    from .role_route_execution import upstream_role_executor
    from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
    upstream_role_executor();transport=KubernetesRoutesHTTP(target,env)
    if target.get('environment_ref')!=env.ref().model_dump(mode='json'):
        raise ValueError('C_ROLE_SUBJECT_TARGET_ENV_CHANGED')
    module=importlib.import_module('serving_runtime.gateway.auth')
    raw=Path(module.__file__).read_bytes()
    if sha256_hex(raw)!=runtime_source[module.__name__]:raise ValueError('C_ROLE_SUBJECT_PARSER_SOURCE_CHANGED')
    from guard.adapters.vllm_lifecycle_sensor import code_digest
    compiled=compile(raw,module.__file__,'exec',dont_inherit=True,optimize=__import__('sys').flags.optimize)
    for name in ('_parse','_string_list'):
        fn=vars(module).get(name);expected=_child(compiled,name)
        if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(module)
                or expected is None or code_digest(fn.__code__)!=code_digest(expected)):
            raise ValueError('C_ROLE_SUBJECT_PARSER_CODE_CHANGED')
    try:
        document=strict_json(auth_original,limit=262144)
        _,principals,route_roles=module._parse(document)
    except (ValueError,TypeError,KeyError,RecursionError):
        raise ValueError('C_ROLE_SUBJECT_CONFIG_INVALID') from None
    model=transport.api_model;subjects={}
    for label,pid in principal_ids.items():
        matches=[p for p in principals if p.principal_id==pid]
        if len(matches)!=1 or matches[0].disabled:
            raise ValueError('C_ROLE_SUBJECT_ACTIVE_DISTINCT_PRINCIPALS_REQUIRED')
        p=matches[0]
        if p.allowed_models is not None and model not in p.allowed_models:
            raise ValueError('C_ROLE_SUBJECT_APPROVED_MODEL_NOT_ALLOWED')
        subjects[label]={'principal_sha256':sha256_hex(pid.encode()),'roles':list(p.roles)}
    routes=dict(route_roles)
    if module.READ_API_ROUTE not in routes:
        raise ValueError('C_ROLE_SUBJECT_READ_API_PROTECTION_NOT_CONFIGURED')
    return {'schema':'guard-sglang-existing-auth-subject-inputs/1','environment_ref':env.ref().model_dump(mode='json'),
        'target_sha256':sha256_hex(canonical_json(target)),'approved_auth_config_sha256':auth_original_sha256,
        'subjects':subjects,'approval_document_sha256':approval_document_sha256,
        'protected_route_roles':{route:list(roles) for route,roles in route_roles},
        'parser_source_sha256':sha256_hex(raw),'credentials_issued':False,'config_written':False,
        'approval_decision_verified':False,'actual_loaded_gateway_config_verified':False,
        'actual_authorization_decision_verified':False,'organizational_issuer_verified':False,'whole_check_verified':False}


def recipe_files():
    from .gateway_auth_launch import recipe_files as launch_files
    return launch_files()|{Path(__file__)}
