"""Explicit REQ13 Gateway observer assets before unchanged owner startup.

No process/listener/request is started and no credentials are issued. The
existing REQ03 launch entry remains REQ03-only. This selection supplies the
same stdlib bootstrap/agent for a separately selected REQ13 trial.
"""
from pathlib import Path
import re
from guard.models import canonical_json
from guard.runtime.bounded import strict_json
from .response_gateway_probe import prepare_response_gateway_observer
from .gateway_auth_launch import SCHEMA,_launch_assets
from .gateway_auth_monitor import checked_runtime_sources


def prepare_response_gateway_launch(*,selection,session,approved_auth_config_sha256,
        subjects,window_duration_ns,max_calls,runtime_source=None):
    descriptor=prepare_response_gateway_observer(**selection)
    if (type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or type(approved_auth_config_sha256) is not str
            or re.fullmatch('[0-9a-f]{64}',approved_auth_config_sha256) is None
            or type(window_duration_ns) is not int or not 0<window_duration_ns<2**63
            or type(max_calls) is not int or not len(descriptor['gateway_cases'])<=max_calls<=512
            or type(subjects) is not dict or set(subjects)!={'general','admin'}):
        raise ValueError('C_RESPONSE_GATEWAY_LAUNCH_APPROVED_INPUT_REQUIRED')
    for row in subjects.values():
        if (type(row) is not dict or set(row)!={'principal_sha256','roles'}
                or type(row['principal_sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}',row['principal_sha256']) is None
                or type(row['roles']) is not list or not 1<=len(row['roles'])<=32
                or any(type(r) is not str or re.fullmatch('[a-z][a-z0-9_-]{0,63}',r) is None for r in row['roles'])
                or len(set(row['roles']))!=len(row['roles'])):
            raise ValueError('C_RESPONSE_GATEWAY_LAUNCH_APPROVED_SUBJECTS_REQUIRED')
    if subjects['general']['principal_sha256']==subjects['admin']['principal_sha256']:
        raise ValueError('C_RESPONSE_GATEWAY_LAUNCH_DISTINCT_SUBJECTS_REQUIRED')
    # Select the reviewed source combination explicitly in canonical order.
    # Agent writes canonical preparation JSON. Its bootstrap source must use
    # this same order so strict re-reading regenerates exactly the same bytes.
    sources=strict_json(canonical_json(checked_runtime_sources(runtime_source)),limit=65536)
    from .response_execution import upstream_response_executor
    from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
    upstream_response_executor()
    KubernetesRoutesHTTP(selection['route_target'],selection['env']) # constructor only
    value={'schema':SCHEMA,'environment':selection['env'].model_dump(mode='json'),
        'policy':selection['policy'].model_dump(mode='json'),'plan':selection['plan'].model_dump(mode='json'),
        'check':selection['check'].model_dump(mode='json'),'target':selection['route_target'],
        'session':session,'attempt_id':selection['attempt_id'],
        'approved_auth_config_sha256':approved_auth_config_sha256,'subjects':subjects,
        'window_duration_ns':window_duration_ns,'max_calls':max_calls,'runtime_source':sources}
    assets,prepared=_launch_assets(value,sources)
    return assets,{**prepared,'schema':'guard-sglang-response-gateway-launch-preparation/1',
        'response_descriptor':descriptor,
        'owner_entrypoint':'Execute gateway-auth-launch-bootstrap.py in the selected Gateway process before its unchanged entrypoint; retain session and close it after the same trial.',
        'guard_REQ03_begin_launch_compatible':False,
        'approved_subjects_are_actual_issuer_proof':False,'actual_actor_authority_verified':False}


def recipe_files():
    from .gateway_auth_launch import recipe_files as launch_files
    from .response_gateway_probe import recipe_files as observer_files
    return launch_files()|observer_files()|{Path(__file__)}
