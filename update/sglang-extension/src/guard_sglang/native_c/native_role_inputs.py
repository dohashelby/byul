"""Bind the existing selected normal probe before native observer startup.

This is preparation only. Existing original target validation is reused
without Pod reads, requests, key access, engine imports or policy changes.
"""
import re
from guard.models import DataOrigin,canonical_json,sha256_hex
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
from .native_handler_verdict import selected,normal_inputs,META
from .native_role_launch import prepare_launch
from .trial_scope import _scope


def prepare_selected_launch(*,plan,check,env,policy,target,attempt_id,native_session,handler_session,window_seconds=600):
    _scope(env)
    if (not plan.hash_ok() or not policy.hash_ok() or plan.data_origin is not DataOrigin.EXAMPLE
            or policy.data_origin is not DataOrigin.EXAMPLE or plan.inputs.policy!=policy.ref()
            or env.ref() not in plan.inputs.environments or plan.inputs.pack!=policy.pack
            or check.id!='REQ-03' or not selected(check)
            or type(attempt_id) is not str or re.fullmatch(r'ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,87}',attempt_id) is None):
        raise ValueError('C_NATIVE_SELECTED_PLAN_REQUIRED')
    item=plan.item(check.id)
    if not item.selected or item.executor!='role_route' or item.check_revision!=check.revision:
        raise ValueError('C_NATIVE_SELECTED_CHECK_CHANGED')
    candidates=normal_inputs(check);logical=getattr(check,META)['logical_id_sha256']
    if not candidates or candidates[0]['logical_id_sha256']!=logical:
        raise ValueError('C_NATIVE_FIRST_EXISTING_NORMAL_INPUT_REQUIRED')
    probe=next(p for p in check.functional_probes if sha256_hex(('func|'+p.id).encode())==logical)
    values=policy.values.get('REQ-03')
    if (type(values) is not dict or set(values)!={'general_allowed_kinds'}
            or type(values['general_allowed_kinds']) is not list or any(type(v) is not str for v in values['general_allowed_kinds'])
            or type(target) is not dict or target.get('environment_ref')!=env.ref().model_dump(mode='json')):
        raise ValueError('C_NATIVE_SELECTED_TARGET_OR_VALUES_CHANGED')
    # Constructor validation only: _verify, Pod queries and HTTP are not called.
    transport=KubernetesRoutesHTTP(target,env)
    assets,prepared=prepare_launch(env=env,policy=policy,native_session=native_session,handler_session=handler_session,
        plan_sha256=plan.content_sha256,target_sha256=transport.target_sha256,attempt_sha256=sha256_hex(attempt_id.encode()),
        path=probe.path,window_seconds=window_seconds)
    receipt={'schema':'guard-sglang-selected-native-role-input/1','environment_ref':env.ref().model_dump(mode='json'),
        'policy_ref':policy.ref().model_dump(mode='json'),'plan_ref':plan.ref().model_dump(mode='json'),
        'check_id':check.id,'check_revision':check.revision,'target_sha256':transport.target_sha256,
        'attempt_sha256':sha256_hex(attempt_id.encode()),'policy_values_sha256':sha256_hex(canonical_json(values)),
        'logical_id_sha256':logical,'expected_subject_label':probe.as_role,'path_sha256':sha256_hex(probe.path.encode()),
        'launch_request_sha256':prepared['request_sha256'],'dispatch_performed':False,'actor_authority_verified':False,
        'producer_authenticated':False,'whole_check_verified':False}
    return assets,prepared,receipt


def recipe_files():
    from pathlib import Path
    from .native_role_collection import recipe_files as collection_files
    return collection_files()|{Path(__file__)}
