"""Separate native schema declaration from current strict Gateway input shape.

No route/policy is altered, pair removed, native malformed ID generated, or
engine-direct fallback selected. Source shape facts are not current endpoint,
model/runner, actor or policy-permission qualification.
"""
import ast
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan
from .sglang_reuse_a_field_review import gateway_source_preflight

VALIDATOR='serving_runtime/gateway/validator.py'


def probe_gateway_input_shapes(plan,*,policy_original,installed_gateway_files,gateway_image=None):
    if (type(plan) is not SglangReuseAInputMatrixPlan or type(policy_original) is not bytes
            or not 0<len(policy_original)<=1024**2 or sha256_hex(canonical_json(plan.values))!=plan.policy_sha):
        raise ValueError('SGLANG_INPUT_GATEWAY_SUPPORT_PLAN_INVALID')
    selected=tuple(tuple(pair.rsplit('|',1)) for pair in plan.values['allowed_input_pairs'])
    challenges=tuple(endpoint+'|'+kind+'|'+case for endpoint,kind in selected
        for case in (('token_id','length') if kind=='token_ids' else ('length',)))
    if plan.selected!=selected or plan.required_challenges!=challenges:
        raise ValueError('SGLANG_INPUT_GATEWAY_SUPPORT_SELECTION_CHANGED')
    source=gateway_source_preflight(installed_gateway_files,gateway_image=gateway_image,
        version=plan.scope['version'] if gateway_image is not None else None)
    policy=strict_json(policy_original,limit=1024**2)
    if (type(policy) is not dict or policy.get('profile')!='default' or policy.get('schema_version')!='runtime-mvp/1.2'):
        raise ValueError('SGLANG_INPUT_GATEWAY_SUPPORT_STRICT_POLICY_UNMATCHED')
    raw=installed_gateway_files[VALIDATOR];tree=ast.parse(raw)
    functions=[n for n in tree.body if type(n) is ast.FunctionDef and n.name=='validate_request']
    if len(functions)!=1:raise ValueError('SGLANG_INPUT_GATEWAY_SUPPORT_ABI_UNSUPPORTED')
    wanted=ast.dump(ast.parse('not isinstance(document.get("prompt"), str)',mode='eval').body)
    chat=ast.dump(ast.parse('request_kind == "chat"',mode='eval').body)
    branches=[n.orelse[0] for n in functions[0].body if type(n) is ast.If and ast.dump(n.test)==chat
        and len(n.orelse)==1 and type(n.orelse[0]) is ast.If and ast.dump(n.orelse[0].test)==wanted]
    if len(branches)!=1 or len(branches[0].body)!=1 or type(branches[0].body[0]) is not ast.Return:
        raise ValueError('SGLANG_INPUT_GATEWAY_SUPPORT_ABI_UNSUPPORTED')
    rejected=branches[0].body[0].value
    if (type(rejected) is not ast.Call or type(rejected.func) is not ast.Name or rejected.func.id!='_decision'
            or len(rejected.args)!=4 or any(type(n) is not ast.Constant for n in rejected.args)
            or [n.value for n in rejected.args[:3]]!=['INVALID',400,'INVALID_PROMPT_TYPE']):
        raise ValueError('SGLANG_INPUT_GATEWAY_SUPPORT_DECISION_UNSUPPORTED')
    rows=[]
    for endpoint,format_name in plan.selected:
        native=format_name in plan.probe['routes'][endpoint]['source_declared_formats']
        # This pinned default validator has a separate chat messages validator.
        # Its shape acceptance still does not establish a selected route/model.
        gateway_shape=format_name=='text'
        rows.append(dict(pair=endpoint+'|'+format_name,native_schema_declared=native,
            gateway_source_shape_compatible=gateway_shape,
            conflict='completion_prompt_token_array_not_exposed_by_fixed_Gateway' if endpoint=='POST /v1/completions' and not gateway_shape
                else 'selected_shape_not_exposed' if not gateway_shape else None,
            actual_endpoint_support_verified=False,actual_model_runner_verified=False,policy_permission_verified=False))
    result=dict(schema='guard-sglang-input-Gateway-source-shape-probe/1',version=plan.scope['version'],
        plan_scope_sha256=plan.scope_sha,policy_values_sha256=plan.policy_sha,runtime_policy_sha256=sha256_hex(policy_original),
        native_protocol_source_sha256=plan.probe['source_sha256'],gateway_catalog_sha256=source['catalog_sha256'],
        validator_source_sha256=sha256_hex(raw),completion_rejection=dict(result='INVALID',http_status=400,reason_code='INVALID_PROMPT_TYPE',
            predicate_ast_sha256=sha256_hex(wanted.encode())),
        original_selected_pairs=[e+'|'+f for e,f in plan.selected],original_challenges_planned=list(plan.required_challenges),
        pairs=rows,selected_pair_source_conflicts=[r['pair'] for r in rows if not r['native_schema_declared'] or not r['gateway_source_shape_compatible']],
        current_source_target_actor_qualified=False,actual_support_exposure_and_permission_verified=False,
        requests_sent=False,policy_changed=False,pairs_removed=False,engine_direct_fallback_allowed=False,
        producer_authenticated=False,whole_scope_complete=False)
    if gateway_image is not None:result['selected_gateway_image']=source['selected_gateway_image']
    result['probe_sha256']=sha256_hex(canonical_json(result));return result


def prepare_source_compatible_gateway_cohort(plan,prepared,*,policy_original,installed_gateway_files,gateway_image=None):
    probe=probe_gateway_input_shapes(plan,policy_original=policy_original,installed_gateway_files=installed_gateway_files,
        gateway_image=gateway_image)
    if probe['selected_pair_source_conflicts']:
        raise ValueError('SGLANG_INPUT_GATEWAY_SELECTED_PAIR_UNEXPOSED')
    cohort=plan.prepare_native_cohort(prepared)
    return dict(cohort=cohort,gateway_source_probe=probe,actual_endpoint_model_or_permission_qualified=False,
        actual_worker_consumption_verified=False,whole_scope_complete=False)
