"""Identify exact fixed store-handler observation inputs, not global auth policy."""
import ast
from pathlib import Path
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import sha256_hex
from .owned_support import probe_owned_api

SOURCE='sglang/srt/entrypoints/openai/serving_responses.py'


def probe_store_observation_contract(version,source_root):
    support=probe_owned_api(version,source_root)
    if not support['source_bytes_verified']:
        return {'schema':'guard-sglang-store-observation-support/1','version':version,
            'source_bytes_verified':False,'diagnostics':support['diagnostics'],
            'actor_support_determined':False,'safe_to_infer_global_auth_absence':False}
    raw=dependency(Path(source_root)/SOURCE,support['source_pins'][SOURCE]['sha256'])
    tree=ast.parse(raw);klass=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='OpenAIServingResponses')
    handlers={n.name:n for n in klass.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}
    selected={};required=[]
    for operation,name in [('read','retrieve_responses'),('cancel','cancel_responses')]:
        node=handlers[name];arguments=[a.arg for a in node.args.posonlyargs+node.args.args+node.args.kwonlyargs if a.arg!='self']
        calls=[n for n in ast.walk(node) if isinstance(n,ast.Call)
            and isinstance(n.func,ast.Attribute) and n.func.attr=='get'
            and isinstance(n.func.value,ast.Attribute) and n.func.value.attr=='response_store'
            and isinstance(n.func.value.value,ast.Name) and n.func.value.value.id=='self']
        if (arguments!=['response_id'] or len(calls)!=1 or len(calls[0].args)!=1
                or not isinstance(calls[0].args[0],ast.Name) or calls[0].args[0].id!='response_id'):
            raise ValueError('C_STORE_REVIEWED_HANDLER_OBSERVATION_CONTRACT_CHANGED')
        selected[operation]={'function':'OpenAIServingResponses.'+name,'source':SOURCE,
            'first_line':node.lineno,'last_line':node.end_lineno,'parameters':arguments,
            'store_lookup_key_parameter':'response_id','actor_or_owner_parameter_in_this_signature':False,
            'source_file_sha256':sha256_hex(raw),
            'HTTP_authentication_or_middleware_absence_proven':False}
        required.append({'operation':operation,'call_site':selected[operation]['function'],
            'required_actual_producer':'existing authenticated HTTP issuer/object-owner/operation decision before the store handler',
            'inputs':['same actual request/event key and exact object-ID digest','authenticated principal and effective role',
                'actual object-owner binding and decision source/code revision','supported operation and reason/effect record',
                'same ENV/target/PLAN/attempt and boot/generation/clock'],
            'missing_this_native_signature':'actor/owner/authorization decision is not an input parameter of this selected handler',
            'producer_owner':'main approved Gateway/HTTP issuer; no Runtime edit from C',
            'fallback':'retain same-owner normal CREATE/GET subscope; do not relabel native HMAC or caller names as HTTP authorization'})
    return {'schema':'guard-sglang-store-observation-support/1','version':version,
        'source_commit':support['source_commit'],'source_bytes_verified':True,
        'selected_handlers':selected,'required_producer_interfaces':required,
        'normal_worker_input':'Actual worker role/source and parent-request event linkage from A/B existing native capture; TokenizerManager.abort_request is control only',
        'HTTP_exposure_verified':False,'actual_actor_or_owner_verified':False,
        'safe_to_infer_global_auth_absence':False,'whole_check_verified':False}
