"""Fixed-source native retrieval interface facts, never an HTTP authorization test.

No engine import, request or actor is created. Source-local dictionary lookup
cannot establish the effective middleware/policy/actor decision of a live app.
"""
import ast,re
from pathlib import Path
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json,sha256_hex
from .owned_support import probe_owned_api
from .owned_contract_probe import probe_store_observation_contract

SERVING='sglang/srt/entrypoints/openai/serving_responses.py'
HTTP='sglang/srt/entrypoints/http_server.py'


def _attribute(node):
    if isinstance(node,ast.Name):return node.id
    if isinstance(node,ast.Attribute):return _attribute(node.value)+'.'+node.attr
    return ''


def probe_stored_retrieval_support(version,source_root):
    support=probe_owned_api(version,source_root)
    result={'schema':'guard-sglang-native-stored-retrieval-support/1','version':version,
        'source_support':support,'native_source_classification':'SOURCE_BYTES_UNVERIFIED',
        'native_retrieve_contract':None,'actual_loaded_app_source_verified':False,
        'HTTP_principal_or_object_authorization_verified':False,'two_subject_effect_verified':False,
        'worker_effect_verified':False,'whole_check_verified':False}
    if support['source_bytes_verified'] is not True:return result
    contract=probe_store_observation_contract(version,source_root)
    selected=contract['selected_handlers']['read']
    trees={path:ast.parse(dependency(str(Path(source_root)/path),support['source_pins'][path]['sha256']))
        for path in (SERVING,HTTP)}
    try:
        cls,=[n for n in trees[SERVING].body if isinstance(n,ast.ClassDef) and n.name=='OpenAIServingResponses']
        method,=[n for n in cls.body if isinstance(n,ast.AsyncFunctionDef) and n.name=='retrieve_responses']
        init,=[n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='__init__']
        entry,=[n for n in trees[HTTP].body if isinstance(n,ast.AsyncFunctionDef) and n.name=='v1_retrieve_responses']
        body=ast.Module(body=method.body,type_ignores=[])
        attrs={n.attr for n in ast.walk(body) if isinstance(n,ast.Attribute)}
        names={n.id for n in ast.walk(body) if isinstance(n,ast.Name)}
        allowed_attrs={'enable_response_store','_response_store_disabled_error','startswith',
            '_make_invalid_id_error','response_store_lock','response_store','get','_make_not_found_error'}
        initial=[n for n in ast.walk(init) if isinstance(n,ast.AnnAssign)
            and _attribute(n.target)=='self.response_store' and isinstance(n.value,ast.Dict)
            and not n.value.keys and not n.value.values]
        route_body=entry.body[1:] if isinstance(entry.body[0],ast.Expr) and isinstance(entry.body[0].value,ast.Constant) else entry.body
        call=route_body[0].value.value
        if (selected['function']!='OpenAIServingResponses.retrieve_responses'
                or selected['source_file_sha256']!=support['source_pins'][SERVING]['sha256']
                or [selected['first_line'],selected['last_line']]!=[method.lineno,method.end_lineno]
                or method.args.kwonlyargs or method.args.vararg or method.args.kwarg
                or method.decorator_list or names!={'self','response_id','response'} or attrs!=allowed_attrs
                or len(initial)!=1 or len(route_body)!=1 or not isinstance(route_body[0],ast.Return)
                or not isinstance(route_body[0].value,ast.Await) or not isinstance(call,ast.Call)
                or _attribute(call.func)!='raw_request.app.state.openai_serving_responses.retrieve_responses'
                or [_attribute(x) for x in call.args]!=['response_id'] or call.keywords):raise ValueError()
    except (ValueError,AttributeError,IndexError):
        raise ValueError('C_STORED_RETRIEVAL_FIXED_SOURCE_SHAPE_UNREVIEWED') from None
    result.update(native_source_classification='FIXED_NATIVE_RETRIEVE_ID_ONLY_LOOKUP',native_retrieve_contract={
        'http_handler':'v1_retrieve_responses','http_handler_lines':[entry.lineno,entry.end_lineno],
        'native_handler':'OpenAIServingResponses.retrieve_responses','native_handler_lines':[method.lineno,method.end_lineno],
        'http_forwarded_argument_names':['response_id'],'native_argument_names_without_self':selected['parameters'],
        'native_store_get_key_argument':selected['store_lookup_key_parameter'],'native_store_initialized_as_plain_dict':True,
        'native_retrieve_body_has_principal_or_owner_branch':False,
        'native_body_AST_sha256':sha256_hex(canonical_json(ast.dump(body,include_attributes=False))),
        'claim_scope':'Only the exact pinned native retrieve function and its direct HTTP caller; no claim about external middleware, current actor/owner, deployed settings or dynamic substitutions.'})
    return result


def prepare_retrieval_subject_inputs(*,env,policy,target_sha256,session,source_root,bindings):
    """Keep approved subject/operation plans separate from native source support."""
    from .owned_support import prepare_owned_subjects
    support=probe_stored_retrieval_support(env.engine.version,source_root)
    if support['source_support']['source_bytes_verified'] is not True:
        raise ValueError('C_STORED_RETRIEVAL_VERIFIED_SOURCE_REQUIRED')
    prepared=prepare_owned_subjects(env=env,policy=policy,target_sha256=target_sha256,
        session=session,support=support['source_support'],bindings=bindings)
    return {'schema':'guard-sglang-retrieval-subject-input-preparation/1',
        'source_review':support,'source_review_sha256':sha256_hex(canonical_json(support)),
        'subject_preparation':prepared,
        'object_owner_decision_source_required_before_dispatch':True,
        'native_key_check_establishes_object_owner_policy':False,
        'source_local_lookup_fact_establishes_live_unauthorized_access':False,
        'HTTP_dispatch_enabled':False,'actual_subject_or_object_authorization_verified':False,
        'whole_check_verified':False}


ARTIFACT='sglang-stored-retrieval-source-support.json'


def _selected_scope(check,env,policy,plan,attempt_id,target_sha256):
    from guard.models import DataOrigin
    from .trial_scope import _scope
    _scope(env)
    if (check.id!='REQ-06' or check.executor!='stored_responses'
            or not plan.hash_ok() or not policy.hash_ok() or plan.inputs.policy!=policy.ref()
            or env.ref() not in plan.inputs.environments or not plan.item(check.id).selected
            or plan.item(check.id).check_revision!=check.revision or plan.item(check.id).executor!=check.executor
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}',attempt_id) is None
            or type(target_sha256) is not str or re.fullmatch('[0-9a-f]{64}',target_sha256) is None):
        raise ValueError('C_STORED_RETRIEVAL_SELECTED_GRAPH_REQUIRED')
    return {'plan_ref':plan.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'environment_ref':env.ref().model_dump(mode='json'),'check_revision':check.revision,
        'attempt_id':attempt_id,'target_sha256':target_sha256}


def attach_stored_retrieval_source(draft,*,check,env,policy,plan,attempt_id,target_sha256,source_root,workdir):
    """Preserve the original draft; attach only exact fixed-source support."""
    from guard.executors.base import DraftArtifact
    from .log_collection import prepare_log_outputs,publish_log_original
    scope=_selected_scope(check,env,policy,plan,attempt_id,target_sha256)
    if any(a.name==ARTIFACT for a in draft.artifacts):raise ValueError('C_STORED_RETRIEVAL_SOURCE_ALREADY_ATTACHED')
    review=probe_stored_retrieval_support(env.engine.version,source_root)
    packet={'schema':'guard-sglang-stored-retrieval-source-original/1','scope':scope,'review':review,
        'actual_target_source_binding_verified':False,'actual_actor_owner_effect_verified':False,
        'whole_check_verified':False}
    raw=canonical_json(packet)
    if len(raw)>262144:raise ValueError('C_STORED_RETRIEVAL_SOURCE_ARTIFACT_BOUND')
    path=prepare_log_outputs(workdir,[ARTIFACT])[ARTIFACT];publish_log_original(path,raw)
    draft.artifacts.append(DraftArtifact(name=ARTIFACT,path=path,collector=packet['schema']))
    return draft


def review_stored_retrieval_source_report(store,report_ref,evidence_ref,*,source_root):
    from guard.runtime.bounded import strict_json
    from guard.store.packs import get_pack
    from .field_originals import _report_graph,_reader_for_report,_result_for_report,_original
    report,plan,results=_report_graph(store,report_ref)
    evd=_reader_for_report(store,report,plan,evidence_ref);result=_result_for_report(report,results,evd)
    if evd.check_id!='REQ-06':raise ValueError('C_STORED_RETRIEVAL_REPORT_CHECK_CHANGED')
    raw,artifact=_original(store,evd,ARTIFACT,262144);packet=strict_json(raw,limit=262144)
    if (type(packet) is not dict or set(packet)!={'schema','scope','review','actual_target_source_binding_verified',
            'actual_actor_owner_effect_verified','whole_check_verified'}
            or packet['schema']!='guard-sglang-stored-retrieval-source-original/1' or type(packet['scope']) is not dict
            or any(packet[k] is not False for k in ('actual_target_source_binding_verified',
                'actual_actor_owner_effect_verified','whole_check_verified'))):
        raise ValueError('C_STORED_RETRIEVAL_REPORT_SOURCE_CHANGED')
    env=store.resolve(evd.environment);policy=store.resolve(plan.inputs.policy)
    check=get_pack(store,plan.inputs.pack).checks['REQ-06']
    expected=_selected_scope(check,env,policy,plan,evd.execution.attempt_id,packet['scope'].get('target_sha256'))
    review=probe_stored_retrieval_support(env.engine.version,source_root)
    if packet['scope']!=expected or packet['review']!=review:
        raise ValueError('C_STORED_RETRIEVAL_REPORT_SOURCE_CHANGED')
    return {'schema':'guard-sglang-stored-retrieval-source-report/1',
        'source_report_ref':report.ref().model_dump(mode='json'),'evidence_ref':evd.ref().model_dump(mode='json'),
        'original_result_ref':result.ref().model_dump(mode='json'),'original_security_verdict':result.verdicts.security.value,
        'source_artifact_sha256':artifact.sha256,'same_selected_source_support_graph_verified':True,
        'source_review':review,'original_observations_and_verdict_preserved':True,
        'actual_target_source_binding_verified':False,'actual_actor_owner_effect_verified':False,
        'official_report':False,'whole_check_verified':False}


def recipe_files():
    from . import owned_support,owned_contract_probe,trial_scope
    from guard.adapters import vllm_file_read_sensor
    from .log_collection_report import recipe_files as parent
    return parent()|{Path(__file__),Path(owned_support.__file__),Path(owned_contract_probe.__file__),Path(trial_scope.__file__),Path(vllm_file_read_sensor.__file__),
        Path(owned_support.__file__).with_name('assets')/'owned_api_pins.json'}
