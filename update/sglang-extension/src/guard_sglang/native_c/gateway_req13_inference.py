"""Explicit REQ13 controller preparation/reader for one existing inference actor.

Legacy REQ03 two-subject preparation, original native schema and producer bytes
are unchanged. The general label is a case reference, not an additional role.
"""
import importlib,json,re,sys,types
from pathlib import Path
from guard.models import canonical_json,sha256_hex,DataOrigin
from guard.runtime.bounded import strict_json
from .trial_scope import _scope
from .asset_sources import asset_bytes
from . import gateway_auth_monitor as parent
from . import gateway_req13_inference_monitor as source
from . import gateway_wrapper_origin as wrapper

PREPARATION='guard-sglang-req13-inference-preparation/1'

def prepare_req13_inference_gateway(*,env,policy,session,plan_sha256,target_sha256,attempt_sha256,
        context,approved_auth_config_sha256,principal,window_ns,max_calls=128,runtime_source=None):
    _scope(env);runtime_source=parent.checked_runtime_sources(runtime_source)
    if not policy.hash_ok() or not parent.valid_context(context):
        raise ValueError('C_REQ13_INFERENCE_EXAMPLE_SCOPE_REQUIRED')
    scope={'schema':source.SCHEMA,'profile':source.PROFILE,'check_id':'REQ-13','selected_route':'POST /v1/chat/completions',
        'engine_version':env.engine.version,'environment_sha256':env.content_sha256,'policy_sha256':policy.content_sha256,
        'plan_sha256':plan_sha256,'target_sha256':target_sha256,'attempt_sha256':attempt_sha256,'context':context,
        'approved_auth_config_sha256':approved_auth_config_sha256,'subjects':{'general':principal},'window_ns':window_ns,'max_calls':max_calls}
    return source.materialize(scope,session,asset_bytes('vllm_lifecycle_sensor.py'),Path(parent.__file__).read_bytes(),
        Path(source.__file__).read_bytes(),Path(wrapper.__file__).read_bytes(),runtime_source)

def validate_req13_preparation(prepared,*,env,policy):
    if type(prepared) is not dict or prepared.get('schema')!=PREPARATION or type(prepared.get('scope')) is not dict:
        raise ValueError('C_REQ13_INFERENCE_PREPARATION_REQUIRED')
    s=source.validate_scope(prepared['scope'])
    _,expected=prepare_req13_inference_gateway(env=env,policy=policy,session=prepared.get('session'),
        principal=s['subjects']['general'],runtime_source=prepared.get('runtime_source'),
        **{k:s[k] for k in ('plan_sha256','target_sha256','attempt_sha256','context','approved_auth_config_sha256','window_ns','max_calls')})
    if prepared!=expected:raise ValueError('C_REQ13_INFERENCE_PREPARATION_CHANGED')
    return s

def read_req13_inference_gateway(raw,prepared,*,env,policy):
    s=validate_req13_preparation(prepared,env=env,policy=policy)
    from .gateway_auth import _read_checked_gateway_chain
    return _read_checked_gateway_chain(raw,prepared,source.header(s,prepared['session'],
        prepared['assets']['gateway-auth-settings.json']['sha256']))

def prepare_response_inference_launch(*,selection,session,approved_auth_config_sha256,principal,
        window_duration_ns,max_calls,runtime_source=None):
    from .response_gateway_probe import prepare_response_gateway_observer
    descriptor=prepare_response_gateway_observer(**selection)
    if descriptor['endpoint']!='/v1/chat/completions' or type(window_duration_ns) is not int or not 0<window_duration_ns<2**63:
        raise ValueError('C_REQ13_INFERENCE_SELECTED_CHAT_WINDOW_REQUIRED')
    # These bounded placeholders validate the schema; neither is published as
    # actual process/time. begin_inference_launch reads both in the Gateway.
    sample={'pid':1,'start_ticks':1,'uid':0,'pid_namespace':1,'time_namespace':1,'boot_sha256':'0'*64,'time_offsets_sha256':'0'*64}
    assets,prepared=prepare_req13_inference_gateway(env=selection['env'],policy=selection['policy'],session=session,
        plan_sha256=selection['plan'].content_sha256,target_sha256=descriptor['scope']['target_sha256'],
        attempt_sha256=descriptor['scope']['attempt_sha256'],context=sample,approved_auth_config_sha256=approved_auth_config_sha256,
        principal=principal,window_ns={'start_ns':0,'end_ns':window_duration_ns},max_calls=max_calls,runtime_source=runtime_source)
    if max_calls<len(descriptor['gateway_cases']):raise ValueError('C_REQ13_INFERENCE_CASE_BOUND_REQUIRED')
    scope={k:v for k,v in prepared['scope'].items() if k not in {'context','window_ns'}}
    request={'schema':'guard-sglang-req13-inference-launch/1','scope':scope,'session':session,
        'window_duration_ns':window_duration_ns,'runtime_source':prepared['runtime_source'],
        'source_assets':{n:prepared['assets'][n]['sha256'] for n in ('gateway-auth-base.py','gateway-auth-monitor.py',
            'gateway-auth-req13-inference.py','gateway-wrapper-origin.py')}}
    # Source-local settings/preparation are published by begin(), never these
    # structural validation placeholders.
    actual_assets={n:assets[n] for n in request['source_assets']}
    actual_assets['req13-inference-launch.json']=canonical_json(request)
    return actual_assets,{'schema':'guard-sglang-req13-inference-launch-preparation/1','request_sha256':sha256_hex(canonical_json(request)),
        'assets':{n:{'sha256':sha256_hex(v),'bytes':len(v)} for n,v in actual_assets.items()},'response_descriptor':descriptor,
        'expected_subjects':{case:'general' for case in descriptor['gateway_cases']},'context_binding':'Read inside selected Gateway process at begin_inference_launch',
        'entrypoint_dispatched':False,'producer_authenticated':False,'whole_check_verified':False}

def prepare_inference_subject(*,auth_original,auth_original_sha256,principal_id,api_model,runtime_source=None):
    """Project the existing approved private auth config; never issue or write.

    Caller supplies its independently approved SHA and principal/model refs.
    Loading/authorization by a current Gateway is a separate source checkpoint.
    """
    if (type(auth_original) is not bytes or not 0<len(auth_original)<=262144 or sha256_hex(auth_original)!=auth_original_sha256
            or type(principal_id) is not str or re.fullmatch('[A-Za-z0-9][A-Za-z0-9._:-]{0,127}',principal_id) is None
            or type(api_model) is not str or not api_model):
        raise ValueError('C_REQ13_EXISTING_APPROVED_INFERENCE_INPUT_REQUIRED')
    pins=parent.checked_runtime_sources(runtime_source);module=importlib.import_module('serving_runtime.gateway.auth')
    raw=Path(module.__file__).read_bytes()
    if sha256_hex(raw)!=pins[module.__name__]:raise ValueError('C_REQ13_INFERENCE_PARSER_SOURCE_CHANGED')
    from guard.adapters.vllm_lifecycle_sensor import code_digest
    compiled=compile(raw,module.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    for name in ('_parse','_string_list'):
        fn=vars(module).get(name);expected=parent._child(compiled,name)
        if type(fn) is not types.FunctionType or fn.__globals__ is not vars(module) or expected is None or code_digest(fn.__code__)!=code_digest(expected):
            raise ValueError('C_REQ13_INFERENCE_PARSER_CODE_CHANGED')
    try:_,principals,routes=module._parse(strict_json(auth_original,limit=262144))
    except (ValueError,TypeError,KeyError,RecursionError):raise ValueError('C_REQ13_INFERENCE_CONFIG_INVALID') from None
    if (len(principals)!=1 or principals[0].principal_id!=principal_id or principals[0].disabled
            or principals[0].roles!=('inference',) or dict(routes).get(module.CHAT_ROUTE)!=('inference',)
            or principals[0].allowed_models is not None and api_model not in principals[0].allowed_models):
        raise ValueError('C_REQ13_EXACT_APPROVED_SINGLE_INFERENCE_REQUIRED')
    return {'schema':'guard-sglang-req13-existing-inference-input/1','approved_auth_config_sha256':auth_original_sha256,
        'principal':{'principal_sha256':sha256_hex(principal_id.encode()),'roles':['inference']},
        'credentials_issued':False,'config_written':False,'actual_loaded_config_verified':False,
        'actual_actor_authority_verified':False,'whole_check_verified':False}

def recipe_files():
    from .gateway_auth_launch import recipe_files as parent_recipe
    return parent_recipe()|{Path(__file__),Path(source.__file__),Path(wrapper.__file__),
        Path(__file__).parents[1]/'req13_gateway_entry.py'}
