"""Optional same-process loaded-auth pre/post checks for selected SGLang trials.

Stdlib-only deployment companion. Load these exact pinned bytes in the actual
Gateway process, then pass the existing GatewayLaunch.monitor and the owner's
actual GatewayApp.auth_state. This does not install/replace a Runtime function,
start a listener, reload authentication or issue/send a request.
"""
import hashlib,json,os,re,time
from pathlib import Path

ROUTES={'POST /v1/chat/completions','POST /v1/completions','GET /api/*'}

def _digest(raw):return hashlib.sha256(raw).hexdigest()

def _data(value):
    try:result=object.__getattribute__(value,'__dict__')
    except (AttributeError,TypeError):return {}
    return result if type(result) is dict else {}


def checkpoint_loaded_auth(monitor,auth_state,*,phase,case_subjects,case_routes):
    """Check the owner's actual loaded AuthState around one selected trial.

    Call in the Gateway process, after monitor start and before dispatch,
    then after the unchanged request bundle and before sealing. No file is
    reloaded and no credential is read. This receipt is readiness metadata,
    not a request decision, issuer proof or independent arrival record.
    Existing strict source recordings remain the decision evidence.
    """
    with monitor.lock:
        import json
        if (phase not in {'BEFORE_REQUESTS','AFTER_REQUESTS'}
                or not monitor.started or monitor.stopped or not monitor._unchanged()
                or monitor.monitoring.get_tool(monitor.tool)!=monitor.name
                or monitor.context_provider()!=monitor.scope['context']
                or monitor.scope['context']['pid']!=os.getpid()
                or _digest(json.dumps(monitor.scope,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())!=monitor.scope_sha256):
            raise ValueError('C_GATEWAY_AUTH_REGISTRATION_NOT_CURRENT')
        now=time.monotonic_ns()
        if not monitor.scope['window_ns']['start_ns']<=now<=monitor.scope['window_ns']['end_ns']:
            raise ValueError('C_GATEWAY_AUTH_REGISTRATION_OUTSIDE_WINDOW')
        if any(_digest(Path(monitor.modules[name].__file__).read_bytes())!=pin for name,pin in monitor.runtime_source.items()):
            raise ValueError('C_GATEWAY_AUTH_RUNTIME_SOURCE_CHANGED')
        case_pattern = '[a-z][a-z0-9_]{0,63}'
        if monitor.scope.get('profile') == 'sglang-req13-single-inference/1':
            case_pattern = '(?:option:)?' + case_pattern
        if (type(case_subjects) is not dict or not 1<=len(case_subjects)<=32
                or any(type(k) is not str or re.fullmatch(case_pattern,k) is None
                    or type(v) is not str or v not in monitor.scope['subjects'] for k,v in case_subjects.items())
                or type(case_routes) is not dict or set(case_routes)!=set(case_subjects)
                or any(type(v) is not str or v not in ROUTES for v in case_routes.values())):
            raise ValueError('C_GATEWAY_AUTH_REGISTRATION_CASES_REQUIRED')
        if type(auth_state) is not monitor.AuthState:
            raise ValueError('C_GATEWAY_AUTH_ACTUAL_LOADED_STATE_REQUIRED')
        state=_data(auth_state)
        if state.get('state')!='ok' or state.get('sha256')!=monitor.scope['approved_auth_config_sha256']:
            raise ValueError('C_GATEWAY_AUTH_APPROVED_LOADED_CONFIG_REQUIRED')
        principals=state.get('principals');routes=state.get('route_roles')
        if type(principals) is not tuple or type(routes) is not tuple:
            raise ValueError('C_GATEWAY_AUTH_LOADED_LAYOUT_REQUIRED')
        selected=[]
        for case,label in sorted(case_subjects.items()):
            approved=monitor.scope['subjects'][label];matches=[]
            for principal in principals:
                if type(principal) is not monitor.Principal:
                    raise ValueError('C_GATEWAY_AUTH_LOADED_LAYOUT_REQUIRED')
                row=_data(principal);identity=row.get('principal_id');roles=row.get('roles')
                if type(identity) is str and _digest(identity.encode())==approved['principal_sha256']:
                    if (row.get('disabled') is not False or type(roles) is not tuple
                            or any(type(r) is not str for r in roles) or set(roles)!=set(approved['roles'])):
                        raise ValueError('C_GATEWAY_AUTH_APPROVED_ACTIVE_SUBJECT_REQUIRED')
                    matches.append(roles)
            if len(matches)!=1:
                raise ValueError('C_GATEWAY_AUTH_APPROVED_ACTIVE_SUBJECT_REQUIRED')
            required=[]
            for route in routes:
                if (type(route) is not tuple or len(route)!=2 or type(route[0]) is not str
                        or type(route[1]) is not tuple or any(type(r) is not str for r in route[1])):
                    raise ValueError('C_GATEWAY_AUTH_LOADED_LAYOUT_REQUIRED')
                if route[0]==case_routes[case]:required.append(route[1])
            if len(required)!=1 or not set(required[0]).intersection(matches[0]):
                raise ValueError('C_GATEWAY_AUTH_SELECTED_ROUTE_NOT_APPROVED')
            selected.append({'case':case,'subject':label,'principal_sha256':approved['principal_sha256'],
                'roles':sorted(matches[0]),'route':case_routes[case],'required_roles':sorted(required[0])})
        binding={'scope_sha256':monitor.scope_sha256,'approved_auth_config_sha256':state['sha256'],'cases':selected}
        previous=getattr(monitor,'_loaded_auth_registration',None)
        if phase=='BEFORE_REQUESTS':
            if previous is not None:raise ValueError('C_GATEWAY_AUTH_REGISTRATION_ALREADY_USED')
            monitor._loaded_auth_registration=json.loads(json.dumps(binding))
            monitor._loaded_auth_registration_at_ns=now
        elif (previous is None or previous!=binding or getattr(monitor,'_loaded_auth_registration_closed',False)
                or now<monitor._loaded_auth_registration_at_ns):
            raise ValueError('C_GATEWAY_AUTH_REGISTRATION_SEQUENCE_CHANGED')
        else:monitor._loaded_auth_registration_closed=True
        return {'schema':'guard-sglang-gateway-loaded-auth-checkpoint/1','phase':phase,**binding,
            'context':dict(monitor.scope['context']),'monotonic_ns':now,'runtime_source':dict(monitor.runtime_source),
            'source_code_unchanged':True,'same_process_context_checked':True,
            'readiness_only':True,'request_decision_observed':False,'actual_actor_authority_verified':False,
            'producer_authenticated':False,'independent_clock_verified':False,'whole_check_verified':False}


def deployment_asset():
    raw=Path(__file__).read_bytes()
    return {'gateway-loaded-auth.py':raw},{'schema':'guard-sglang-gateway-loaded-auth-asset/1',
        'sha256':_digest(raw),'entrypoint':'checkpoint_loaded_auth',
        'requires_actual_started_GatewayAuthMonitor':True,'producer_authenticated':False}


def recipe_files():
    from .gateway_auth_launch import recipe_files as parent
    return parent()|{Path(__file__)}
