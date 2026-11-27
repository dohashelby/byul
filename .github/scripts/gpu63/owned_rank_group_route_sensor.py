"""Read selected registered routes when the owned serving app first handles health."""
import json
import os
import re
import sys
import time
from pathlib import Path


def install():
    uid = os.environ.get('BYUL_B_OBSERVER_POD_UID','')
    if not re.fullmatch('[a-f0-9-]{36}',uid):
        return
    folder = Path('/guard-b-output')
    if not folder.is_dir():
        return
    from fastapi import FastAPI
    mon = sys.monitoring
    event = mon.events.PY_START
    tool = next((number for number in (5,4,3) if mon.get_tool(number) is None),None)
    if tool is None:
        return
    target = FastAPI.__call__.__code__
    paths = {'/health','/v1/completions','/v1/chat/completions','/v1/responses','/v1/responses/{response_id}',
             '/tokenize','/start_profile','/stop_profile','/sleep','/wake_up','/collective_rpc','/load_lora_adapter','/unload_lora_adapter'}
    out = folder / f'routes-{uid}.json'
    creator_pid = os.getpid()
    response_flag = 'VLLM_DEBUG_LOG_API_SERVER_RESPONSE'

    def object_name(obj):
        return (obj.__module__+'.'+obj.__qualname__
                if obj is not None and isinstance(getattr(obj,'__qualname__',None),str) else None)

    def observation(code, _):
        try:
            if os.getpid() != creator_pid:
                return
            frame = sys._getframe(1)
            if frame.f_code is not code:
                return
            info = frame.f_locals
            scope = info.get('scope')
            if not isinstance(scope,dict) or scope.get('type')!='http' or scope.get('path')!='/health':
                return
            app = info['self']
            if type(app) is not FastAPI or app.middleware_stack is None:
                return
            available = {getattr(route,'path','') for route in app.routes}
            env_module=sys.modules.get('vllm.envs')
            resolved=None
            found=False
            if env_module is not None:
                try:
                    value=getattr(env_module,response_flag)
                    found=True
                    if type(value) in (int,bool):
                        resolved=value
                except (AttributeError,ValueError,TypeError):
                    pass
            configured=[]
            for middleware in app.user_middleware:
                arguments=getattr(middleware,'kwargs',getattr(middleware,'options',{}))
                configured.append({'middleware_class':object_name(middleware.cls),
                                   'dispatch':object_name(arguments.get('dispatch'))})
            active=[]
            layer=app.middleware_stack
            while layer is not None and len(active)<32:
                active.append(object_name(type(layer)))
                layer=getattr(layer,'app',None)
            data = {'utc_ns':time.time_ns(),'pod_uid':uid,'pid':os.getpid(),'app_debug':app.debug,
                    'registered_top_level_paths':{name:name in available for name in sorted(paths)},
                    'registered_debug_prefix_count':sum(isinstance(p,str) and (p=='/debug' or p.startswith('/debug/'))
                                                         for p in available),
                    'response_debug_logging':{
                        'setting_name':response_flag,'vllm_env_resolver_recognizes':found,'vllm_env_resolved_value':resolved,
                        'process_environment_has_setting':response_flag in os.environ,
                        'app_level_user_middleware':configured,'built_asgi_stack_classes':active,
                    }}
            fd = os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            try: os.write(fd,json.dumps(data,sort_keys=True).encode())
            finally: os.close(fd)
        except (OSError,TypeError,AttributeError,KeyError):
            return
        finally:
            if out.is_file():
                mon.set_local_events(tool,target,0)

    mon.use_tool_id(tool,'byul-owned-route-observer')
    mon.register_callback(tool,event,observation)
    mon.set_local_events(tool,target,event)


try:
    install()
except (ImportError,AttributeError,OSError,RuntimeError,ValueError):
    pass
