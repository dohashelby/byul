"""Record one owned HTTP-to-engine ID mapping as two session-keyed digests."""
import contextvars
import hashlib
import hmac
import inspect
import json
import os
from pathlib import Path
import re
import sys
import time


OWNED = re.compile(rb'byul-lif10-[0-9a-f]{32}-disconnect')
ORIGIN = Path('/guard-byul-id')
OUT = Path('/guard-byul-id-output')
CTX = contextvars.ContextVar('byul-owned-id-scope',default=None)
PID = os.getpid()
POINTER = None


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def session_hash(key, label, value):
    return hmac.new(key,b'byul-lif10-id-pair/1\0'+label+b'\0'+bytes.fromhex(value),hashlib.sha256).hexdigest()


def append(name, value):
    raw=(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()
    path=OUT/name
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
    try:
        os.write(fd,raw)
    finally:
        os.close(fd)


def install():
    global POINTER
    if not ORIGIN.is_dir() or not OUT.is_dir():
        return
    identity=os.environ.get('BYUL_ID_POD_UID','')
    if not re.fullmatch('[a-f0-9-]{36}',identity):
        return
    from fastapi import FastAPI
    cfg=json.loads((ORIGIN/'config.json').read_bytes())
    key=(ORIGIN/'secret.key').read_bytes()
    assert len(key)==32
    s=json.loads(Path('/guard-lifecycle/settings.json').read_bytes())['session']
    assert s==cfg['session']
    start_ticks=int(Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19])
    common={'pid':PID,'start_ticks':start_ticks,'pod_uid':identity,'session':s}
    mon=sys.monitoring
    tool=next((n for n in (5,4,3) if mon.get_tool(n) is None),None)
    if tool is None:
        return
    app_code=FastAPI.__call__.__code__
    status=set()

    def report(message, **values):
        if message not in status:
            status.add(message)
            append(f'loader-{PID}.jsonl',{'utc_ns':time.time_ns(),**common,'status':message,**values})

    def resolve():
        global POINTER
        if POINTER is not None:
            return
        module=sys.modules.get('vllm.v1.engine.input_processor')
        owner=getattr(module,'InputProcessor',None)
        function=getattr(owner,'assign_request_id',None)
        if function is None:
            return
        f=inspect.unwrap(function)
        path=Path(f.__code__.co_filename)
        observed=digest(path.read_bytes())
        if observed!=cfg['input_processor_sha256'] or not path.as_posix().endswith('/vllm/v1/engine/input_processor.py'):
            report('SOURCE_PIN_DIFFERENT',observed_sha256=observed)
            return
        guard=sys.modules.get('guard_lifecycle_sensor')
        native=getattr(getattr(guard,'_BASE',None),'id_sha',None)
        if not callable(native):
            report('NATIVE_OBSERVER_ID_DIGEST_UNAVAILABLE')
            return
        POINTER=(f.__code__,native)
        mon.set_local_events(tool,f.__code__,mon.events.PY_RETURN)
        report('BOUNDARY_READY',source_sha256=observed,first_line=f.__code__.co_firstlineno)

    def on_app_start(code, _):
        if os.getpid()!=PID or code is not app_code:
            return
        try:
            scope=sys._getframe(1).f_locals.get('scope')
            if not isinstance(scope,dict) or scope.get('type')!='http':
                return
            if scope.get('path')=='/health':
                resolve()
                return
            if scope.get('path')!='/v1/completions':
                return
            request=[v for k,v in scope.get('headers',[]) if k.lower()==b'x-request-id' and isinstance(v,bytes)]
            if len(request)!=1 or OWNED.fullmatch(request[0]) is None:
                return
            resolve()
            CTX.set({'http_hash':session_hash(key,b'http',digest(request[0])),'claimed':False})
        except (OSError,AttributeError,ValueError,TypeError,RuntimeError):
            report('OWNED_CONTEXT_READ_ERROR')

    def on_return(code, _, returned):
        if os.getpid()!=PID:
            return
        try:
            if code is app_code:
                context=CTX.get()
                if context is not None:
                    context['claimed']=True
                CTX.set(None)
                return
            if POINTER is None or code is not POINTER[0]:
                return
            context=CTX.get()
            if not context or context['claimed']:
                return
            frame=sys._getframe(1)
            if frame.f_code is not code:
                return
            request=frame.f_locals.get('request')
            value=getattr(request,'request_id',None)
            if type(value) is not str or not 1<=len(value)<=512:
                report('INTERNAL_ID_UNAVAILABLE')
                return
            native=POINTER[1](value)
            if not isinstance(native,str) or re.fullmatch('[0-9a-f]{64}',native) is None:
                report('NATIVE_ID_DIGEST_UNAVAILABLE')
                return
            context['claimed']=True
            append('pair.jsonl',{'utc_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns(),**common,
                   'boundary':'InputProcessor.assign_request_id:return','source_sha256':cfg['input_processor_sha256'],
                   'http_request_session_hash':context['http_hash'],
                   'internal_request_session_hash':session_hash(key,b'internal',native)})
        except (OSError,AttributeError,ValueError,TypeError,RuntimeError):
            report('BOUNDARY_READ_ERROR')

    mon.use_tool_id(tool,'byul-owned-http-id-map')
    mon.register_callback(tool,mon.events.PY_START,on_app_start)
    mon.register_callback(tool,mon.events.PY_RETURN,on_return)
    mon.set_local_events(tool,app_code,mon.events.PY_START|mon.events.PY_RETURN)


try:
    install()
except (ImportError,AttributeError,ValueError,OSError,RuntimeError,AssertionError):
    pass
