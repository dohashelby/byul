"""Owned response-store/task metadata; no content, credentials or task APIs."""
import asyncio
import contextvars
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import types

PROFILE='sglang-native-stored-responses/1'
SCHEMA='guard-sglang-stored-response-events/1'
BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
CATALOG_SHA256='d020949d17f38b1fc656da3bdb4b786cd3730dd8e9fb1d5dfd175cf2e748c803'
SEALED_HELPER_SHA256='8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
SERVING='sglang.srt.entrypoints.openai.serving_responses'
PROTOCOL='sglang.srt.entrypoints.openai.protocol'
TOKENIZER='sglang.srt.managers.tokenizer_manager'
IO='sglang.srt.managers.io_struct'
METHODS=('create_responses','responses_full_generator','_run_background_request','retrieve_responses','cancel_responses')
POINTS={SERVING:{'OpenAIServingResponses':METHODS},TOKENIZER:{'TokenizerManager':('abort_request',)}}
PREFIX='resp_byul_req06_'
SETTINGS='/guard-lifecycle/responses-settings.json'
KEY_FILE='responses-key.json'
STATUSES=frozenset({'queued','in_progress','completed','cancelled','failed','incomplete'})
_BASE=None


def _artifact(path,expected,*,private=False):
    path=Path(path)
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('SGLANG_RESPONSE_ASSET_UNVERIFIED')
    before=path.stat();fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
    with os.fdopen(fd,'rb') as stream:
        opened=os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not 0<opened.st_size<=262144:raise ValueError('SGLANG_RESPONSE_ASSET_UNVERIFIED')
        if private and (not hasattr(os,'geteuid') or opened.st_uid!=os.geteuid() or stat.S_IMODE(opened.st_mode)!=0o600):
            raise ValueError('SGLANG_RESPONSE_PRIVATE_KEY_UNVERIFIED')
        raw=stream.read(262145);after=os.fstat(stream.fileno())
    stamp=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if len(raw)!=opened.st_size or len({stamp(s) for s in (before,opened,after,path.stat())})!=1 or hashlib.sha256(raw).hexdigest()!=expected:
        raise ValueError('SGLANG_RESPONSE_ASSET_UNVERIFIED')
    return raw


def fields(value):
    try:
        cls=type(value)
        for parent in type.__dict__['__mro__'].__get__(cls,type(cls)):
            members=type.__dict__['__dict__'].__get__(parent,type(parent))
            if '__dict__' not in members:continue
            descriptor=members['__dict__']
            if type(descriptor) is not types.GetSetDescriptorType:return {}
            result=descriptor.__get__(value,cls)
            return result if type(result) is dict else {}
    except (AttributeError,TypeError):pass
    return {}


def exported(module,name):
    value=sys.modules.get(module)
    return vars(value).get(name) if type(value) is types.ModuleType else None


def decode_key(raw):
    if type(raw) is not bytes or not 0<len(raw)<=1024:raise ValueError('SGLANG_RESPONSE_KEY_INVALID')
    try:
        value=json.loads(raw)
        if (type(value) is not dict or set(value)!={'schema','session','key_hex'}
                or value['schema']!='guard-sglang-response-observer-key/1' or type(value['session']) is not str
                or re.fullmatch('[0-9a-f]{32}',value['session']) is None or type(value['key_hex']) is not str
                or re.fullmatch('[0-9a-f]{64}',value['key_hex']) is None
                or json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()!=raw):raise ValueError
        return value['session'],bytes.fromhex(value['key_hex']),hashlib.sha256(raw).hexdigest()
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_RESPONSE_KEY_INVALID') from None


def fingerprint(key,domain,value):
    return hmac.new(key,domain.encode()+b'\0'+value,hashlib.sha256).hexdigest()


def configure(base,release,key_raw):
    if (base.PROFILE!='vllm-native-lifecycle-metadata/8' or base.SCHEMA!='guard-native-lifecycle-events/8'
            or release.get('source_status')!='TAG_SOURCE_CANDIDATE'):raise ValueError('SGLANG_RESPONSE_BASE_UNVERIFIED')
    _artifact(base.__file__,BASE_SHA256)
    session,key,key_sha=decode_key(key_raw)
    sources={p.removesuffix('.py').replace('/','.'):m['sha256'] for p,m in release['sources'].items()}
    if set(sources)!={SERVING,PROTOCOL,TOKENIZER,IO}:raise ValueError('SGLANG_RESPONSE_SOURCE_SCOPE_INVALID')
    base.PROFILE,base.SCHEMA,base.COMMIT=PROFILE,SCHEMA,release['source_commit']
    base.CONFIG_PATH=SETTINGS
    base.SOURCE_SHA,base.POINTS,base.FUNCTION_POINTS,base.HANDLER_POINTS=sources,POINTS,{},{}
    base.MAX_ROWS,base.MAX_BYTES,base.__file__=2048,2*1024**2,__file__
    parent=base.Observer;writer_parent=base.Writer
    active=contextvars.ContextVar('guard_sglang_response_call',default=None)

    def valid_id(value):return type(value) is str and 0<len(value.encode('utf-8','surrogatepass'))<=512
    def owned(value):return valid_id(value) and value.startswith(PREFIX)
    def rid_hash(value):return fingerprint(key,'stored-response-id',value.encode('utf-8','surrogatepass')) if valid_id(value) else None

    def selected(value,rid):
        if type(value) is not dict or len(value)>64:return None,None,False
        matches=[];complete=True
        for name,obj in value.items():
            if type(name) is not str:complete=False
            elif name==rid:matches.append(obj)
        return (matches[0] if len(matches)==1 else None),len(matches),complete

    def task_literal(task,name):
        cls=exported('_asyncio','Task')
        if type(task) is not cls:return None
        for parent in type.__dict__['__mro__'].__get__(cls,type(cls)):
            members=type.__dict__['__dict__'].__get__(parent,type(parent))
            if name not in members:continue
            descriptor=members[name]
            if type(descriptor) not in (types.GetSetDescriptorType,types.MemberDescriptorType):return None
            try:return descriptor.__get__(task,cls)
            except (AttributeError,TypeError):return None
        return None

    class Writer(writer_parent):
        def write(self,event,payload):
            # Writer.__init__ emits START directly, before Observer.emit runs.
            if event=='START':payload={**payload,'response_key_sha256':key_sha}
            return super().write(event,payload)

    class Observer(parent):
        def __init__(self,config,config_sha):
            if config.get('session')!=session:raise ValueError('SGLANG_RESPONSE_SESSION_KEY_MISMATCH')
            super().__init__(config,config_sha)
            self._response_pid,self._response_serial,self._response_lock,self._response_salt=os.getpid(),0,threading.Lock(),os.urandom(32)

        def wrap(self,module,point,original):
            expected={c+'.'+m for c,methods in POINTS.get(module,{}).items() for m in methods}
            if (point not in expected or not inspect.isfunction(original) or inspect.isgeneratorfunction(original)
                    or inspect.isasyncgenfunction(original)):raise ValueError('SGLANG_RESPONSE_POINT_INVALID')
            observer=self

            def opaque(value,kind):
                return fingerprint(key,kind,observer._response_salt+b':'+str(id(value)).encode()) if value is not None else None

            def response_meta(value):
                known=type(value) is exported(PROTOCOL,'ResponsesResponse')
                data=fields(value) if known else {}
                status=data.get('status')
                return {'object_hmac_sha256':opaque(value,'response-object') if known else None,
                    'id_hmac_sha256':rid_hash(data.get('id')),
                    'status':status if type(status) is str and status in STATUSES else None}

            def store(owner,rid):
                d=fields(owner) if type(owner) is exported(SERVING,'OpenAIServingResponses') else {}
                response,n_response,a=selected(d.get('response_store'),rid)
                messages,n_messages,b=selected(d.get('msg_store'),rid)
                task,n_task,c=selected(d.get('background_tasks'),rid)
                state=task_literal(task,'_state');must_cancel=task_literal(task,'_must_cancel')
                enabled=d.get('enable_response_store')
                return {'selection_complete':a and b and c,'response_matches':n_response,'message_matches':n_messages,'task_matches':n_task,
                    'enable_response_store':enabled if type(enabled) is bool else None,'response':response_meta(response),
                    'message_count':len(messages) if type(messages) in (list,tuple) and len(messages)<2**31 else None,
                    'task_object_hmac_sha256':opaque(task,'response-task'),
                    'task_state_literal':state if type(state) is str and state in {'PENDING','FINISHED','CANCELLED'} else None,
                    'task_must_cancel_literal':must_cancel if type(must_cancel) is bool else None}

            def tokenizer(owner,rid):
                d=fields(owner) if type(owner) is exported(TOKENIZER,'TokenizerManager') else {}
                state,n,complete=selected(d.get('rid_to_state'),rid)
                known=type(state) is exported(TOKENIZER,'ReqState')
                flag=fields(state).get('abort_sent') if known else None
                return {'selection_complete':complete,'matches':n,'state_object_hmac_sha256':opaque(state,'request-state') if known else None,
                    'abort_sent':flag if type(flag) is bool else None}

            def emit(frame,phase,result=None,error=None):
                try:
                    serving=module==SERVING
                    required={SERVING,PROTOCOL} if serving else {TOKENIZER,IO}
                    observer.emit('SG_RESPONSE',{'point':point,'source_module':module,'source_verified':required<=set(observer.modules),
                        'operation':frame['operation'],'parent_operation':frame['parent_operation'],'phase':phase,
                        'owner_hmac_sha256':opaque(frame['owner'],'serving-owner' if serving else 'tokenizer-owner'),
                        'serving_owner_hmac_sha256':frame['serving_owner_hmac_sha256'],
                        'response_id_hmac_sha256':rid_hash(frame['rid']),
                        'native_request_hmac_sha256':fingerprint(key,'native-request',frame['rid'].encode('utf-8','surrogatepass')),
                        'request_store':frame['store'],'request_background':frame['background'],
                        'previous_response_id_hmac_sha256':rid_hash(frame['previous']),
                        'store_state':store(frame['owner'],frame['rid']) if serving else None,
                        'previous_store_state':store(frame['owner'],frame['previous']) if serving and valid_id(frame['previous']) else None,
                        'tokenizer_state':tokenizer(frame['owner'],frame['rid']) if not serving else None,
                        'returned_response':response_meta(result) if phase=='RETURN' and serving else None,
                        'cancelled_error_observed':type(error) is asyncio.CancelledError,
                        'object_owner_verified':False,'worker_effect_verified':False,'output_delivery_verified':False,
                        'whole_scope_complete':False,'producer_authenticated':False})
                except Exception:pass

            def enter(args,kwargs):
                try:
                    owner=args[0] if args else kwargs.get('self')
                    request=args[1] if len(args)>1 else kwargs.get('request')
                    if module==SERVING and point.rsplit('.',1)[-1] not in {'retrieve_responses','cancel_responses'}:
                        if type(request) is not exported(PROTOCOL,'ResponsesRequest'):return None
                        data=fields(request);rid=data.get('request_id')
                    else:
                        rid=args[1] if len(args)>1 else kwargs.get('rid' if module==TOKENIZER else 'response_id');data={}
                    if not owned(rid):return None
                    if observer._response_pid!=os.getpid():
                        observer._response_pid,observer._response_serial,observer._response_lock,observer._response_salt=os.getpid(),0,threading.Lock(),os.urandom(32)
                    with observer._response_lock:
                        observer._response_serial+=1;operation=observer._response_serial
                    caller=active.get();caller=caller if type(caller) is dict and caller['pid']==os.getpid() and not caller['closed'] else None
                    store_flag,background=data.get('store'),data.get('background')
                    frame={'pid':os.getpid(),'closed':False,'owner':owner,'rid':rid,'operation':operation,
                        'parent_operation':caller['operation'] if caller else None,
                        'serving_owner_hmac_sha256':opaque(owner,'serving-owner') if module==SERVING else caller['serving_owner_hmac_sha256'] if caller else None,
                        'store':store_flag if type(store_flag) is bool else None,'background':background if type(background) is bool else None,
                        'previous':data.get('previous_response_id') if valid_id(data.get('previous_response_id')) else None}
                    token=active.set(frame);emit(frame,'CALL');return frame,token
                except Exception:return None

            def finish(scope,phase,result=None,error=None):
                if scope is not None:emit(scope[0],phase,result,error)

            if inspect.iscoroutinefunction(original):
                @functools.wraps(original)
                async def coroutine(*args,**kwargs):
                    scope=enter(args,kwargs)
                    try:
                        result=await original(*args,**kwargs)
                    except BaseException as error:
                        finish(scope,'RAISE',error=error);raise
                    else:
                        finish(scope,'RETURN',result);return result
                    finally:
                        if scope is not None:scope[0]['closed']=True;active.reset(scope[1])
                return coroutine
            @functools.wraps(original)
            def synchronous(*args,**kwargs):
                scope=enter(args,kwargs)
                try:result=original(*args,**kwargs)
                except BaseException as error:finish(scope,'RAISE',error=error);raise
                else:finish(scope,'RETURN',result);return result
                finally:
                    if scope is not None:scope[0]['closed']=True;active.reset(scope[1])
            return synchronous

    base.Writer,base.Observer=Writer,Observer
    return base


def install(*,expected_key_sha256,allow_sealed=False):
    global _BASE
    if _BASE is not None:return False
    try:
        if type(allow_sealed) is not bool or type(expected_key_sha256) is not str or re.fullmatch('[0-9a-f]{64}',expected_key_sha256) is None:return False
        catalog=json.loads(_artifact('/guard-lifecycle/sglang_response_sources.json',CATALOG_SHA256))
        if catalog.get('schema')!='guard-sglang-stored-response-source-candidates/1':return False
        version=importlib.metadata.version('sglang');row,=[r for r in catalog['releases'] if r['version']==version]
        key=_artifact('/guard-lifecycle/'+KEY_FILE,expected_key_sha256,private=True)
        base=types.ModuleType('_guard_sglang_responses_base8');base.__file__='/guard-lifecycle/guard_lifecycle_base.py'
        exec(compile(_artifact(base.__file__,BASE_SHA256),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
        configure(base,row,key)
        if allow_sealed:
            filename='/guard-lifecycle/guard_sealed_session.py';helper=types.ModuleType('_guard_sglang_responses_sealed')
            exec(compile(_artifact(filename,SEALED_HELPER_SHA256),filename,'exec',dont_inherit=True,optimize=0),vars(helper))
            installed=helper.install_observer(base,SETTINGS)
        else:installed=base.install(SETTINGS,open_sink=True)
        if not installed:return False
        _BASE=base;return True
    except Exception:return False
