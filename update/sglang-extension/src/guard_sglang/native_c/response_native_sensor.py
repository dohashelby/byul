"""Standalone stdlib-only exact response observer. No engine/common mutation.

Every helper is an existing source-pinned private asset, not a replacement
module. build() returns an isolated producer capability for one owned scope.
"""
import ast,contextvars,hashlib,inspect,json,os,re,sys,threading,time,types
from copy import deepcopy
from pathlib import Path

ARTIFACT='sglang-response-native-recording.json'
MODULE='sglang.srt.entrypoints.http_server'
POINTS={'/v1/completions':'openai_v1_completions','/v1/chat/completions':'openai_v1_chat_completions'}
OPTIONS=('echo','return_prompt_text','return_token_ids','logprobs','prompt_logprobs')
HELPER_PINS={'base': 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39', 'bounded': '25c81666a17e13651c0b5b3bd67c9f310c6feee8311fcac408404d895dc67290', 'provenance': '8e580a4c1e68f54a3c5b527ceaf8f1e54a51a76e80d91039a81cbd2034fc4f45', 'renderer': 'd306fb5fbe04bffa9dc239b59f1c99832d2c61702558f1a34bbc6eaf9982bfb2', 'field_helper': 'deaf4a2bbc740abcae0a430a04d620b12dc65bbfaad30c4adcc6d754442d855e'}
CATALOG_PINS={'http': '8582cdf46f7e6c3152262a058d2e085e505565da0fa2b6cd6d4f4d9ea759000d', 'input': 'f6ad215ec3a641212d0e3383ddf6f500218ba62676d639c852ac96094d49a3c6'}
_RESPONSE_CPYTHON_VERSIONS = {(3, 12, 3), (3, 12, 15), (3, 12, 16)}


def monitoring_runtime():
    """Use only the tested CPython patch releases with code-local callbacks."""
    monitor = getattr(sys, "monitoring", None)
    events = getattr(monitor, "events", None)
    if (sys.implementation.name != "cpython" or sys.version_info[:3] not in _RESPONSE_CPYTHON_VERSIONS
            or not all(callable(getattr(monitor, name, None)) for name in (
                "get_tool", "use_tool_id", "register_callback", "set_local_events", "free_tool_id"))
            or not all(type(getattr(events, name, None)) is int for name in ("PY_START", "PY_RETURN", "LINE"))):
        raise ValueError("C_RESPONSE_NATIVE_INTERPRETER_UNSUPPORTED")
    return monitor

def sha256_hex(raw):return hashlib.sha256(raw).hexdigest()
def canonical_json(value):return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')

def build(*,base,bounded,provenance,renderer,field_helper,http_catalog_raw,input_catalog_raw):
    for name,module in {'base':base,'bounded':bounded,'provenance':provenance,'renderer':renderer,'field_helper':field_helper}.items():
        if type(module) is not types.ModuleType or sha256_hex(Path(module.__file__).read_bytes())!=HELPER_PINS[name]:
            raise ValueError('C_RESPONSE_NATIVE_HELPER_SOURCE_CHANGED')
    if sha256_hex(http_catalog_raw)!=CATALOG_PINS['http'] or sha256_hex(input_catalog_raw)!=CATALOG_PINS['input']:
        raise ValueError('C_RESPONSE_NATIVE_CATALOG_CHANGED')
    http_catalog=json.loads(http_catalog_raw);input_catalog=json.loads(input_catalog_raw)
    strict_json=bounded.strict_json;fields=field_helper.fields;_context=renderer._context;BASE_SHA256=HELPER_PINS['base']
    def validate_case(prepared):
        if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-response-case-inputs/1'
                or prepared.get('version') not in {'0.5.22','0.5.23'} or prepared.get('endpoint') not in POINTS
                or type(prepared.get('cases')) is not list or not 1<=len(prepared['cases'])<=64
                or type(prepared.get('attempt_id')) is not str):
            raise ValueError('C_RESPONSE_NATIVE_SELECTED_SCOPE_REQUIRED')
    def response_native_preparation(prepared,*,context,start_ns,end_ns,max_requests=32):
        validate_case(prepared)
        if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-response-case-inputs/1'
                or prepared.get('version') not in {'0.5.22','0.5.23'} or prepared.get('endpoint') not in POINTS
                or type(prepared.get('cases')) is not list or not 1<=len(prepared['cases'])<=64
                or type(prepared.get('attempt_id')) is not str or not _context(context)
                or type(start_ns) is not int or type(end_ns) is not int or not 0<=start_ns<end_ns<2**63
                or end_ns-start_ns>300*10**9 or type(max_requests) is not int or not 1<=max_requests<=64):
            raise ValueError('C_RESPONSE_NATIVE_SELECTED_SCOPE_REQUIRED')
        return {'schema':'guard-sglang-response-native-preparation/1','case_preparation_sha256':sha256_hex(canonical_json(prepared)),
            'attempt_id':prepared['attempt_id'],'version':prepared['version'],'endpoint':prepared['endpoint'],
            'environment_ref':deepcopy(prepared['environment_ref']),'plan_ref':deepcopy(prepared['plan_ref']),
            'policy_ref':deepcopy(prepared['policy_ref']),'target_sha256':prepared['target_sha256'],
            'context':deepcopy(context),'start_ns':start_ns,'end_ns':end_ns,'max_requests':max_requests,
            'producer_source_sha256':sha256_hex(Path(__file__).read_bytes()),'whole_check_verified':False}


    def _points(version,endpoint):
        chat=endpoint=='/v1/chat/completions';suffix='serving_chat' if chat else 'serving_completions'
        klass='OpenAIServingChat' if chat else 'OpenAIServingCompletion'
        path='sglang/srt/entrypoints/openai/'+suffix+'.py'
        row=next(r for r in input_catalog['releases'] if r['version']==version)
        pin=row['sources'][path]
        http=next(r for r in http_catalog['releases'] if r['version']==version)
        return {'http':(MODULE,POINTS[endpoint],http['sources']['sglang/srt/entrypoints/http_server.py']),
            'convert':('sglang.srt.entrypoints.openai.'+suffix,klass+'._convert_to_internal_request',pin),
            'builder':('sglang.srt.entrypoints.openai.'+suffix,klass+('._build_chat_response' if chat else '._build_completion_response'),pin)}


    def _function(table,module,qualname):
        m=table.get(module)
        if type(m) is not types.ModuleType:return None
        value=m
        for part in qualname.split('.'):
            if type(value) is types.ModuleType:
                value=vars(value).get(part)
            elif issubclass(type(value),type):
                value=type.__getattribute__(value,'__dict__').get(part)
            else:
                return None
        return value if type(value) is types.FunctionType else None


    def option_metadata(value):
        d=fields(value)
        return {name:('ABSENT' if name not in d else 'NULL' if d[name] is None else 'TRUE' if d[name] is True
            else 'FALSE' if d[name] is False else 'SMALL_POSITIVE_INT' if type(d[name]) is int and 0<d[name]<=20
            else 'ZERO' if type(d[name]) is int and d[name]==0 else 'OTHER_TYPE_OR_RANGE') for name in OPTIONS}


    class ResponseNativeMonitor:
        def __init__(self,prepared,*,module_table=None,context_reader=None,file_reader=None):
            if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-response-native-preparation/1'
                    or prepared.get('producer_source_sha256')!=sha256_hex(Path(__file__).read_bytes())
                    or not _context(prepared.get('context')) or prepared['context']['pid']!=os.getpid()
                    or sha256_hex(Path(base.__file__).read_bytes())!=BASE_SHA256
                    or module_table is None and (context_reader is not None or file_reader is not None)):
                raise ValueError('C_RESPONSE_NATIVE_MONITOR_SCOPE_OR_HELPER_CHANGED')
            self.prepared=deepcopy(prepared);self.scope_sha256=sha256_hex(canonical_json(prepared));self.pid=os.getpid()
            self.example=module_table is not None;self.table=sys.modules if module_table is None else module_table
            if type(self.table) is not dict:raise ValueError('C_RESPONSE_NATIVE_MODULE_TABLE_INVALID')
            self.context_reader=context_reader or base._context;self.reader=file_reader or renderer
            self.context=self.context_reader()
            if self.context!=prepared['context']:raise ValueError('C_RESPONSE_NATIVE_CURRENT_CONTEXT_CHANGED')
            self.tool=5;self.name='guard_sglang_response_'+self.scope_sha256[:16];self.lock=threading.RLock()
            self.invocation=contextvars.ContextVar(self.name,default=None);self.rows=[];self.loss=0;self.overflow=0
            self.active_scopes={}
            self.active=0;self.started=False;self.closed=False;self.functions={};self.codes={};self.echo_line=None
            self.tool_owned=False

        def _snapshots(self):
            output={}
            for point,(module,qualname,pin) in _points(self.prepared['version'],self.prepared['endpoint']).items():
                fn=_function(self.table,module,qualname)
                value=provenance.inspect_selected_source_body(fn,module_name=module,qualname=qualname,expected_source_sha256=pin['sha256'],
                    code_digest=base.code_digest,context_reader=self.context_reader,file_reader=self.reader,
                    module_table=self.table if self.example else None)
                if (not value['selected_current_body_file_correspondence'] or value['source_file_identity'][5]!=pin['size']
                        or value['context_before']!=self.context or value['context_after']!=self.context):
                    raise ValueError('C_RESPONSE_NATIVE_SELECTED_BODY_UNVERIFIED')
                if point in self.functions and fn is not self.functions[point]:raise ValueError('C_RESPONSE_NATIVE_FUNCTION_CHANGED')
                self.functions[point]=fn;self.codes[fn.__code__]=point;output[point]=value
            return output

        def start(self):
            if self.started or self.closed:raise ValueError('C_RESPONSE_NATIVE_MONITOR_ALREADY_USED')
            self.m=monitoring_runtime();self.before=self._snapshots()
            if self.m.get_tool(self.tool) is not None:raise ValueError('C_RESPONSE_NATIVE_MONITOR_TOOL_BUSY')
            if self.prepared['endpoint']=='/v1/completions':
                fn=self.functions['builder'];pin=_points(self.prepared['version'],self.prepared['endpoint'])['builder'][2]
                raw,_=self.reader._read_source(fn.__code__.co_filename,pin['sha256'])
                lines=[n.lineno for n in ast.walk(ast.parse(raw)) if isinstance(n,ast.Assign) and isinstance(n.value,ast.BinOp)
                    and isinstance(n.value.op,ast.Add) and isinstance(n.value.left,ast.Subscript)
                    and isinstance(n.value.left.value,ast.Name) and n.value.left.value.id=='echo_prompts'
                    and any(isinstance(t,ast.Name) and t.id=='text' for t in n.targets)]
                if len(lines)!=1:raise ValueError('C_RESPONSE_NATIVE_ECHO_POINT_UNVERIFIED')
                self.echo_line=lines[0]
            self.m.use_tool_id(self.tool,self.name)
            self.tool_owned=True
            try:
                for event,callback in ((self.m.events.PY_START,lambda c,o:self._event('ENTRY',c)),
                    (self.m.events.PY_RETURN,lambda c,o,v:self._event('RETURN',c,v)),
                    (self.m.events.LINE,lambda c,l:self._line(c,l))):self.m.register_callback(self.tool,event,callback)
                self.started_ns=time.monotonic_ns();self.started=True
                for code in self.codes:self.m.set_local_events(self.tool,code,self.m.events.PY_START|self.m.events.PY_RETURN|self.m.events.LINE)
            except BaseException:self.abort();raise
            return self

        def _line(self,code,line):
            row=self.invocation.get()
            if not (self.started and not self.closed and row is not None and self.codes.get(code)=='builder' and line==self.echo_line):return
            frame=inspect.currentframe();cursor=frame.f_back
            try:
                for _ in range(6):
                    if cursor is None:break
                    if cursor.f_code is code:
                        if ('builder',id(cursor)) in row['_open'] and cursor.f_locals.get('request') is row['_parsed']:
                            row['echo_prefix_line_observed']=True
                        break
                    cursor=cursor.f_back
            except BaseException:self.loss+=1
            finally:del frame,cursor

        def _event(self,phase,code,value=None):
            row=self.invocation.get()
            point=self.codes.get(code)
            if not self.started or self.closed or point is None or row is None and point!='convert':return
            frame=inspect.currentframe();cursor=frame.f_back;selected=None
            try:
                for _ in range(6):
                    if cursor is None:break
                    if cursor.f_code is code:selected=cursor;break
                    cursor=cursor.f_back
                if selected is None:return
                fn=self.functions[point];module,qualname,_=_points(self.prepared['version'],self.prepared['endpoint'])[point]
                if (os.getpid()!=self.pid or self.context_reader()!=self.context or selected.f_globals is not fn.__globals__
                        or _function(self.table,module,qualname) is not fn or fn.__code__ is not code):
                    self.loss+=1;return
                request=selected.f_locals.get('request');key=(point,id(selected))
                scope=fields(selected.f_locals.get('raw_request')).get('scope')
                with self.lock:
                    if self.closed:return
                    if row is None:
                        # SGLang awaits conversion in an executor thread without
                        # copying contextvars. Match both live objects by identity.
                        row=self.active_scopes.get(id(scope))
                        if row is None or row['_scope'] is not scope or row['_parsed'] is not request:return
                    if phase=='ENTRY':
                        if point=='http':
                            if scope is not row['_scope'] or row['_parsed'] is not None:self.loss+=1;return
                            row['_parsed']=request
                        elif request is not row['_parsed'] or point=='convert' and scope is not row['_scope']:
                            row['unmatched_calls']+=1;return
                        if len(row['events'])>=32:row['event_bound_reached']=True;return
                        row['_open'].add(key)
                    elif key not in row['_open']:return
                    if len(row['events'])>=32:
                        row['event_bound_reached']=True
                        if phase!='ENTRY':row['_open'].remove(key)
                        return
                    event={'point':point,'phase':phase,'monotonic_ns':time.monotonic_ns(),'parsed_options':option_metadata(request)}
                    if point=='convert' and phase=='RETURN':
                        valid=type(value) is tuple and len(value)==2 and value[1] is request
                        data=fields(value[0]) if valid else {}
                        event['converted_request_same_parsed_object']=valid
                        event['internal_option_flags']={k:('TRUE' if data.get(k) is True else 'FALSE' if data.get(k) is False
                            else 'SMALL_POSITIVE_INT' if type(data.get(k)) is int and 0<data[k]<=20 else 'ZERO'
                            if type(data.get(k)) is int and data[k]==0 else 'NULL_OR_OTHER')
                            for k in ('return_logprob','top_logprobs_num','return_prompt_token_ids')}
                    if point=='builder' and phase=='RETURN':
                        choices=fields(value).get('choices');valid=type(choices) is list and 0<len(choices)<=64
                        event['bounded_nonempty_choices']=valid
                        event['option_output_fields_present']=sorted({k for choice in choices for k in ('token_ids','prompt_token_ids','output_token_ids','response_token_ids','logprobs')
                            if fields(choice).get(k) is not None}) if valid else []
                    row['events'].append(event)
                    if phase!='ENTRY':row['_open'].remove(key)
            except BaseException:self.loss+=1
            finally:del frame,cursor,selected

        def abort(self):
            with self.lock:
                if self.closed:return
                if self.tool_owned and self.m.get_tool(self.tool)==self.name:
                    for code in self.codes:self.m.set_local_events(self.tool,code,0)
                    for event in (self.m.events.PY_START,self.m.events.PY_RETURN,self.m.events.LINE):
                        self.m.register_callback(self.tool,event,None)
                    self.m.free_tool_id(self.tool)
                self.tool_owned=False
                self.closed=True

        def seal(self):
            with self.lock:
                if not self.started or self.closed or self.active:raise ValueError('C_RESPONSE_NATIVE_NOT_CLOSED_OR_ACTIVE')
                owned=self.m.get_tool(self.tool)==self.name
                try:after=self._snapshots();source_stable=all(self.before[k]['body_code_sha256']==after[k]['body_code_sha256']
                    and self.before[k]['source_file_identity']==after[k]['source_file_identity'] for k in self.before)
                finally:self.abort()
                return canonical_json({'schema':'guard-sglang-response-native-recording/1','preparation':self.prepared,
                    'scope_sha256':self.scope_sha256,'input_kind':'EXAMPLE' if self.example else 'FIELD_CANDIDATE',
                    'started_ns':self.started_ns,'finished_ns':time.monotonic_ns(),'context':self.context,
                    'sources_before':self.before,'sources_after':after,'source_snapshots_stable':source_stable,'monitor_tool_still_owned':owned,
                    'rows':self.rows,'metadata_failures':self.loss,'request_bound_reached':self.overflow>0,
                    'producer_authenticated':False,'actual_actor_authority_verified':False,'independent_clock_verified':False,
                    'native_worker_effect_verified':False,'whole_check_verified':False})


    class ResponseNativeMiddleware:
        def __init__(self,app,*,monitor):
            if not callable(app) or type(monitor) is not ResponseNativeMonitor:raise ValueError('C_RESPONSE_NATIVE_MIDDLEWARE_REQUIRED')
            self.app,self.monitor=app,monitor

        async def __call__(self,scope,receive,send):
            m=self.monitor;p=m.prepared;stamp=time.monotonic_ns()
            if (not m.started or m.closed or type(scope) is not dict or scope.get('type')!='http' or scope.get('method')!='POST'
                    or scope.get('path')!=p['endpoint'] or not p['start_ns']<=stamp<=p['end_ns']):
                return await self.app(scope,receive,send)
            with m.lock:
                if len(m.rows)+m.active>=p['max_requests']:m.overflow+=1;selected=False
                elif id(scope) in m.active_scopes:m.loss+=1;selected=False
                else:
                    row={'_scope':scope,'_parsed':None,'_open':set(),'events':[],'unmatched_calls':0,'event_bound_reached':False,
                        'echo_prefix_line_observed':False,'started_ns':stamp}
                    m.active_scopes[id(scope)]=row;m.active+=1;selected=True
            if not selected:return await self.app(scope,receive,send)
            request=[];response=[];request_bytes=0;response_bytes=0
            request_done=False;response_done=False;status=None;receive_calls=0;start_count=0;packet_loss=False
            request_id=None;headers=scope.get('headers',[])
            if type(headers) is list and len(headers)<=256:
                ids=[h[1] for h in headers if type(h) in (tuple,list) and len(h)==2 and type(h[0]) is bytes and h[0].lower()==b'x-request-id']
                if len(ids)==1 and type(ids[0]) is bytes and re.fullmatch(rb'[A-Za-z0-9_.:-]{8,128}',ids[0]):request_id=sha256_hex(ids[0])
            async def observed_receive():
                nonlocal request_bytes,request_done,receive_calls,packet_loss
                msg=await receive();receive_calls+=1
                if type(msg) is dict and msg.get('type')=='http.request' and type(msg.get('body',b'')) is bytes:
                    body=msg.get('body',b'');request_bytes+=len(body)
                    if request_done:packet_loss=True
                    if request_bytes<=128*1024:request.append(body)
                    else:packet_loss=True
                    if not msg.get('more_body',False):request_done=True
                return msg
            async def observed_send(msg):
                nonlocal response_bytes,response_done,status,start_count,packet_loss
                if type(msg) is dict and msg.get('type')=='http.response.start':
                    start_count+=1;status=msg.get('status')
                if type(msg) is dict and msg.get('type')=='http.response.body' and type(msg.get('body',b'')) is bytes:
                    if response_done:packet_loss=True
                    body=msg.get('body',b'');response_bytes+=len(body)
                    if response_bytes<1_000_000:response.append(body)
                    else:packet_loss=True
                    if not msg.get('more_body',False):response_done=True
                return await send(msg)
            token=m.invocation.set(row);returned=False
            try:
                result=await self.app(scope,observed_receive,observed_send);returned=True;return result
            finally:
                m.invocation.reset(token);request_sha=None
                with m.lock:del m.active_scopes[id(scope)]
                try:
                    if request_done and not packet_loss:
                        payload=strict_json(b''.join(request),limit=128*1024)
                        if type(payload) is dict:request_sha=sha256_hex(canonical_json(payload))
                except Exception:pass
                raw=b''.join(response);open_count=len(row.pop('_open'));row.pop('_scope');row.pop('_parsed')
                row.update(request_fixture_sha256=request_sha,request_header_sha256=request_id,
                    probe_body_utf8_sha256=sha256_hex(raw.decode('utf-8','replace').encode()) if response_done and not packet_loss else None,
                    response_bytes_sha256=sha256_hex(raw) if response_done and not packet_loss else None,
                    request_bytes=request_bytes,response_bytes=response_bytes,status=status if type(status) is int and 100<=status<=599 else None,
                    request_message_complete=request_done,response_message_complete=response_done,response_start_count=start_count,
                    receive_calls=receive_calls,asgi_returned=returned,packet_loss_or_bound=packet_loss,open_handler_calls=open_count,
                    finished_ns=time.monotonic_ns())
                with m.lock:m.rows.append(row);m.active-=1


    def publish_native_response(monitor,directory):
        """Use the existing nofollow directory helper; never create an approval."""
        if os.name!='posix':raise ValueError('C_RESPONSE_NATIVE_PRIVATE_POSIX_DIRECTORY_REQUIRED')
        fd=base._open_directory(str(directory))
        try:
            info=os.fstat(fd)
            if info.st_uid!=os.geteuid() or info.st_mode&0o777!=0o700:
                raise ValueError('C_RESPONSE_NATIVE_PRIVATE_DIRECTORY_REQUIRED')
            raw=monitor.seal()
            if len(raw)>512*1024:raise ValueError('C_RESPONSE_NATIVE_RECORDING_LIMIT')
            name='response-native-'+monitor.scope_sha256+'.json'
            out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            with os.fdopen(out,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
            os.fsync(fd)
            return {'name':name,'bytes':len(raw),'sha256':sha256_hex(raw),'producer_authenticated':False}
        finally:os.close(fd)


    return {'preparation':response_native_preparation,'validate_case':validate_case,'Monitor':ResponseNativeMonitor,'Middleware':ResponseNativeMiddleware,
        'publish':publish_native_response,'points':_points,'monitoring_runtime':monitoring_runtime}
