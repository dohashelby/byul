"""Source-pinned original HTTP probe, observed through tool-owned local events.

No HTTP implementation is copied or replaced. Only the response's request ID,
status and socket/clock metadata are read; response body and credentials are
never inspected by this observer. The original probe owns its existing body
handling and timeout/errors. This module has only standard-library imports.
"""
import ast,hashlib,http.client,inspect,ipaddress,json,os,re,secrets,socket,ssl,sys,threading,time,types
from urllib.parse import urlsplit

def sha(v):return hashlib.sha256(v).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()


class ProbeMonitor:
    def __init__(self,module,source,*,source_sha256,context_provider,scope,code_digest):
        if (type(source) is not bytes or sha(source)!=source_sha256 or type(module) is not types.ModuleType
                or type(module.probe) is not types.FunctionType or module.probe.__globals__ is not vars(module)
                or vars(module).get('http') is not __import__('http')
                or vars(module).get('json') is not json or vars(module).get('time') is not time):
            raise ValueError('C_ROLE_PROBE_SOURCE_REQUIRED')
        compiled=compile(source,module.__file__,'exec',dont_inherit=True,optimize=0)
        original=next((c for c in compiled.co_consts if type(c) is types.CodeType and c.co_name=='probe'),None)
        if original is None or code_digest(original)!=code_digest(module.probe.__code__):raise ValueError('C_ROLE_PROBE_CODE_CHANGED')
        self.module=module;self.fn=module.probe;self.code=self.fn.__code__;self.source_sha256=source_sha256
        tree=ast.parse(source);fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='probe')
        # The first line after getresponse is before any response body read.
        matches=[n.lineno for n in ast.walk(fn) if isinstance(n,ast.Assign) and len(n.targets)==1
            and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='raw' and isinstance(n.value,ast.Call)
            and isinstance(n.value.func,ast.Attribute) and isinstance(n.value.func.value,ast.Name)
            and n.value.func.value.id=='resp' and n.value.func.attr=='read']
        if len(matches)!=1:raise ValueError('C_ROLE_PROBE_HEADER_POINT_CHANGED')
        self.line=matches[0];self.context_provider=context_provider;self.context=context_provider()
        self.scope=json.loads(canonical(scope));self.scope_sha256=sha(canonical(scope))
        self.active={};self.records={};self.losses=0;self.calls=0;self.returns=0;self.started=False
        self.tool=4;self.name='guard_sglang_role_probe_'+self.scope_sha256[:16]
    def start(self):
        m=getattr(sys,'monitoring',None)
        if sys.version_info[:2]!=(3,12) or m is None:return False
        if m.get_tool(self.tool) is not None:return False
        m.use_tool_id(self.tool,self.name);self.m=m
        try:
            m.register_callback(self.tool,m.events.PY_START,lambda c,o:self._event('CALL',c))
            m.register_callback(self.tool,m.events.LINE,lambda c,line:self._event('HEADER',c,line=line))
            m.register_callback(self.tool,m.events.PY_RETURN,lambda c,o,value:self._event('RETURN',c,value=value))
            m.set_local_events(self.tool,self.code,m.events.PY_START|m.events.LINE|m.events.PY_RETURN)
            self.started=True;return True
        except BaseException:
            self._detach();raise
    def _detach(self):
        if self.m.get_tool(self.tool)==self.name:
            self.m.set_local_events(self.tool,self.code,0)
            for event in (self.m.events.PY_START,self.m.events.LINE,self.m.events.PY_RETURN):self.m.register_callback(self.tool,event,None)
            self.m.free_tool_id(self.tool)
    def _event(self,phase,code,*,line=None,value=None):
        if not self.started or code is not self.code or phase=='HEADER' and line!=self.line:return
        frame=inspect.currentframe();cursor=frame.f_back;target=None
        try:
            for _ in range(4):
                if cursor is None:break
                if cursor.f_code is code:target=cursor;break
                cursor=cursor.f_back
            if target is None:return
            key=(threading.get_ident(),id(target));local=target.f_locals
            if self.context_provider()!=self.context or sha(canonical(self.scope))!=self.scope_sha256:raise ValueError()
            if phase=='CALL':
                req=local.get('req');rid=req.get('id') if type(req) is dict else None
                if type(rid) is not str or not 0<len(rid)<=512 or self.calls>=64:raise ValueError()
                headers=req.get('headers');ids=[]
                if type(headers) is dict:
                    ids=[v for k,v in headers.items() if type(k) is str and k.lower()=='x-request-id']
                supplied=ids[0] if len(ids)==1 and type(ids[0]) is str and re.fullmatch('[0-9a-f]{32}',ids[0]) else None
                parts=urlsplit(req.get('url',''))
                own_read=req.get('method','GET')=='GET' and parts.path in {'/api/status','/api/policy','/api/collectors'} and not parts.query
                self.calls+=1;self.active[key]={'logical_id_sha256':sha(rid.encode()),'started_ns':time.monotonic_ns(),'header':None,
                    'management_request_id_sha256':sha(supplied.encode()) if own_read and supplied else None}
                return
            entry=self.active.get(key)
            if entry is None:return
            if phase=='HEADER':
                if entry['header'] is not None:raise ValueError()
                resp=local.get('resp');conn=local.get('conn')
                if type(resp) is not http.client.HTTPResponse or type(conn) is not http.client.HTTPConnection:raise ValueError()
                msg=vars(resp).get('headers')
                if type(msg) is not http.client.HTTPMessage:raise ValueError()
                items=vars(msg).get('_headers')
                if type(items) is not list or len(items)>256:raise ValueError()
                ids=[]
                for item in items:
                    if type(item) not in (tuple,list) or len(item)!=2 or type(item[0]) is not str:raise ValueError()
                    if item[0].lower()=='x-request-id':ids.append(item[1])
                header=ids[0] if len(ids)==1 and type(ids[0]) is str and re.fullmatch('[0-9a-f]{32}',ids[0]) else None
                channel=vars(conn).get('sock');local_hash=peer_hash=None;channel_kind=None
                if type(channel) in (socket.socket,ssl.SSLSocket):
                    local_endpoint=channel.getsockname();peer_endpoint=channel.getpeername()
                    if type(local_endpoint) is tuple and type(peer_endpoint) is tuple:
                        local_hash=sha(canonical({'address':str(ipaddress.ip_address(local_endpoint[0])),'port':local_endpoint[1]}))
                        peer_hash=sha(canonical({'address':str(ipaddress.ip_address(peer_endpoint[0])),'port':peer_endpoint[1]}))
                        channel_kind='TLS' if type(channel) is ssl.SSLSocket else 'TCP'
                response_id=sha(header.encode()) if header else None;request_id=entry['management_request_id_sha256']
                selected_id=response_id if response_id else request_id if len(ids)==0 else None
                entry['header']={'request_header_sha256':selected_id,'response_header_sha256':response_id,
                    'request_id_origin':'RESPONSE_HEADER' if response_id else 'REQUEST_HEADER' if selected_id else 'NONE',
                    'header_id_count':len(ids),'status':vars(resp).get('status'),
                    'received_monotonic_ns':time.monotonic_ns(),'received_wall_ns':time.time_ns(),
                    'local_endpoint_sha256':local_hash,'peer_endpoint_sha256':peer_hash,'channel_kind':channel_kind}
            else:
                self.returns+=1
                if type(value) is not dict or value.get('id') is None:raise ValueError()
                record={'schema':'guard-sglang-role-probe-receipt/1','scope_sha256':self.scope_sha256,
                    'source_sha256':self.source_sha256,'context':self.context,**entry,
                    'finished_ns':time.monotonic_ns(),'returned_outcome':value.get('outcome'),
                    'producer_authenticated':False,'independent_clock_calibrated':False,'whole_check_verified':False}
                if record['logical_id_sha256'] in self.records:raise ValueError()
                self.records[record['logical_id_sha256']]=record;del self.active[key]
        except BaseException:self.losses+=1
        finally:del frame,cursor,target
    def stop(self):
        if self.started:self._detach();self.started=False
        return {'calls':self.calls,'returns':self.returns,'open_calls':len(self.active),'metadata_losses':self.losses,
            'function_code_unchanged':self.module.probe is self.fn and self.fn.__code__ is self.code,
            'producer_authenticated':False}


def run_original_batch(source,*,source_sha256,base,scope,spec,require_monitor=False):
    """Original batch semantics, no credential arguments/env/stdout expansion.

    Invoked only by an explicit SGLang transport. Extra metadata is separate
    from original result fields; the original sanitizer is left unchanged.
    """
    if type(require_monitor) is not bool:raise ValueError('C_ROLE_PROBE_MONITOR_SELECTION_INVALID')
    if type(source) is not bytes or sha(source)!=source_sha256:raise ValueError('C_ROLE_PROBE_ASSET_CHANGED')
    if type(spec) is not dict or set(spec)!={'requests','timeout'} or type(spec['requests']) is not list or not 1<=len(spec['requests'])<=64:raise ValueError('C_ROLE_PROBE_BATCH_REQUIRED')
    module=types.ModuleType('_sglang_c_original_http_probe');module.__file__='guard-route-http-probe'
    exec(compile(source,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module))
    monitor=ProbeMonitor(module,source,source_sha256=source_sha256,context_provider=base._context,scope=scope,code_digest=base.code_digest)
    installed=monitor.start()
    if require_monitor and (not installed or type(monitor.context) is not dict):
        if installed:monitor.stop()
        raise RuntimeError('C_ROLE_PROBE_REQUIRED_MONITOR_UNAVAILABLE')
    requests=[]
    for original in spec['requests']:
        # The existing read API has no server-issued RequestRecords ID. Add
        # one owned metadata-only header to these already planned normal
        # reads; do not alter authorization, URL, body, probe count or roles.
        req=dict(original);parts=urlsplit(req.get('url',''))
        if req.get('method','GET')=='GET' and parts.path in {'/api/status','/api/policy','/api/collectors'} and not parts.query:
            headers=dict(req.get('headers') or {})
            if not any(type(k) is str and k.lower()=='x-request-id' for k in headers):headers['X-Request-ID']=secrets.token_hex(16)
            req['headers']=headers
        requests.append(req)
    try:results=[module.probe(req,float(spec['timeout'])) for req in requests]
    finally:summary=monitor.stop()
    for result in results:
        rid=result.get('id');record=monitor.records.get(sha(rid.encode())) if type(rid) is str else None
        result['sglang_auth_receipt']={'receipt':record,'accounting':summary,'monitor_installed':installed}
    return results
