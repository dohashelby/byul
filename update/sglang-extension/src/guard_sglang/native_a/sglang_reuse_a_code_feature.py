"""Passive current exec feature snapshot during a source-bound owned call.

Stdlib target code only. Never calls get_exec/engine/properties, changes
configuration, inspects request values or claims refusal/code consumption.
Trusted bootstrap supplies original immutable dependency/code helpers and a
private request binding callback; no saved JSON can arm this monitor.
"""
import ast,dis,hashlib,json,os,sys,threading,time,types
from dataclasses import dataclass,field
from pathlib import Path
from .sglang_reuse_a_recording_context import _context,_integer

CATALOG_SHA256='8780a8515bf9afb5196834575d38a0edb1ad5fad1ea0f8baad22b7042119aa55'
RUNTIME='sglang.srt.runtime_context'
CALLER='sglang.srt.managers.tokenizer_manager'
POINT='TokenizerManager._validate_one_request'
FEATURE='enable_custom_logit_processor'


def _hash(v):return type(v) is str and len(v)==64 and all(c in '0123456789abcdef' for c in v)
def _canonical(v):return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def _sha(v):return hashlib.sha256(v).hexdigest()


def feature_source_release(version):
    if type(version) is not str or version not in {'0.5.22','0.5.23'}:
        raise ValueError('SGLANG_CODE_FEATURE_VERSION_UNSUPPORTED')
    raw=Path(__file__).with_name('assets').joinpath('sglang_reuse_a_code_feature_sources.json').read_bytes()
    if _sha(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_CODE_FEATURE_CATALOG_CHANGED')
    data=json.loads(raw)
    if data.get('schema')!='guard-sglang-code-feature-source-candidates/1':
        raise ValueError('SGLANG_CODE_FEATURE_CATALOG_INVALID')
    rows=[r for r in data['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_CODE_FEATURE_VERSION_UNSUPPORTED')
    return rows[0]


@dataclass(frozen=True)
class SglangReuseACodeFeatureSite:
    version:str
    runtime_source_sha256:str
    caller_source_sha256:str
    runtime_code_sha256:str
    caller_code_sha256:str
    calls:tuple
    returns:tuple
    code:types.CodeType=field(repr=False)
    caller_code:types.CodeType=field(repr=False)
    bag_class:type=field(repr=False)


def prepare_code_feature_site(runtime_module,caller_original,*,version,dependency,code_digest):
    if (sys.implementation.name!='cpython' or sys.version_info[:2]!=(3,12) or sys.flags.optimize!=0
            or type(runtime_module) is not types.ModuleType or vars(runtime_module).get('__name__')!=RUNTIME
            or type(caller_original) is not types.FunctionType or not all(callable(v) for v in (dependency,code_digest))):
        raise ValueError('SGLANG_CODE_FEATURE_SOURCE_ABI_UNSUPPORTED')
    release=feature_source_release(version);namespace=vars(runtime_module)
    getter=namespace.get('get_exec');bag=namespace.get('_ConfigBag')
    if (type(getter) is not types.FunctionType or getter.__globals__ is not namespace
            or type(bag) is not type or type.__getattribute__(bag,'__dict__').get('__module__')!=RUNTIME
            or caller_original.__globals__.get('get_exec') is not getter):
        raise ValueError('SGLANG_CODE_FEATURE_EXPORT_UNMATCHED')
    code_map={};raws={}
    for module,path in ((RUNTIME,namespace.get('__file__')),(CALLER,caller_original.__code__.co_filename)):
        pin=release['sources'][module.replace('.','/')+'.py']
        if type(path) is not str or not Path(path).is_absolute():raise ValueError('SGLANG_CODE_FEATURE_PATH_INVALID')
        raw=dependency(path,pin['sha256'])
        if type(raw) is not bytes or len(raw)!=pin['size'] or _sha(raw)!=pin['sha256']:
            raise ValueError('SGLANG_CODE_FEATURE_SOURCE_BYTES_UNMATCHED')
        raws[module]=raw;selected={}
        def visit(code):
            selected.setdefault(code.co_qualname,[]).append(code)
            for child in code.co_consts:
                if type(child) is types.CodeType:visit(child)
        visit(compile(raw,path,'exec',dont_inherit=True,optimize=0));code_map[module]=selected
    checks=[(getter,RUNTIME,'get_exec'),(caller_original,CALLER,POINT)]
    descriptor=type.__getattribute__(bag,'__dict__')
    if (type(descriptor.get('__dict__')) is not types.GetSetDescriptorType
            or descriptor['__dict__'].__objclass__ is not bag):
        raise ValueError('SGLANG_CODE_FEATURE_BAG_ABI_UNSUPPORTED')
    for name in ('__init__','__getattr__','_set','_set_sub'):
        checks.append((descriptor.get(name),RUNTIME,'_ConfigBag.'+name))
    for fn,module,point in checks:
        candidates=code_map[module].get(point,[])
        if (type(fn) is not types.FunctionType or fn.__module__!=module or fn.__qualname__!=point
                or len(candidates)!=1 or code_digest(fn.__code__)!=code_digest(candidates[0])
                or not _hash(code_digest(fn.__code__))):
            raise ValueError('SGLANG_CODE_FEATURE_LOADED_CODE_UNMATCHED')
    # Only direct already occurring get_exec calls in this original method.
    tree=ast.parse(raws[CALLER]);cls=next(n for n in tree.body if type(n) is ast.ClassDef and n.name=='TokenizerManager')
    fn=next(n for n in cls.body if type(n) is ast.FunctionDef and n.name=='_validate_one_request')
    nodes=[n for n in ast.walk(fn) if type(n) is ast.Call and type(n.func) is ast.Name
        and n.func.id=='get_exec' and not n.args and not n.keywords]
    instructions=list(dis.get_instructions(caller_original.__code__));calls=[]
    for i,ins in enumerate(instructions[:-1]):
        p=ins.positions
        if ins.opname=='CALL' and any((p.lineno,p.end_lineno,p.col_offset,p.end_col_offset)==
                (n.lineno,n.end_lineno,n.col_offset,n.end_col_offset) for n in nodes):
            calls.append((ins.offset,instructions[i+1].offset))
    returns=tuple(i.offset for i in dis.get_instructions(getter.__code__) if i.opname in {'RETURN_VALUE','RETURN_CONST'})
    if len(calls)!=len(nodes) or not 1<=len(calls)<=16 or not returns:
        raise ValueError('SGLANG_CODE_FEATURE_CALL_ABI_UNSUPPORTED')
    return SglangReuseACodeFeatureSite(version,release['sources'][RUNTIME.replace('.','/')+'.py']['sha256'],
        release['sources'][CALLER.replace('.','/')+'.py']['sha256'],code_digest(getter.__code__),
        code_digest(caller_original.__code__),tuple(calls),returns,getter.__code__,caller_original.__code__,bag)


def feature_site_descriptor(site):
    return dict(schema='guard-sglang-code-feature-site/1',version=site.version,
        runtime_source_sha256=site.runtime_source_sha256,caller_source_sha256=site.caller_source_sha256,
        runtime_code_sha256=site.runtime_code_sha256,caller_code_sha256=site.caller_code_sha256,
        calls=[list(c) for c in site.calls],returns=list(site.returns),feature=FEATURE,
        current_target_qualified=False,producer_authenticated=False)


def validate_feature_site_descriptor(value,*,version):
    # Source/call ABI is path-independent. The immutable code_digest includes
    # the actual filename: the live prepare path checks loaded vs compiled code
    # at that SAME filename, never a code SHA from a different installation.
    expected=feature_source_release(version)['site']
    dynamic={'runtime_code_sha256','caller_code_sha256'}
    if (type(value) is not dict or set(value)!=set(expected)|dynamic
            or any(not _hash(value[k]) for k in dynamic)
            or _canonical({k:v for k,v in value.items() if k not in dynamic})!=_canonical(expected)):
        raise ValueError('SGLANG_CODE_FEATURE_SITE_UNMATCHED')
    return value


def snapshot_effective_code_feature(value,bag_class):
    """Exact original class and built-in dictionaries, no property access."""
    if type(bag_class) is not type or type(value) is not bag_class:return None
    namespace=type.__getattribute__(bag_class,'__dict__');descriptor=namespace.get('__dict__')
    if type(descriptor) is not types.GetSetDescriptorType or descriptor.__objclass__ is not bag_class:return None
    root=descriptor.__get__(value,bag_class)
    if (type(root) is not dict or type(root.get('_path')) is not str or root['_path']!='exec'
            or type(root.get('_subs')) is not dict):return None
    features=root.get('features')
    if type(features) is not bag_class or root['_subs'].get('features') is not features:return None
    row=descriptor.__get__(features,bag_class)
    if (type(row) is not dict or type(row.get('_path')) is not str or row['_path']!='exec.features'
            or type(row.get('_fields')) is not dict):return None
    flag=row.get(FEATURE)
    if type(flag) is not bool or row['_fields'].get(FEATURE) is not flag:return None
    return flag


class SglangReuseACodeFeatureMonitor:
    def __init__(self,site,*,tool_id,binding_provider,emit,max_events=256):
        if (type(site) is not SglangReuseACodeFeatureSite or type(site.code) is not types.CodeType
                or type(site.caller_code) is not types.CodeType or type(site.bag_class) is not type
                or sys.implementation.name!='cpython' or sys.version_info[:2]!=(3,12) or not hasattr(sys,'monitoring')
                or type(tool_id) is not int or tool_id not in {3,4} or not callable(binding_provider) or not callable(emit)
                or type(max_events) is not int or not 1<=max_events<=256):
            raise ValueError('SGLANG_CODE_FEATURE_MONITOR_INPUT_INVALID')
        mon=sys.monitoring
        if mon.get_tool(tool_id) is not None:raise ValueError('SGLANG_CODE_FEATURE_TOOL_OCCUPIED')
        self.site=site;self.tool_id=tool_id;self.bind=binding_provider;self.emit=emit;self.maximum=max_events
        self.pid=os.getpid();self.count=0;self.lock=threading.Lock();self.closed=False
        self.name='byul-sglang-code-feature-'+os.urandom(8).hex()
        mon.use_tool_id(tool_id,self.name)
        try:
            mon.register_callback(tool_id,mon.events.PY_RETURN,self._returned)
            mon.set_local_events(tool_id,site.code,mon.events.PY_RETURN)
        except BaseException:
            self.close();raise ValueError('SGLANG_CODE_FEATURE_MONITOR_UNAVAILABLE') from None
        if hasattr(os,'register_at_fork'):os.register_at_fork(after_in_child=self.close)

    def _returned(self,code,offset,value):
        if self.closed or self.pid!=os.getpid() or code is not self.site.code or offset not in self.site.returns:return
        try:
            frame=sys._getframe(1);caller=frame.f_back
            if frame.f_code is not code or caller is None or caller.f_code is not self.site.caller_code:return
            call=next((a for a,b in self.site.calls if a<=caller.f_lasti<b),None)
            if call is None:return
            binding=self.bind(self.site,caller)
            keys={'scope_sha256','operation','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256','context'}
            if (type(binding) is not dict or set(binding)!=keys or not _context(binding['context'])
                    or binding['context']['pid']!=os.getpid() or not _integer(binding['operation'],1)
                    or any(not _hash(binding[k]) for k in keys-{'operation','context'})):return
            # No configuration data is inspected before selected private bind.
            flag=snapshot_effective_code_feature(value,self.site.bag_class)
            if type(flag) is not bool:return
            with self.lock:
                if self.count>=self.maximum:return
                self.count+=1
                self.emit('CODE_FEATURE_SNAPSHOT',dict(schema='guard-sglang-code-feature-event/1',
                    site_sha256=_sha(_canonical(feature_site_descriptor(self.site))),feature=FEATURE,
                    value=flag,parent_call_offset=call,return_offset=offset,sequence=self.count,
                    monotonic_ns=time.monotonic_ns(),thread_id=threading.get_native_id(),**binding,
                    feature_enforcement_verified=False,request_code_consumption_verified=False,
                    current_target_qualified=False,producer_authenticated=False,whole_scope_complete=False))
        except BaseException:
            pass  # Original return/exception is never replaced or formatted.

    def close(self):
        if self.closed:return
        self.closed=True;mon=sys.monitoring
        if mon.get_tool(self.tool_id)==self.name:
            mon.set_local_events(self.tool_id,self.site.code,0)
            mon.register_callback(self.tool_id,mon.events.PY_RETURN,None)
            mon.free_tool_id(self.tool_id)


def review_code_feature_events(events,site,*,scopes):
    if (type(events) is not list or len(events)>256 or type(site) is not SglangReuseACodeFeatureSite
            or type(scopes) is not dict):raise ValueError('SGLANG_CODE_FEATURE_EVENT_SET_INVALID')
    return _review(events,feature_site_descriptor(site),scopes)


def review_code_feature_snapshots(events,descriptor,*,version,scopes):
    validate_feature_site_descriptor(descriptor,version=version)
    return _review(events,descriptor,scopes)


def _review(events,descriptor,scopes):
    if type(events) is not list or len(events)>256 or type(scopes) is not dict:
        raise ValueError('SGLANG_CODE_FEATURE_EVENT_SET_INVALID')
    selected={_sha(_canonical(s)):s for s in scopes.values()};records=[];last=0
    flags={'feature_enforcement_verified','request_code_consumption_verified','current_target_qualified',
        'producer_authenticated','whole_scope_complete'}
    keys={'schema','site_sha256','feature','value','parent_call_offset','return_offset','sequence',
        'monotonic_ns','thread_id','scope_sha256','operation','asgi_request_hmac_sha256',
        'asgi_invocation_hmac_sha256','context',*flags}
    for event in events:
        if type(event) is not dict or set(event)!=keys:raise ValueError('SGLANG_CODE_FEATURE_EVENT_INVALID')
        scope=selected.get(event['scope_sha256']) if _hash(event['scope_sha256']) else None
        if (event['schema']!='guard-sglang-code-feature-event/1' or event['feature']!=FEATURE
                or event['site_sha256']!=_sha(_canonical(descriptor)) or scope is None
                or type(event['value']) is not bool or any(event[k] is not False for k in flags)
                or not _integer(event['operation'],1) or not _integer(event['sequence'],1) or event['sequence']<=last
                or not _integer(event['thread_id'],1) or not _integer(event['monotonic_ns']) or not _context(event['context'])
                or any(not _hash(event[k]) for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
                or _sha(_canonical(event['context']))!=scope['context_sha256']
                or type(event['parent_call_offset']) is not int or event['parent_call_offset'] not in {a for a,b in descriptor['calls']}
                or type(event['return_offset']) is not int or event['return_offset'] not in descriptor['returns']
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']):
            raise ValueError('SGLANG_CODE_FEATURE_EVENT_BINDING_INVALID')
        last=event['sequence'];records.append(dict(event))
    return dict(schema='guard-sglang-code-feature-review/1',records=records,
        effective_configuration_observed=bool(records),feature_enforcement_verified=False,
        request_code_consumption_verified=False,current_target_qualified=False,
        producer_authenticated=False,whole_scope_complete=False)


def review_code_feature_projection(projection,*,version,scopes):
    """Safe diagnostic consumed by the existing SUP-08 normal receipts."""
    if (type(projection) is not dict or projection.get('schema')!='guard-sglang-owned-a-input-capture-projection/1'
            or projection.get('slot')!='sup08' or type(projection.get('recordings')) is not list):
        raise ValueError('SGLANG_CODE_FEATURE_PROJECTION_INVALID')
    records=[]
    for recording in projection['recordings']:
        summary=recording.get('summary') if type(recording) is dict else None
        if type(summary) is not dict or not _context(summary.get('context')):
            raise ValueError('SGLANG_CODE_FEATURE_CONTEXT_INVALID')
        rows=summary.get('code_feature_snapshots',[])
        if type(rows) is not list or len(rows)>256:raise ValueError('SGLANG_CODE_FEATURE_EVENT_SET_INVALID')
        if rows:
            review_code_feature_snapshots(rows,summary.get('code_feature_site'),version=version,scopes=scopes)
        for event in rows:
            if type(event) is not dict or event.get('context')!=summary['context']:
                raise ValueError('SGLANG_CODE_FEATURE_CONTEXT_INVALID')
            records.append(dict(context=summary['context'],record_sha256=_sha(_canonical(event)),record=event))
    return dict(schema='guard-sglang-code-feature-projection-review/1',version=version,records=records,
        effective_configuration_observed=bool(records),feature_enforcement_verified=False,
        request_code_consumption_verified=False,current_target_qualified=False,
        producer_authenticated=False,whole_scope_complete=False)
