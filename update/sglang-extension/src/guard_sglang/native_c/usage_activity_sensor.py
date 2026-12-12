"""Opt-in file-exporter activation metadata, without inspecting report data.

Observe original code through tool-owned local events. Weak references avoid
keeping managers alive. No function replacement, file report body, request
object, output, credential, new report or network operation is used here.
"""
import hashlib,hmac,inspect,json,os,re,secrets,sys,threading,time,types,weakref
from pathlib import Path

MODULE='sglang.srt.observability.request_metrics_exporter'
SOURCE_SHA256='e6ea76deabcb218a3e37ddd8a205cd6f4bf07f77b9395ef65cbebc3bd9692d3e'
POINTS={'manager_init':'__init__','manager_enabled':'exporter_enabled','manager_write':'write_record'}
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def sha(v):return hashlib.sha256(v).hexdigest()
def _code(root,name):
    if type(root) is types.CodeType:
        if root.co_qualname==name:return root
        for child in root.co_consts:
            result=_code(child,name)
            if result is not None:return result
    return None
def _unwrap(fn):
    for _ in range(6):
        if type(fn) is not types.FunctionType:raise ValueError('C_USAGE_ACTIVITY_FUNCTION_REQUIRED')
        original=vars(fn).get('__wrapped__')
        if original is None:return fn
        fn=original
    raise ValueError('C_USAGE_ACTIVITY_WRAPPER_DEPTH_UNREVIEWED')


class ActivityMonitor:
    def __init__(self,module,*,base,selection_sensor,scope,emit):
        if (type(module) is not types.ModuleType or module.__name__!=MODULE
                or type(scope) is not dict or not callable(emit)):
            raise ValueError('C_USAGE_ACTIVITY_MODULE_REQUIRED')
        raw=Path(module.__file__).read_bytes()
        if sha(raw)!=SOURCE_SHA256:raise ValueError('C_USAGE_ACTIVITY_SOURCE_CHANGED')
        expected=compile(raw,module.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize)
        cls=vars(module).get('RequestMetricsExporterManager')
        if type(cls) is not type or cls.__module__!=MODULE:raise ValueError('C_USAGE_ACTIVITY_MANAGER_CLASS_UNREVIEWED')
        self.module=module;self.cls=cls;self.functions={};self.code_sha={}
        for point,name in POINTS.items():
            fn=_unwrap(vars(cls).get(name));compiled=_code(expected,'RequestMetricsExporterManager.'+name)
            if compiled is None or fn.__globals__ is not vars(module) or base.code_digest(fn.__code__)!=base.code_digest(compiled):
                raise ValueError('C_USAGE_ACTIVITY_CODE_CHANGED')
            self.functions[point]=fn;self.code_sha[point]=base.code_digest(fn.__code__)
        self.expected_module_code=base.code_digest(expected);self.codes={p:f.__code__ for p,f in self.functions.items()};self.targets={f.__code__:p for p,f in self.functions.items()}
        self.base=base;self.selection_sensor=selection_sensor;self.context=base._context();self.scope=json.loads(canonical(scope));self.scope_sha256=sha(canonical(scope))
        self.emit=emit;self.key=secrets.token_bytes(32);self.managers={};self.active={};self.serial=0;self.manager_serial=0;self.lock=threading.RLock()
        self.counts={'calls':0,'returns':0,'metadata_failures':0,'unbound_calls':0,'bound_reached':False}
        self.tool=4;self.name='guard_sglang_usage_activity_'+self.scope_sha256[:16];self.started=False;self.stopped=False;self.module_verified=False
    def _emit(self,event,payload):
        try:self.emit(event,payload)
        except BaseException:self.counts['metadata_failures']+=1
    def start(self):
        m=getattr(sys,'monitoring',None)
        if sys.version_info[:2]!=(3,12) or m is None:return False
        if m.get_tool(self.tool) is not None:return False
        m.use_tool_id(self.tool,self.name);self.m=m
        try:
            m.register_callback(self.tool,m.events.PY_START,lambda c,o:self._event('CALL',c))
            m.register_callback(self.tool,m.events.PY_RETURN,lambda c,o,v:self._event('RETURN',c,v))
            for code in self.targets:m.set_local_events(self.tool,code,m.events.PY_START|m.events.PY_RETURN)
            self.started=True
        except BaseException:self._detach();raise
        self._emit('USAGE_ACTIVITY_SOURCE',{'module':MODULE,'source_sha256':SOURCE_SHA256,'code_sha256':self.code_sha,
            'module_code_sha256':self.expected_module_code,'whole_module_code_verified':False,'producer_authenticated':False})
        return True
    def mark_verified(self,info):
        if info!={'source_sha256':SOURCE_SHA256,'code_sha256':self.expected_module_code}:raise ValueError('C_USAGE_ACTIVITY_MODULE_RECEIPT_CHANGED')
        if not self.module_verified:
            self.module_verified=True;self._emit('USAGE_ACTIVITY_MODULE_VERIFIED',{'module':MODULE,**info,'producer_authenticated':False})
    def _detach(self):
        if self.m.get_tool(self.tool)==self.name:
            for code in self.targets:self.m.set_local_events(self.tool,code,0)
            for event in (self.m.events.PY_START,self.m.events.PY_RETURN):self.m.register_callback(self.tool,event,None)
            self.m.free_tool_id(self.tool)
    def _event(self,phase,code,value=None):
        if not self.started or self.stopped or code not in self.targets:return
        frame=inspect.currentframe();cursor=frame.f_back;target=None
        try:
            for _ in range(4):
                if cursor is None:break
                if cursor.f_code is code:target=cursor;break
                cursor=cursor.f_back
            if target is None:return
            with self.lock:
                if self.base._context()!=self.context or sha(canonical(self.scope))!=self.scope_sha256:raise ValueError()
                point=self.targets[code];manager=target.f_locals.get('self');key=(threading.get_ident(),id(target))
                if type(manager) is not self.cls:self.counts['unbound_calls']+=1;return
                actor=self.managers.get(id(manager))
                if phase=='CALL':
                    if self.serial>=512:self.counts['bound_reached']=True;return
                    if point=='manager_init':
                        if self.manager_serial>=64:self.counts['bound_reached']=True;return
                        if actor is not None and actor['reference']() is manager:raise ValueError()
                        self.manager_serial+=1
                        actor={'reference':weakref.ref(manager),'hmac':hmac.new(self.key,str(self.manager_serial).encode(),hashlib.sha256).hexdigest(),'constructed':False}
                        self.managers[id(manager)]=actor
                    if actor is None or actor['reference']() is not manager:self.counts['unbound_calls']+=1;return
                    if key in self.active:raise ValueError()
                    self.serial+=1;self.active[key]={'operation':self.serial,'point':point,'hmac':actor['hmac']}
                entry=self.active.get(key)
                if entry is None:return
                values=self.selection_sensor._fields(manager)
                args=target.f_locals.get('server_args') if point=='manager_init' else values.get('server_args')
                settings=self.selection_sensor.settings(args);selection=self.selection_sensor.selection(values.get('_exporters'))
                decision=value if point=='manager_enabled' and phase=='RETURN' else None
                if point=='manager_enabled' and phase=='RETURN' and type(decision) is not bool:raise ValueError()
                if phase=='RETURN' and point=='manager_init':actor['constructed']=True
                self.counts['calls' if phase=='CALL' else 'returns']+=1
                self._emit('USAGE_ACTIVITY',{'operation':entry['operation'],'point':point,'phase':phase,
                    'manager_hmac_sha256':entry['hmac'],'constructor_return_observed':actor['constructed'],
                    'settings':settings,'selection':selection,'enabled_decision':decision,
                    'whole_module_code_verified':self.module_verified,'wall_time_ns':time.time_ns(),
                    'producer_authenticated':False,'file_or_network_effect_verified':False,'all_reporting_paths_observed':False})
                if phase=='RETURN':del self.active[key]
        except BaseException:
            with self.lock:self.counts['metadata_failures']+=1
        finally:del frame,cursor,target
    def stop(self):
        with self.lock:
            if not self.started or self.stopped:return
            self.stopped=True;owned=self.m.get_tool(self.tool)==self.name
            if owned:self._detach()
            try:unchanged=all(_unwrap(vars(self.cls)[POINTS[p]]) is f and f.__code__ is self.codes[p] for p,f in self.functions.items())
            except (ValueError,KeyError,TypeError):unchanged=False
            self._emit('USAGE_ACTIVITY_ACCOUNTING',{**self.counts,'open_calls':len(self.active),
                'source_code_unchanged':unchanged,'tool_still_owned':owned,'producer_authenticated':False})


class ActivityRecorder:
    def __init__(self,base,selection_sensor,scope,settings_path):
        self.base=base;self.selection_sensor=selection_sensor;self.scope=scope;self.monitor=None;self.lifecycle=threading.RLock()
        config,config_sha=base.load_settings(settings_path);context=base._context();self.context=context
        if config['session']!=scope['activity_session'] or Path(config['control_path']).exists():raise ValueError('C_USAGE_ACTIVITY_FRESH_SESSION_REQUIRED')
        scope_sha=sha(canonical(scope));holder=self;ready=threading.Event()
        class Writer(base.Writer):
            def _watch(self):ready.wait();return super()._watch()
            def write(self,event,payload):
                if event=='START':
                    payload={'schema':'guard-sglang-usage-activity/1','scope_sha256':scope_sha,'session':config['session'],
                        'settings_sha256':config_sha,'sensor_sha256':sha(Path(__file__).read_bytes()),'context':context,
                        'producer_authenticated':False,'report_scope':'FILE_REQUEST_COMPLETION_EXPORTER_ONLY'}
                return super().write(event,payload)
            def close(self,reason):
                # Keep monitor -> writer lock order, including the seal watcher.
                with holder.lifecycle:
                    if holder.monitor is not None:holder.monitor.stop()
                    return super().close(reason)
        try:self.writer=Writer(config,config_sha,context)
        finally:ready.set()
    def attach(self,module):
        with self.lifecycle:
            if self.monitor is not None or self.writer.closed:raise ValueError('C_USAGE_ACTIVITY_MODULE_ALREADY_ATTACHED_OR_SEALED')
            monitor=ActivityMonitor(module,base=self.base,selection_sensor=self.selection_sensor,scope=self.scope,emit=self.writer.write)
            self.monitor=monitor
            if not monitor.start():
                self.writer.write('USAGE_ACTIVITY_UNAVAILABLE',{'reason':'LOCAL_MONITORING_UNAVAILABLE','producer_authenticated':False})
            return monitor
    def mark_verified(self,info):
        if self.monitor is not None and self.monitor.started:self.monitor.mark_verified(info)
    def unavailable(self):
        self.writer.write('USAGE_ACTIVITY_UNAVAILABLE',{'reason':'ACTUAL_SOURCE_ATTACHMENT_UNAVAILABLE','producer_authenticated':False})
