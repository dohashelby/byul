"""Exact code-local setup line: after native middleware, before HTTP serving.

No engine import or function replacement. Caller installs after the real HTTP
module loads and before its original launch/setup body executes. Tool5 is
released before the deferred observer is attached/armed.
"""
import ast,inspect,os,sys,types

MODULE='sglang.srt.entrypoints.http_server';POINT='_setup_and_run_http_server'


class SetupHook:
    def __init__(self,bootstrap,*,api,base,provenance,renderer,field_helper,on_ready,on_error,
            module_table=None,context_reader=None,file_reader=None):
        if bootstrap['input_kind']!='EXAMPLE' and any(v is not None for v in (module_table,context_reader,file_reader)):
            raise ValueError('C_RESPONSE_NATIVE_REAL_SETUP_CAPABILITY_REQUIRED')
        self.b=bootstrap;self.table=sys.modules if module_table is None else module_table
        self.base,self.provenance=base,provenance;self.reader=file_reader or renderer;self.fields=field_helper.fields
        self.context_reader=context_reader or base._context;self.context=self.context_reader();self.api=api
        self.on_ready,self.on_error=on_ready,on_error;self.started=False;self.closed=False;self.owned=False
        self.tool=5;self.name='guard_sglang_response_setup';self.seen=0;self.session=None

    def start(self):
        if self.started or self.closed or sys.version_info[:3]!=(3,12,3):raise ValueError('C_RESPONSE_NATIVE_SETUP_UNAVAILABLE')
        module=self.table.get(MODULE);fn=vars(module).get(POINT) if type(module) is types.ModuleType else None
        pin=self.api['points'](self.b['version'],self.b['endpoint'])['http'][2]
        self.source=self.provenance.inspect_selected_source_body(fn,module_name=MODULE,qualname=POINT,expected_source_sha256=pin['sha256'],
            code_digest=self.base.code_digest,context_reader=self.context_reader,file_reader=self.reader,
            module_table=self.table if self.b['input_kind']=='EXAMPLE' else None)
        if (not self.source['selected_current_body_file_correspondence'] or self.source['source_file_identity'][5]!=pin['size']):
            raise ValueError('C_RESPONSE_NATIVE_EXACT_SETUP_BODY_UNVERIFIED')
        self.module,self.fn,self.code=module,fn,fn.__code__
        if self.fields(vars(module).get('app')).get('middleware_stack') is not None:
            raise ValueError('C_RESPONSE_NATIVE_SETUP_ALREADY_SERVING')
        raw,_=self.reader._read_source(fn.__code__.co_filename,pin['sha256'])
        definitions=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name==POINT]
        tries=[n for n in definitions[0].body if isinstance(n,ast.Try)] if len(definitions)==1 else []
        if (not tries or not tries[0].body or not isinstance(tries[0].body[0],ast.Expr)
                or not isinstance(tries[0].body[0].value,ast.Call)
                or not isinstance(tries[0].body[0].value.func,ast.Name)
                or tries[0].body[0].value.func.id!='set_uvicorn_logging_configs'):
            raise ValueError('C_RESPONSE_NATIVE_SETUP_BEFORE_SERVE_POINT_UNVERIFIED')
        self.line=tries[0].body[0].lineno;self.m=sys.monitoring
        if self.m.get_tool(self.tool) is not None:raise ValueError('C_RESPONSE_NATIVE_SETUP_TOOL_BUSY')
        self.m.use_tool_id(self.tool,self.name);self.owned=True
        try:
            self.m.register_callback(self.tool,self.m.events.LINE,self._event)
            self.started=True;self.m.set_local_events(self.tool,self.code,self.m.events.LINE)
        except BaseException:self.abort();raise
        return self

    def _event(self,code,line):
        if not self.started or self.closed or code is not self.code or line!=self.line:return
        frame=inspect.currentframe();cursor=frame.f_back;actual=None
        try:
            for _ in range(6):
                if cursor is None:break
                if cursor.f_code is code:actual=cursor;break
                cursor=cursor.f_back
            if (actual is None or actual.f_globals is not vars(self.module) or self.table.get(MODULE) is not self.module
                    or vars(self.module).get(POINT) is not self.fn or self.fn.__code__ is not code
                    or os.getpid()!=self.context['pid'] or self.context_reader()!=self.context):
                raise ValueError('setup_scope_changed')
            app=vars(self.module).get('app');data=self.fields(app)
            if data.get('is_single_tokenizer_mode') is not True or data.get('middleware_stack') is not None:
                raise ValueError('setup_not_fresh_single_worker')
            self.seen+=1;self.abort();self.session=self.on_ready(app)
        except BaseException:
            self.abort()
            try:self.on_error()
            except BaseException:pass  # observer setup cannot replace native exception/result
        finally:del frame,cursor,actual

    def abort(self):
        if self.closed:return
        if self.owned and self.m.get_tool(self.tool)==self.name:
            self.m.set_local_events(self.tool,self.code,0);self.m.register_callback(self.tool,self.m.events.LINE,None)
            self.m.free_tool_id(self.tool)
        self.owned=False;self.closed=True
