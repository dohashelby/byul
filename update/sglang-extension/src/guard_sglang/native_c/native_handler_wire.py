"""Private original Writer composition; no observer or common source change."""
import hashlib,json,os,stat,threading,types
from pathlib import Path

def sha(v):return hashlib.sha256(v).hexdigest()

class HandlerSession:
    def __init__(self,monitor,writer):
        self.monitor,self.writer=monitor,writer;self.http_raw=None;self.cleanup_failed=False;self.closing=False;self.lock=threading.RLock()
    def finish(self,http_raw):
        if self.writer.closed:raise ValueError('C_NATIVE_HANDLER_WRITER_ALREADY_CLOSED')
        try:
            raw=self.monitor.seal(http_raw)
            self.writer.write('NATIVE_HANDLER_SNAPSHOT',json.loads(raw))
            if self.writer.closed:raise ValueError('C_NATIVE_HANDLER_SNAPSHOT_NOT_WRITTEN')
            self.writer.close('SEALED')
            self.http_raw=http_raw;return raw
        except BaseException:
            self.monitor.abort();self.writer.close('CONTROL_UNAVAILABLE');raise
    def abort(self):self.monitor.abort();self.writer.close('CONTROL_UNAVAILABLE')

class CloseSelectedRequest:
    """Per-app public ASGI middleware; same callbacks/result/exception.

    The already installed C witness admits exactly one request. Close only
    that witness after its actual ASGI app returned/raised. Later requests
    retain their original semantics and do not reopen this closed interval.
    """
    def __init__(self,app,*,session,witness,auth_base,publish):
        self.app,self.session,self.witness,self.auth_base,self.publish=app,session,witness,auth_base,publish
    async def __call__(self,scope,receive,send):
        try:return await self.app(scope,receive,send)
        finally:
            s=self.session;w=self.witness
            with s.lock:
                close=bool(w.selected and not w.active and not w.closed and not s.closing)
                if close:s.closing=True
            if close:
                try:
                    receipt=self.publish(w,self.auth_base)
                    directory=self.auth_base._OBSERVER.config['output_dir']
                    fd=self.auth_base._open_directory(directory)
                    try:
                        out=os.open(receipt['name'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
                        try:raw=os.read(out,32769)
                        finally:os.close(out)
                    finally:os.close(fd)
                    if len(raw)!=receipt['bytes'] or sha(raw)!=receipt['sha256']:raise ValueError('C_NATIVE_HANDLER_HTTP_PUBLICATION_CHANGED')
                    s.finish(raw)
                except BaseException:
                    s.cleanup_failed=True
                    try:s.abort()
                    except BaseException:pass

def attach_first_request(app,session,witness,auth_base,api):
    """Attach before first ASGI serve through the existing per-app API only."""
    fields=session.monitor.object_fields(app);publish=api.get('publish') if type(api) is dict else None
    if (type(fields) is not dict or fields.get('middleware_stack') is not None or type(fields.get('user_middleware')) is not list
            or session.monitor.witness is not witness or witness.selected or witness.closed
            or type(publish) is not types.FunctionType or type(witness) is not api.get('Witness')):
        raise ValueError('C_NATIVE_HANDLER_FRESH_APPLICATION_REQUIRED')
    path=publish.__globals__.get('__file__')
    if type(path) is not str or sha(Path(path).read_bytes())!=witness.prepared['scope']['producer_source_sha256']:
        raise ValueError('C_NATIVE_HANDLER_HTTP_PUBLISHER_CHANGED')
    before=fields['user_middleware'][:]
    app.add_middleware(CloseSelectedRequest,session=session,witness=witness,auth_base=auth_base,publish=publish)
    after=fields['user_middleware']
    if len(after)!=len(before)+1 or any(a is not b for a,b in zip(after[1:],before,strict=True)):
        session.abort();raise ValueError('C_NATIVE_HANDLER_APPLICATION_MIDDLEWARE_CHANGED')

def install(base,sensor,witness,prepared):
    s=witness.prepared['scope'];c=prepared['config']
    if (prepared['scope_sha256']!=witness.prepared['scope_sha256'] or base._context()!=s['context']
            or c['session']==s['native_session'] or witness.selected or witness.closed):
        raise ValueError('C_NATIVE_HANDLER_ACTUAL_PARENT_REQUIRED')
    settings,settings_sha=base.load_settings('/guard-lifecycle/native-handler-settings.json')
    if settings['session']!=c['session'] or settings_sha!=c['assets']['native-handler-settings.json']['sha256']:
        raise ValueError('C_NATIVE_HANDLER_SETTINGS_CHANGED')
    base.__file__=sensor.__file__
    class Writer(base.Writer):
        def write(self,event,payload):
            if event=='START':payload={'schema':'guard-sglang-native-handler-wire/1','session':c['session'],
                'scope_sha256':prepared['scope_sha256'],'settings_sha256':settings_sha,
                'sensor_sha256':c['assets']['native-handler-monitor.py']['sha256'],'context':s['context'],'producer_authenticated':False}
            return super().write(event,payload)
    monitor=sensor.NativeHandlerMonitor(s['version'],witness,code_digest=base.code_digest)
    writer=Writer(settings,settings_sha,s['context'])
    try:
        if not monitor.start():raise ValueError('C_NATIVE_HANDLER_MONITOR_UNAVAILABLE')
        return HandlerSession(monitor,writer)
    except BaseException:monitor.abort();writer.close('CONTROL_UNAVAILABLE');raise
