"""Stdlib-only opt-in auxiliary read witness; original entrypoint not invoked."""
import hashlib,json,os,stat,threading
from pathlib import Path

def canonical(v):return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def sha(v):return hashlib.sha256(v).hexdigest()


def live_preparation(config,parent):
    scope={'schema':'guard-sglang-gateway-read-effects-scope/1','parent_scope_sha256':parent['scope_sha256'],
        'parent_session':parent['session'],'parent_request_sha256':config['parent_request_sha256'],
        'context':parent['scope']['context'],'paths':config['paths'],'session':config['session']}
    return {'schema':'guard-sglang-gateway-read-effects-preparation/1','config':config,'scope':scope,
        'scope_sha256':sha(canonical(scope)),'data_directory':'/guard-lifecycle/data/'+config['session'],
        'producer_authenticated':False,'whole_check_verified':False}


class ReadEffectSession:
    def __init__(self,monitor,writer,prepared):self.monitor,self.writer,self.prepared=monitor,writer,prepared;self.cleanup_failed=False
    def close(self):self.writer.close('SEALED')
    def __enter__(self):return self
    def __exit__(self,*exc):
        try:self.close()
        except BaseException:
            self.cleanup_failed=True
            if exc[0] is None:raise
        return False


def install(base,sensor,parent,config):
    if getattr(parent,'launch_request_sha256',None)!=config['parent_request_sha256']:
        raise ValueError('C_READ_EFFECT_PARENT_LAUNCH_CHANGED')
    if config['session']==parent.prepared['session']:raise ValueError('C_READ_EFFECT_AUXILIARY_SESSION_REQUIRED')
    gate=parent.monitor
    if base._context()!=gate.scope['context'] or gate.scope_sha256!=parent.prepared['scope_sha256']:
        raise ValueError('C_READ_EFFECT_PARENT_PROCESS_CHANGED')
    prepared=live_preparation(config,parent.prepared);root=Path('/guard-lifecycle')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);writer=None
    try:
        r=os.fstat(fd)
        if r.st_uid!=os.geteuid() or stat.S_IMODE(r.st_mode)!=0o700:raise ValueError('C_READ_EFFECT_PRIVATE_ROOT_REQUIRED')
        data=os.open('data',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        try:
            info=os.fstat(data)
            if info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o700:raise ValueError('C_READ_EFFECT_PRIVATE_ROOT_REQUIRED')
            os.mkdir(config['session'],0o700,dir_fd=data)
        finally:os.close(data)
        settings,settings_sha=base.load_settings(str(root/'gateway-read-effects-settings.json'))
        holder={};ready=threading.Event()
        class Writer(base.Writer):
            def _watch(self):ready.wait();return super()._watch()
            def write(self,event,payload):
                if event=='START':payload={'schema':'guard-sglang-gateway-read-effects-recording/1','session':config['session'],
                    'scope_sha256':prepared['scope_sha256'],'settings_sha256':settings_sha,
                    'sensor_sha256':config['assets']['gateway-read-effects-sensor.py']['sha256'],
                    'context':gate.scope['context'],'producer_authenticated':False}
                return super().write(event,payload)
            def close(self,reason):
                monitor=holder.get('monitor')
                if monitor is not None:monitor.stop()
                return super().close(reason)
        writer=Writer(settings,settings_sha,gate.scope['context'])
        try:
            monitor=sensor.ReadEffectMonitor(gate,paths=config['paths'],emit=writer.write);holder['monitor']=monitor
            if not monitor.start():raise ValueError('C_READ_EFFECT_MONITOR_UNAVAILABLE')
        finally:ready.set()
        body=canonical(prepared)
        output=os.open('gateway-read-effects-live-preparation.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
        with os.fdopen(output,'wb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
        return ReadEffectSession(monitor,writer,prepared)
    except BaseException:
        if writer is not None:writer.close('CONTROL_UNAVAILABLE')
        raise
    finally:os.close(fd)
