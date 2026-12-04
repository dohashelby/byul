"""SGLang private observer bootstrap recipes; no global engine substitution."""
from guard.models import sha256_hex

RECIPES={
    'graph':('guard_graph_sensor.py','056baba70fc64be6a33896cc301be95fd376014cdd46b48affdb0479813ea6bd'),
    'profiler':('guard_lifecycle_sensor.py','3c9ef1db6ba2364177ffd06553aa080d52b8efe0b01ff643dacd381e3fcf83a5'),
    'profiler_session':('guard_profiler_session_sensor.py','ff9388f4512175f4ea51e99605f720015436e19bfb0728f83940345e1556cdd9'),
}


def observer_bootstrap_contract(kind):
    if type(kind) is not str or kind not in RECIPES:raise ValueError('SGLANG_OBSERVER_BOOTSTRAP_KIND_INVALID')
    filename,digest=RECIPES[kind]
    entry='install_'+kind+'_observer';factory='_make_'+kind+'_observer'
    source='''import hashlib, os, stat, sys, types
from pathlib import Path
def __FACTORY__():
    state={'sensor':None,'pid':None}
    def install():
        result={'schema':__SCHEMA__,'installed':False,'reason':'install_unverified',
            'producer_authenticated':False,'gpu_execution':False}
        if os.name!='posix':return {**result,'reason':'posix_runtime_required'}
        if sys.platform!='linux' or sys.version_info[:2]!=(3,12):return {**result,'reason':'native_runtime_unsupported'}
        if state['sensor'] is not None:
            return {**result,'installed':state['pid']==os.getpid(),
                'reason':'already_installed_this_process' if state['pid']==os.getpid() else 'inherited_process_unverified'}
        if any(n=='sglang.srt' or n.startswith('sglang.srt.') or n=='sglang.launch_server' for n in tuple(sys.modules)):
            return {**result,'reason':'engine_source_module_already_loaded'}
        try:
            path=Path('/guard-lifecycle')/__FILE__
            if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError
            stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            before=path.stat();fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as stream:
                opened=os.fstat(stream.fileno())
                if not stat.S_ISREG(opened.st_mode) or not 0<opened.st_size<=262144:raise ValueError
                raw=stream.read(262145);after=os.fstat(stream.fileno())
            if (len(raw)!=opened.st_size or len({stamp(s) for s in (before,opened,after,path.stat())})!=1
                    or hashlib.sha256(raw).hexdigest()!=__SENSOR_SHA__):raise ValueError
            module=types.ModuleType(__MODULE__);module.__file__=str(path)
            exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module))
            if module.install(allow_sealed=True) is True:
                state.update(sensor=module,pid=os.getpid())
                return {**result,'installed':True,'reason':'observer_installed_before_engine_import'}
        except Exception:return {**result,'reason':'source_or_install_unverified'}
        return result
    return install
__ENTRY__=__FACTORY__()
del __FACTORY__
'''
    for token,value in {'__FACTORY__':factory,'__ENTRY__':entry,'__FILE__':repr(filename),
            '__SENSOR_SHA__':repr(digest),'__MODULE__':repr('_guard_sglang_passive_'+kind+'_sensor'),
            '__SCHEMA__':repr('guard-sglang-passive-'+kind+'-bootstrap/1')}.items():
        source=source.replace(token,value)
    return {'source':source,'source_sha256':sha256_hex(source.encode()),'entry':entry,'sensor_sha256':digest,
        'engine_imported':False,'requires':'Exact read-only assets and owned0700 journal sink; per-process pre-engine install; cleanup before seal',
        'actual_gpu_capture_and_replay_verified':False,'whole_scope_complete':False}
