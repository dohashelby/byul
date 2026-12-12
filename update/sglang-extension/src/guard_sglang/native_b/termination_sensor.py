"""Passive exact-source shutdown dispatch/flag/release-call observations.

Never invokes shutdown, reads request contents, queries a device, synchronizes
or claims a RETURN is OS/backend release. Uses a separate late-open journal.
Main owns joining this delegate to the existing combined source loader.
"""
import functools
import hashlib
import hmac
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import stat
import sys
import threading
import types

PROFILE='sglang-native-termination-candidate/1'
SCHEMA='guard-sglang-native-termination-events/1'
BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
HELPER_SHA256='294bfef6e1a15c7b8d3fb3ebc786eaf919de738256229ef3020854ddd6ff231e'
FIELDS_SHA256='056baba70fc64be6a33896cc301be95fd376014cdd46b48affdb0479813ea6bd'
FILES_SHA256='d3918f2553dea438169303b53990b697c4ad8f791d2c818ebf9de7685e336b37'
CATALOG_SHA256='3d8c6622e6a44a1651cbfa2ce80f84753bf389e6c74efbff3334048e045cca5a'
SETTINGS='/guard-lifecycle/termination-settings.json'
IO='sglang.srt.managers.io_struct'
SCHEDULER='sglang.srt.managers.scheduler'
TOKENIZER='sglang.srt.managers.tokenizer_manager'
ENGINE='sglang.srt.entrypoints.engine'
POINTS={SCHEDULER:{'Scheduler':('handle_shutdown','release_host_resources')},
    TOKENIZER:{'TokenizerManager':('_dispatch_to_scheduler',)},ENGINE:{'Engine':('shutdown',)},IO:{}}
_BASE=None
INSTALL_STATUS={'stage':'not_attempted','installed':False}


def _record(observer,event,payload):
    try:observer.emit(event,payload)
    except Exception:pass


def configure(base,release,*,fields_reader,file_reader):
    if (base.PROFILE!='vllm-native-lifecycle-metadata/8' or base.SCHEMA!='guard-native-lifecycle-events/8'
            or release.get('source_status')!='TAG_SOURCE_CANDIDATE'):
        raise ValueError('SGLANG_TERMINATION_BASE_UNVERIFIED')
    fields_reader._artifact(base.__file__,BASE_SHA256)
    sources={p.removesuffix('.py').replace('/','.'):dict(v) for p,v in release['sources'].items()}
    if set(sources)!=set(POINTS):raise ValueError('SGLANG_TERMINATION_SOURCES_INCOMPLETE')
    base.PROFILE=PROFILE;base.SCHEMA=SCHEMA;base.COMMIT=release['source_commit'];base.CONFIG_PATH=SETTINGS
    base.SOURCE_SHA={k:v['sha256'] for k,v in sources.items()}
    base.POINTS=POINTS;base.FUNCTION_POINTS={};base.HANDLER_POINTS={}
    base.MAX_ROWS=1024;base.MAX_BYTES=1024**2;base.__file__=__file__
    parent=base.Observer
    class Observer(parent):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self._term_pid=os.getpid();self._term_serial=0;self._term_lock=threading.Lock()
            self._term_key=os.urandom(32);self._term_classes={};self._term_codes={};self._term_globals={};self._term_rejected=set()
        def serial(self):
            if self._term_pid!=os.getpid():
                self._term_pid=os.getpid();self._term_serial=0;self._term_lock=threading.Lock();self._term_key=os.urandom(32)
            with self._term_lock:self._term_serial+=1;return self._term_serial
        def emit(self,event,payload):
            if event=='MODULE' and payload.get('verified') is False:self.modules.pop(payload.get('module'),None)
            return super().emit(event,payload)
        def instrument(self,module):
            if type(module) is not types.ModuleType:raise ValueError('SGLANG_TERMINATION_MODULE_UNVERIFIED')
            name=module.__name__
            try:
                self._term_globals[name]=vars(module)
                # Cache only classes exported by the already source-checked
                # module. No sys.modules substitution or dynamic import.
                for cls in ('ShutdownReq',) if name==IO else POINTS.get(name,{}):
                    self._term_classes[name+'.'+cls]=vars(module).get(cls)
                super().instrument(module)
            except Exception:
                _record(self,'TERM_INSTALL',{'module':name,'installed':False});raise
            _record(self,'TERM_INSTALL',{'module':name,'installed':True})
        def qualified_code(self,module,point,original):
            if (not inspect.isfunction(original) or inspect.iscoroutinefunction(original)
                    or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)):
                raise ValueError('SGLANG_TERMINATION_POINT_UNSUPPORTED')
            if original.__globals__ is not self._term_globals.get(module):
                raise ValueError('SGLANG_TERMINATION_EXISTING_CALLBACK_UNVERIFIED')
            closure=original.__closure__;free=original.__code__.co_freevars
            if free:
                expected_owner=self._term_classes.get(module+'.'+point.split('.')[0])
                if free!=('__class__',) or closure is None or len(closure)!=1 or closure[0].cell_contents is not expected_owner:
                    raise ValueError('SGLANG_TERMINATION_CLOSURE_UNVERIFIED')
            elif closure is not None:raise ValueError('SGLANG_TERMINATION_CLOSURE_UNVERIFIED')
            info=sources[module];filename=original.__code__.co_filename;cache=(module,filename)
            if cache not in self._term_codes:
                # Reuse the bounded stable/nofollow installation reader. Its
                # explicit exact-size cap covers the real 282156-byte source;
                # the unrelated immutable dependency helper is not widened.
                raw,proof=file_reader.read_file(filename,[info['size']],limit=info['size'])
                if (proof['sha256']!=info['sha256'] or proof['bytes']!=info['size']
                        or proof['group_or_other_writable'] or hashlib.sha256(raw).hexdigest()!=info['sha256']):
                    raise ValueError('SGLANG_TERMINATION_VENDOR_SOURCE_UNVERIFIED')
                self._term_codes[cache]=compile(raw,filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)
            cls_name,method=point.split('.')
            classes=[c for c in self._term_codes[cache].co_consts if isinstance(c,types.CodeType) and c.co_name==cls_name]
            methods=[c for c in classes[0].co_consts if isinstance(c,types.CodeType) and c.co_name==method] if len(classes)==1 else []
            if len(methods)!=1 or base.code_digest(methods[0])!=base.code_digest(original.__code__):
                # Keep a foreign callback untouched. Do not peel __wrapped__
                # or replace it to force the expected source code hash.
                raise ValueError('SGLANG_TERMINATION_EXISTING_CALLBACK_UNVERIFIED')
        def wrap(self,module,point,original):
            self.qualified_code(module,point,original)
            expected=self._term_classes.get(module+'.'+point.split('.')[0])
            checked_code=original.__code__
            checked_cells=tuple(c.cell_contents for c in original.__closure__) if original.__closure__ else ()
            @functools.wraps(original)
            def wrapped(*args,**kwargs):
                reason=None
                if original.__code__ is not checked_code:reason='code_object_changed_after_install'
                else:
                    try:
                        cells=tuple(c.cell_contents for c in original.__closure__) if original.__closure__ else ()
                        if len(cells)!=len(checked_cells) or any(a is not b for a,b in zip(cells,checked_cells)):
                            reason='closure_changed_after_install'
                    except ValueError:reason='closure_changed_after_install'
                if reason is not None:
                    key=(os.getpid(),module,point)
                    if key not in self._term_rejected:
                        self._term_rejected.add(key)
                        _record(self,'TERM_CODE_REJECTED',{'point':point,'source_module':module,'reason':reason})
                    return original(*args,**kwargs)
                if point=='TokenizerManager._dispatch_to_scheduler':
                    request=args[1] if len(args)>1 else kwargs.get('obj')
                    declared=original.__globals__.get('ShutdownReq')
                    if (IO not in self.modules or declared is not self._term_classes.get(IO+'.ShutdownReq')
                            or declared is None or type(request) is not declared):
                        return original(*args,**kwargs)
                metadata=None;owner=args[0] if args else kwargs.get('self')
                def snapshot():
                    fields=fields_reader._fields(owner) if type(owner) is expected else {}
                    return {key:(value if type(value) is bool else None) for key,value in
                        (('gracefully_exit',fields.get('gracefully_exit')),('attached',fields.get('_attached')))}
                try:
                    operation=self.serial();qualified=type(owner) is expected
                    metadata={'point':point,'source_module':module,'source_verified':module in self.modules,
                        'operation':operation,'thread_id':threading.get_ident(),'owner_class_qualified':qualified,
                        'owner_hmac_sha256':hmac.new(self._term_key,f'{os.getpid()}:{id(owner)}'.encode(),hashlib.sha256).hexdigest() if qualified else None,
                        'state_before':snapshot(),'process_exit_verified':False,'gpu_release_verified':False,
                        'host_release_effect_verified':False,'cross_process_request_link_verified':False,'owner_continuity_verified':False}
                    _record(self,'TERM_CALL',{**metadata,'phase':'CALL','state_after':None,'result_is_none':None,'exception_object_hmac_sha256':None})
                except Exception:metadata=None
                try:result=original(*args,**kwargs)
                except BaseException:
                    if metadata is not None:
                        try:
                            error=sys.exception();fingerprint=hmac.new(self._term_key,f'{os.getpid()}:{id(error)}'.encode(),hashlib.sha256).hexdigest();del error
                            _record(self,'TERM_CALL',{**metadata,'phase':'RAISE','state_after':snapshot(),
                                'result_is_none':None,'exception_object_hmac_sha256':fingerprint})
                        except Exception:pass
                    raise
                if metadata is not None:
                    try:_record(self,'TERM_CALL',{**metadata,'phase':'RETURN','state_after':snapshot(),
                        'result_is_none':result is None,'exception_object_hmac_sha256':None})
                    except Exception:pass
                return result
            return wrapped
    base.Observer=Observer;return base


def _open_fork_child_sink(base):
    global INSTALL_STATUS
    observer=base._OBSERVER
    def disabled(stage):
        writer=observer.writer
        if writer is not None and writer.fd is not None:
            try:os.close(writer.fd)
            except OSError:pass
            writer.fd=None;writer.closed=True
        observer.writer=None;observer.pid=os.getpid();observer.disabled_pid=os.getpid()
        return {'stage':stage,'installed':False}
    try:
        directory=base._open_directory(observer.config['output_dir'])
        try:
            state=os.fstat(directory)
            if state.st_uid!=os.geteuid() or stat.S_IMODE(state.st_mode)!=0o700:raise ValueError
            try:os.stat('SEALED',dir_fd=directory,follow_symlinks=False)
            except FileNotFoundError:pass
            else:
                INSTALL_STATUS=disabled('fork_child_session_sealed');return
        finally:os.close(directory)
        observer._writer()
    except Exception:
        INSTALL_STATUS=disabled('fork_child_sink_unverified')


def install(*,allow_sealed=False):
    global _BASE,INSTALL_STATUS
    INSTALL_STATUS={'stage':'preflight','installed':False}
    if _BASE is not None or type(allow_sealed) is not bool:return False
    if sys.platform!='linux' or sys.version_info[:2]!=(3,12):return False
    if any(n=='sglang.srt' or n.startswith('sglang.srt.') or n=='sglang.launch_server' for n in tuple(sys.modules)):
        INSTALL_STATUS['stage']='engine_already_loaded';return False
    try:
        root=Path('/guard-lifecycle');INSTALL_STATUS['stage']='dependency_helper'
        # The exact existing helper is read before executing it. New names
        # avoid replacing another role's shared helper asset.
        path=root/'guard_termination_dependencies.py'
        if any(p.is_symlink() for p in (path,*path.parents)):return False
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            before=os.fstat(stream.fileno());raw=stream.read(262145);after=os.fstat(stream.fileno())
        stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if (not stat.S_ISREG(before.st_mode) or not 0<len(raw)<=262144 or len(raw)!=before.st_size
                or stamp(before)!=stamp(after) or stamp(after)!=stamp(path.stat()) or hashlib.sha256(raw).hexdigest()!=HELPER_SHA256):return False
        helper=types.ModuleType('_guard_sglang_termination_dependencies');helper.__file__=str(path)
        exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(helper))
        def dependency(name,pin):
            data=helper._dependency(root/name,pin);module=types.ModuleType('_guard_sglang_termination_'+name.replace('.','_'))
            module.__file__=str(root/name);exec(compile(data,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module));return module
        INSTALL_STATUS['stage']='catalog'
        catalog=json.loads(helper._dependency(root/'sglang_termination_sources.json',CATALOG_SHA256))
        version=importlib.metadata.version('sglang');selected=[r for r in catalog['releases'] if r['version']==version]
        if catalog['schema']!='guard-sglang-termination-source-candidates/1' or len(selected)!=1:return False
        INSTALL_STATUS['stage']='base_and_readonly_helpers'
        base=dependency('guard_lifecycle_base.py',BASE_SHA256)
        fields=dependency('guard_termination_fields.py',FIELDS_SHA256)
        reader=dependency('guard_sglang_installation_observation.py',FILES_SHA256)
        base=configure(base,selected[0],fields_reader=fields,file_reader=reader)
        INSTALL_STATUS['stage']='late_session_freshness'
        settings,_=base.load_settings(SETTINGS);directory=base._open_directory(settings['output_dir'])
        try:
            state=os.fstat(directory)
            if state.st_uid!=os.geteuid() or stat.S_IMODE(state.st_mode)!=0o700:return False
            try:os.stat('SEALED',dir_fd=directory,follow_symlinks=False)
            except FileNotFoundError:pass
            else:INSTALL_STATUS['stage']='late_session_already_sealed';return False
        finally:os.close(directory)
        INSTALL_STATUS['stage']='fork_hook'
        # Register before installing any finder, so a registration error cannot
        # leave a half-installed source hook. Inactive on failed installation.
        active={'installed':False}
        def child_sink():
            if active['installed']:_open_fork_child_sink(base)
        os.register_at_fork(after_in_child=child_sink)
        INSTALL_STATUS['stage']='observer_install'
        if base.install(SETTINGS,open_sink=True):
            active['installed']=True
            _BASE=base;INSTALL_STATUS={'stage':'installed','installed':True};return True
    except Exception:pass
    return False
