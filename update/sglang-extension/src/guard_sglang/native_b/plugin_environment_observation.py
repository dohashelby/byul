"""Actual selected native EnvStr.get return, never a second environment read.

Only SGLANG_PLUGINS's own instance gets a passive callback. No os.getenv,
global EnvField method, logger, import hook or monitoring callback is replaced.
The exact existing private lifecycle Writer/reader preserve bounded originals.
"""
import functools
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
import threading
import time
import types

ENV='sglang.srt.environ'
PLUGINS='sglang.srt.plugins'
ENV_SOURCES={'0.5.22':(113688,'80017ce7326d2af4d331518f1c3a3d24f1a379c8193f59b2ffabd54017c21441'),
    '0.5.23':(131005,'967ede87488967cf87a95f8c38ccd72a3a0055a03cbdac303b38c2322b987c55')}
PLUGIN_SOURCE=(5037,'3a975a73f1a7887e68c81ea7a2530250597ac8ae978efc0b0f70f038a99a3164')
HELPER_SHA256='7e0c1a2ffce4a5b5acb2e20aaee08e5846c1dcca1103914e78c7aca7faa96f5e'
PROFILE='sglang-native-plugin-environment/1'
SCHEMA='guard-sglang-plugin-environment-events/1'
SCOPE=('environment_sha256','target_sha256','binding_sha256','attempt_sha256','policy_sha256','normal_launch_plan_sha256')
MAX_RECORDS=16


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def _code(tree,*path):
    for name in path:
        found=[v for v in tree.co_consts if type(v) is types.CodeType and v.co_name==name]
        if len(found)!=1:raise ValueError('SGLANG_PLUGIN_ENV_CODE_UNVERIFIED')
        tree=found[0]
    return tree


def qualify_helper(module,source):
    if (type(module) is not types.ModuleType or type(source) is not bytes or sha(source)!=HELPER_SHA256
            or type(vars(module).get('__file__')) is not str):
        raise ValueError('SGLANG_PLUGIN_ENV_JOURNAL_HELPER_UNVERIFIED')
    tree=compile(source,module.__file__,'exec',dont_inherit=True,optimize=0)
    for name in ('_base','validate_context','collect_profile_journal'):
        fn=vars(module).get(name)
        if type(fn) is not types.FunctionType or fn.__globals__ is not vars(module) or fn.__code__!=_code(tree,name):
            raise ValueError('SGLANG_PLUGIN_ENV_JOURNAL_HELPER_UNVERIFIED')


def validate_config(config,helper):
    if (type(config) is not dict or set(config)!={'schema','version','session','directory','expected_context','scope'}
            or config['schema']!='guard-sglang-plugin-environment-input/1' or type(config['version']) is not str
            or config['version'] not in ENV_SOURCES or type(config['session']) is not str
            or len(config['session'])!=32 or any(c not in '0123456789abcdef' for c in config['session'])
            or type(config['directory']) is not str or not config['directory'].startswith('/')
            or type(config['scope']) is not dict or set(config['scope'])!=set(SCOPE)
            or any(type(v) is not str or len(v)!=64 or any(c not in '0123456789abcdef' for c in v) for v in config['scope'].values())):
        raise ValueError('SGLANG_PLUGIN_ENV_INPUT_UNVERIFIED')
    helper.validate_context(config['expected_context'])
    return json.loads(canonical(config))


def install(config,environ_module,plugins_module,*,base_module,base_source,journal_helper,journal_helper_source,
        source_reader,observer_source):
    """After exact native modules execute, before their selected plugin call.

    Main owns actual module/source/bootstrap qualification. This function does
    not import them or call get/load itself. A fork child must close the owned
    inherited handle and install its own current-actor session before use.
    """
    qualify_helper(journal_helper,journal_helper_source);c=validate_config(config,journal_helper)
    journal_helper._base(base_module,base_source)
    if (not callable(source_reader) or type(observer_source) is not bytes or Path(__file__).read_bytes()!=observer_source
            or os.name!='posix' or base_module._context()!=c['expected_context']):
        raise ValueError('SGLANG_PLUGIN_ENV_CURRENT_ACTOR_UNVERIFIED')
    modules=(environ_module,plugins_module);trees=[]
    for module,name,(size,pin) in zip(modules,(ENV,PLUGINS),(ENV_SOURCES[c['version']],PLUGIN_SOURCE)):
        if type(module) is not types.ModuleType or vars(module).get('__name__')!=name or type(vars(module).get('__file__')) is not str:
            raise ValueError('SGLANG_PLUGIN_ENV_NATIVE_MODULE_UNVERIFIED')
        raw=source_reader(module.__file__,pin)
        if type(raw) is not bytes or len(raw)!=size or sha(raw)!=pin:raise ValueError('SGLANG_PLUGIN_ENV_NATIVE_SOURCE_UNVERIFIED')
        trees.append(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize))
    owner=vars(environ_module).get('Envs');envs=vars(environ_module).get('envs')
    parent=vars(environ_module).get('EnvField');klass=vars(environ_module).get('EnvStr')
    if (type(owner) is not type or owner.__mro__!=(owner,object) or type(envs) is not owner
            or owner.__getattribute__ is not object.__getattribute__
            or type(parent) is not type or parent.__mro__!=(parent,object)
            or type(klass) is not type or klass.__mro__!=(klass,parent,object)
            or parent.__getattribute__ is not object.__getattribute__ or klass.__getattribute__ is not object.__getattribute__):
        raise ValueError('SGLANG_PLUGIN_ENV_NATIVE_CLASS_UNVERIFIED')
    owner_descriptor=vars(owner).get('__dict__')
    if (type(owner_descriptor) is not types.GetSetDescriptorType or owner_descriptor.__objclass__ is not owner
            or owner_descriptor.__get__(envs,owner)):
        raise ValueError('SGLANG_PLUGIN_ENV_NATIVE_CLASS_UNVERIFIED')
    field=vars(owner).get('SGLANG_PLUGINS')
    descriptor=next((vars(cls)['__dict__'] for cls in (klass,parent) if '__dict__' in vars(cls)),None)
    if type(field) is not klass or type(descriptor) is not types.GetSetDescriptorType or descriptor.__objclass__ not in (klass,parent):
        raise ValueError('SGLANG_PLUGIN_ENV_EXISTING_CALLBACK_OR_FIELD_UNVERIFIED')
    field_dict=descriptor.__get__(field,klass)
    if (set(field_dict)!={'default','_set_to_none','secret','name'}
            or field_dict['name']!='SGLANG_PLUGINS' or field_dict['default']!=''
            or type(field_dict['default']) is not str or field_dict['secret'] is not False
            or type(field_dict['_set_to_none']) is not bool or vars(plugins_module).get('envs') is not envs):
        raise ValueError('SGLANG_PLUGIN_ENV_EXISTING_CALLBACK_OR_FIELD_UNVERIFIED')
    functions=[]
    for cls,name in ((parent,'__init__'),(parent,'get'),(parent,'_resolve_default'),(klass,'parse')):
        fn=vars(cls).get(name)
        if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(environ_module)
                or fn.__code__!=_code(trees[0],cls.__name__,name) or fn.__closure__ is not None):
            raise ValueError('SGLANG_PLUGIN_ENV_EXISTING_CALLBACK_OR_FIELD_UNVERIFIED')
        functions.append((cls,name,fn,fn.__code__))
    original=vars(parent)['get'];caller_code=_code(trees[1],'load_plugins_by_group')
    directory=base_module._open_directory(c['directory'])
    try:
        s=os.fstat(directory)
        if s.st_uid!=os.geteuid() or s.st_mode&0o777!=0o700 or os.listdir(directory):
            raise ValueError('SGLANG_PLUGIN_ENV_PRIVATE_EMPTY_DIRECTORY_REQUIRED')
    finally:os.close(directory)
    base_module.PROFILE=PROFILE;base_module.SCHEMA=SCHEMA;base_module.COMMIT='source-filter-return-not-engine-verdict'
    base_module.MAX_ROWS=MAX_RECORDS+4;base_module.MAX_BYTES=262144;base_module.__file__=__file__
    context_reader=base_module._context;context_code=context_reader.__code__;hash_reader=base_module.sha;hash_code=hash_reader.__code__
    pid=os.getpid();key=os.urandom(32);lock=threading.RLock()
    writer=base_module.Writer({'session':c['session'],'output_dir':c['directory'],'control_path':c['directory']+'/SEALED'},
        sha(canonical(c)),c['expected_context'])
    state={'active':True,'attempted':0,'recorded':0,'details_omitted':0,'metadata_omitted':0,'export_failures':0,'in_flight':0,'last_gap':None}
    def current_dict():
        try:return descriptor.__get__(field,klass)
        except TypeError:return None
    def remove_owned_binding():
        for values in (field_dict,current_dict()):
            if type(values) is dict and values.get('get') is bound:del values['get']
    def stable():
        return (type(field) is klass and klass.__getattribute__ is object.__getattribute__ and current_dict() is field_dict
            and field_dict.get('name')=='SGLANG_PLUGINS' and type(field_dict.get('default')) is str and field_dict['default']==''
            and field_dict.get('secret') is False and type(field_dict.get('_set_to_none')) is bool
            and vars(owner).get('SGLANG_PLUGINS') is field and vars(environ_module).get('envs') is envs
            and vars(plugins_module).get('envs') is envs and vars(base_module).get('_context') is context_reader
            and context_reader.__code__ is context_code and vars(base_module).get('sha') is hash_reader and hash_reader.__code__ is hash_code
            and vars(base_module).get('os') is os and vars(base_module).get('Path') is Path and vars(base_module).get('hashlib') is hashlib
            and all(vars(cls).get(name) is fn and fn.__code__ is code for cls,name,fn,code in functions)
            and field_dict.get('get') is bound)
    def observe(phase,value,error,start,source_caller):
        if os.getpid()!=pid:return # Never acquire an inherited observer lock.
        try:
            with lock:
                state['attempted']+=1
                if state['recorded']>=MAX_RECORDS:
                    state['details_omitted']+=1;state['last_gap']='native_env_detail_bound_reached';return
                if not stable():
                    state['metadata_omitted']+=1;state['last_gap']='native_env_context_or_callback_changed';return
                context=context_reader();qualified=bool(source_caller and stable() and context==c['expected_context'])
                kind=None;names=[];total=None;value_hash=None
                if phase=='RETURN' and (value is None or type(value) is str and len(value)<=32768):
                    # Same UTF-8 mapping digest as existing Guard PLAN/input
                    # canonical_json, while journal lines remain ASCII JSON.
                    value_hash=sha(json.dumps({'SGLANG_PLUGINS':value},sort_keys=True,
                        separators=(',',':'),ensure_ascii=False).encode('utf-8'))
                    selected={x.strip() for x in value.split(',') if x.strip()} if value else None
                    kind='unrestricted' if selected is None else 'empty_set' if not selected else 'name_set'
                    total=len(selected) if selected is not None else None
                    names=sorted(sha(v.encode()) for v in selected)[:32] if selected is not None else []
                elif phase=='RETURN':qualified=False;state['last_gap']='native_env_result_unbounded_or_unsupported'
                payload={'operation':state['attempted'],'phase':phase,'thread_id':threading.get_ident(),
                    'started_ns':start,'finished_ns':time.monotonic_ns(),'context':context,
                    'source_qualified':qualified,'actual_native_loader_caller_observed':source_caller,
                    'environment_value_sha256':value_hash,'native_filter_kind':kind,'native_name_total':total,
                    'native_name_sha256':names,'native_name_details_omitted':total-len(names) if total is not None else None,
                    'exception_identity_hmac_sha256':hmac.new(key,str(id(error)).encode(),hashlib.sha256).hexdigest() if phase=='RAISE' else None,
                    'actual_plugin_import_or_hook_verified':False,'policy_effect_verified':False,'whole_check_verified':False}
                seq=writer.seq;writer.write('ENV_READ',payload)
                if writer.closed or writer.seq!=seq+1:raise ValueError
                state['recorded']+=1
        except BaseException:
            state['export_failures']+=1;state['last_gap']='native_env_observation_or_export_unconfirmed'
    @functools.wraps(original)
    def get(self,*args,**kwargs):
        if self is not field:return original(self,*args,**kwargs)
        if os.getpid()!=pid:
            # No inherited writer, lock use, callback coverage or PID fixup.
            # Restore only this owned instance binding in the child; a fresh
            # current-actor installation remains Main's responsibility.
            if writer.fd is not None:os.close(writer.fd);writer.fd=None
            writer.closed=True;state['active']=False;state['last_gap']='inherited_observer_disposed_without_coverage'
            remove_owned_binding()
            return field.get(*args,**kwargs)
        if not state['active']:return original(self,*args,**kwargs)
        if type(field) is not klass or vars(parent).get('get') is not original:
            # Preserve a later foreign class callback rather than masking it.
            remove_owned_binding()
            state['active']=False;state['last_gap']='foreign_native_env_callback_preserved'
            return field.get(*args,**kwargs)
        frame=sys._getframe(1)
        try:source_caller=bool(frame.f_code==caller_code and frame.f_globals is vars(plugins_module))
        finally:del frame
        if not source_caller:return original(self,*args,**kwargs)
        start=time.monotonic_ns()
        with lock:state['in_flight']+=1
        try:
            try:result=original(self,*args,**kwargs)
            except BaseException as error:observe('RAISE',None,error,start,source_caller);raise
            observe('RETURN',result,None,start,source_caller);return result
        finally:
            if os.getpid()==pid:
                with lock:state['in_flight']-=1
    bound=types.MethodType(get,field);field_dict['get']=bound
    writer.write('INSTALL',{'scope':c['scope'],'environment_source_sha256':ENV_SOURCES[c['version']][1],
        'plugins_source_sha256':PLUGIN_SOURCE[1],'global_getter_or_environment_changed':False})
    if writer.closed:
        remove_owned_binding()
        state['active']=False;key=None
        raise ValueError('SGLANG_PLUGIN_ENV_INSTALL_PUBLICATION_UNCONFIRMED')
    class Handle:
        def status(self):return {**state,'current_process_generation':os.getpid()==pid,
            'owned_instance_callback_present':current_dict() is field_dict and field_dict.get('get') is bound,'journal_closed':writer.closed,
            'journal_sequence':writer.seq,'writer_authenticated':False,'whole_check_verified':False}
        def close(self):
            nonlocal key
            if os.getpid()!=pid:
                if writer.fd is not None:os.close(writer.fd);writer.fd=None
                writer.closed=True
                remove_owned_binding()
                state['active']=False;state['last_gap']='inherited_observer_disposed_without_coverage';return self.status()
            with lock:
                if key is None:return self.status()
                state['active']=False
                values=current_dict()
                normal_owned=values is field_dict and field_dict.get('get') is bound
                remove_owned_binding() # removes only exact owned bindings, never a foreign callable
                if not normal_owned:state['last_gap']='foreign_native_env_callback_preserved'
                writer.write('FINAL',self.status());writer.close('OBSERVER_CLOSED');key=None
                return self.status()
    return Handle()
