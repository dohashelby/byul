"""Source-qualified observations of naturally called SGLang CLI registration.

Stdlib only. Never create a parser, load a plugin, invoke an engine function,
patch argparse/sys.modules, or read option defaults, raw arguments or errors
for output. Main supplies the fixed source reader, context and protected sinks.
"""
import argparse
import contextvars
from copy import deepcopy
import functools
import hashlib
import hmac
import itertools
import json
import os
import secrets
import sys
import threading
import time
import types

SERVER='sglang.srt.server_args'
PLUGINS='sglang.srt.plugins'
REJECTION='--guard-sglang-owned-configuration-rejection'
SCHEMA='guard-sglang-actual-cli-support-events/1'
BASE_SHA256='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
_PREPARE=contextvars.ContextVar('guard_sglang_cli_prepare',default=None)
_PLUGIN=contextvars.ContextVar('guard_sglang_cli_plugin',default=None)
_REGISTRATION=contextvars.ContextVar('guard_sglang_cli_registration',default=None)
_PARSER_CLASS=argparse.ArgumentParser
_PARSER_DICT=next(vars(base)['__dict__'] for base in _PARSER_CLASS.__mro__
    if type(vars(base).get('__dict__')) is types.GetSetDescriptorType)
_ACTION_DICT=next(vars(base)['__dict__'] for base in argparse.Action.__mro__
    if type(vars(base).get('__dict__')) is types.GetSetDescriptorType)


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def _hash(value):return type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value)


def _context(value):
    fields={'pid','start_ticks','uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'}
    return (type(value) is dict and set(value)==fields
        and all(type(value[k]) is int and (0 if k=='uid' else 1)<=value[k]<2**63
            for k in ('pid','start_ticks','uid','pid_namespace','time_namespace'))
        and all(_hash(value[k]) for k in ('boot_sha256','time_offsets_sha256')))


def _argv_hash(value):
    if (type(value) not in (list,tuple) or not 1<=len(value)<=256
            or any(type(v) is not str or not 0<len(v)<=4096 or '\0' in v for v in value)):
        return None
    try:raw=canonical(list(value))
    except (UnicodeError,TypeError,ValueError):return None
    return sha(raw) if len(raw)<=131072 else None


def _snapshot(parser):
    result={'parser_is_stdlib':type(parser) is _PARSER_CLASS,'option_count':None,'option_names_sha256':None,
        'allow_abbrev':None,'rejection_option_conflict':None,'positional_action_count':None,'bounded_complete':False}
    if not result['parser_is_stdlib']:return result
    fields=_PARSER_DICT.__get__(parser,type(parser));actions=fields.get('_option_string_actions')
    if type(actions) is not dict:return result
    result['option_count']=min(len(actions),2**63-1)
    if not 1<=len(actions)<=4096 or type(fields.get('allow_abbrev')) is not bool:return result
    names=list(actions)
    if any(type(name) is not str or not 0<len(name)<=256 or not name.startswith('-') for name in names):return result
    positionals=fields.get('_actions')
    if type(positionals) is not list or len(positionals)>4096:return result
    count=0
    for action in positionals:
        try:options=_ACTION_DICT.__get__(action,type(action)).get('option_strings')
        except TypeError:return result
        if type(options) is not list or any(type(v) is not str for v in options):return result
        if not options:count+=1
    result.update(option_names_sha256=sha(canonical(sorted(names))),allow_abbrev=fields['allow_abbrev'],positional_action_count=count,
        rejection_option_conflict=any(name==REJECTION or fields['allow_abbrev'] and name.startswith(REJECTION) for name in names),
        bounded_complete=True)
    return result


class ParserSupportProbe:
    """A SharedObserver delegate. Main owns protected output and phase control.

    on_snapshot is an explicit Main-owned selected-trial callback at the end of
    actual CLI registration, before native parse_args. It is not a permission
    supplied by JSON. Default None observes only. Callback aborts are labeled
    separately and can never be mistaken for native configuration rejection.
    """
    def __init__(self,config,*,code_digest,context_reader,source_reader,on_record,on_snapshot=None,on_prepare_return=None):
        keys={'schema','version','case','preparation_sha256','source_commit','sources','expected_arguments_sha256'}
        if (type(config) is not dict or set(config)!=keys or config.get('schema')!='guard-sglang-actual-cli-support-input/1'
                or type(config.get('sources')) is not dict or set(config['sources'])!={SERVER,PLUGINS}
                or type(config['version']) is not str or config['version'] not in ('0.5.22','0.5.23')
                or type(config['case']) is not str or config['case'] not in ('normal_start','configuration_parse_rejection')
                or not _hash(config['preparation_sha256']) or type(config['source_commit']) is not str
                or len(config['source_commit'])!=40 or any(c not in '0123456789abcdef' for c in config['source_commit'])
                or any(type(v) is not dict or set(v)!={'size','sha256'} or not _hash(v['sha256'])
                    or type(v['size']) is not int or not 0<v['size']<=262144 for v in config['sources'].values())
                or not _hash(config.get('expected_arguments_sha256'))
                or not all(callable(v) for v in (code_digest,context_reader,source_reader,on_record))
                or on_snapshot is not None and not callable(on_snapshot)
                or on_prepare_return is not None and not callable(on_prepare_return)):
            raise ValueError('SGLANG_CLI_SUPPORT_CAPABILITIES_REQUIRED')
        self.config=deepcopy(config);self.code_digest=code_digest;self.context_reader=context_reader;self.source_reader=source_reader
        self.on_record=on_record;self.on_snapshot=on_snapshot;self.on_prepare_return=on_prepare_return
        self.pid=os.getpid();self.modules={};self.closed=False
        self.rows=[];self.size=0;self.counter=0;self.callback_errors=0;self.last_plugins=None;self.key=secrets.token_bytes(32)
        self.plugin_open={}
        self.lock=threading.RLock();self.context=deepcopy(context_reader())
        if (not _context(self.context) or self.context['pid']!=self.pid
                or os.name=='posix' and self.context['uid']!=os.geteuid()):
            raise ValueError('SGLANG_CLI_SUPPORT_CURRENT_ACTOR_UNVERIFIED')
        self.emit('START',{'schema':SCHEMA,'input_sha256':sha(canonical(config)),'context':self.context,
            'producer_authenticated':False,'whole_scope_complete':False})

    def active(self):return self.pid==os.getpid() and not self.closed
    def _writer(self):return self
    def serial(self):
        with self.lock:self.counter+=1;return self.counter

    def emit(self,event,payload):
        if not self.active():return
        with self.lock:
            if len(self.rows)>=255 or self.size>1024**2-16384:
                self.close('BOUND_REACHED');return
            self._append(event,payload)

    def _append(self,event,payload):
        try:
            line=canonical({'seq':len(self.rows),'event':event,'monotonic_ns':time.monotonic_ns(),
                'previous_sha256':sha(self.rows[-1]) if self.rows else '0'*64,'payload':payload})+b'\n'
        except (UnicodeError,TypeError,ValueError):self.callback_errors+=1;return
        if len(line)>16384:
            self.callback_errors+=1;return
        self.rows.append(line);self.size+=len(line)
        try:self.on_record(line)
        except Exception:self.callback_errors+=1

    def close(self,reason='PROCESS_EXIT'):
        if not self.active():return
        if type(reason) is not str or reason not in ('PROCESS_EXIT','SEALED','BOUND_REACHED'):
            raise ValueError('SGLANG_CLI_SUPPORT_CLOSE_REASON_UNVERIFIED')
        with self.lock:
            self._append('END',{'reason':reason,'callback_errors':self.callback_errors,
                'process_exit_verified':False,'cleanup_verified':False})
            self.closed=True

    def recording(self):return b''.join(self.rows)

    def shared_delegate(self,loader_base):
        """Configure only a newly loaded private, byte-pinned existing loader.

        Main adds this delegate AFTER verifying/removing its existing private
        finders, before constructing SharedFinder. This delegate installs no
        finder. It must not be appended to the prior per-base Finder count.
        The first selected delegate also needs the existing CheckedLoader ABI.
        """
        if (type(loader_base) is not types.ModuleType or not vars(loader_base).get('__name__','').startswith('_guard_sglang_')
                or vars(loader_base).get('code_digest') is not self.code_digest
                or type(vars(loader_base).get('CheckedLoader')) is not type):
            raise ValueError('SGLANG_CLI_SUPPORT_PRIVATE_LOADER_UNVERIFIED')
        try:
            filename=vars(loader_base).get('__file__')
            if type(filename) is not str:raise ValueError
            raw=self.source_reader(filename,BASE_SHA256)
            if type(raw) is not bytes or sha(raw)!=BASE_SHA256:raise ValueError
            compiled=compile(raw,filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)
            work=[compiled];codes={};count=0
            while work:
                code=work.pop();count+=1
                if count>16384:raise ValueError
                codes[code.co_qualname]=code
                work.extend(value for value in code.co_consts if type(value) is types.CodeType)
            for name,function in [('code_digest',self.code_digest),
                    ('CheckedLoader.__init__',vars(loader_base.CheckedLoader).get('__init__')),
                    ('CheckedLoader.exec_module',vars(loader_base.CheckedLoader).get('exec_module'))]:
                if (type(function) is not types.FunctionType or function.__globals__ is not vars(loader_base)
                        or function.__code__.co_filename!=filename or name not in codes
                        or function.__code__!=codes[name]
                        or self.code_digest(function.__code__)!=self.code_digest(codes[name])):raise ValueError
        except Exception:raise ValueError('SGLANG_CLI_SUPPORT_PRIVATE_LOADER_UNVERIFIED') from None
        pins={name:item['sha256'] for name,item in self.config['sources'].items()}
        loader_base.SOURCE_SHA=dict(pins);loader_base.COMMIT=self.config['source_commit']
        return types.SimpleNamespace(SOURCE_SHA=pins,_OBSERVER=self,COMMIT=self.config['source_commit'],
            CheckedLoader=loader_base.CheckedLoader,code_digest=self.code_digest)

    def registration_preconditions(self,value):
        """Only usable inside the protected same-thread pre-parse callback.

        This is a source observation, never JSON permission or a guarantee of
        rejection. Main's separately approved phase owner decides what to do.
        """
        current=_REGISTRATION.get();matched=False
        try:
            matched=bool(type(current) is dict and current['probe']==id(self) and current['pid']==os.getpid()
                and current['thread']==threading.get_ident() and type(value) is dict
                and canonical(value)==canonical(current['value']) and self.context_reader()==self.context)
        except Exception:matched=False
        snapshot=value.get('snapshot') if type(value) is dict else None
        native=bool(matched and value['source_qualified'] and value['arguments_match_selected_input']
            and type(snapshot) is dict and snapshot['bounded_complete'] and snapshot['rejection_option_conflict'] is False
            and snapshot['positional_action_count']==0)
        return {'schema':'guard-sglang-cli-registration-preconditions/1','input_sha256':sha(canonical(self.config)),
            'same_active_preparse_callback_observed':matched,'selected_parser_input_supported_candidate':native,
            'context':deepcopy(self.context),'observed_ns':time.monotonic_ns(),
            'native_configuration_rejection_observed':False,'execution_authorized':False,'whole_check_verified':False}

    def _qualified(self,module,function,qualname):
        name=vars(module).get('__name__');filename=vars(module).get('__file__')
        if (type(function) is not types.FunctionType or function.__globals__ is not vars(module)
                or function.__module__!=name or function.__qualname__!=qualname
                or type(filename) is not str or function.__code__.co_filename!=filename):raise ValueError
        raw=self.source_reader(filename,self.config['sources'][name]['sha256'])
        if type(raw) is not bytes or len(raw)!=self.config['sources'][name]['size'] or sha(raw)!=self.config['sources'][name]['sha256']:
            raise ValueError
        work=[compile(raw,filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)];matched=[];count=0
        while work:
            code=work.pop();count+=1
            if count>16384:raise ValueError
            if code.co_qualname==qualname:matched.append(code)
            work.extend(v for v in code.co_consts if type(v) is types.CodeType)
        if len(matched)!=1 or self.code_digest(function.__code__)!=self.code_digest(matched[0]):raise ValueError
        return function.__code__

    def instrument(self,module):
        """Validate a module's complete set before changing its own bindings."""
        if not self.active() or type(module) is not types.ModuleType:return
        name=vars(module).get('__name__')
        if name not in (SERVER,PLUGINS):return
        try:
            if name==SERVER:
                klass=vars(module).get('ServerArgs')
                if type(klass) is not type:raise ValueError
                descriptor=vars(klass).get('add_cli_args');prepare=vars(module).get('prepare_server_args')
                if type(descriptor) is not staticmethod:raise ValueError
                register=descriptor.__func__
                prepare_code=self._qualified(module,prepare,'prepare_server_args')
                register_code=self._qualified(module,register,'ServerArgs.add_cli_args')
                wrapped_prepare=self._prepare_wrapper(module,prepare,prepare_code)
                wrapped_register=self._registration_wrapper(module,register,register_code)
                setattr(klass,'add_cli_args',staticmethod(wrapped_register));vars(module)['prepare_server_args']=wrapped_prepare
            else:
                functions={key:vars(module).get(key) for key in ('load_plugins','load_plugins_by_group')}
                codes={key:self._qualified(module,value,key) for key,value in functions.items()}
                for key,function in functions.items():vars(module)[key]=self._plugin_wrapper(module,function,codes[key],key)
        except Exception:
            self.emit('INSTALL',{'module':name,'installed':False});return
        self.emit('INSTALL',{'module':name,'installed':True})

    def _identity(self,module,function,code):
        return bool(self.active() and function.__code__ is code and function.__globals__ is vars(module))

    def _prepare_wrapper(self,module,original,code):
        @functools.wraps(original)
        def wrapped(*args,**kwargs):
            if not self.active():return original(*args,**kwargs)
            operation=self.serial();qualified=self._identity(module,original,code)
            argv=args[0] if args else kwargs.get('argv');fingerprint=_argv_hash(argv)
            entry={'probe':id(self),'pid':os.getpid(),'thread':threading.get_ident(),'operation':operation,
                'code':code,'globals':vars(module),'qualified':qualified,'callback_abort':False,
                'arguments_sha256':fingerprint,'arguments_match_selected_input':fingerprint==self.config['expected_arguments_sha256']}
            metadata={'operation':operation,'source_qualified':qualified,'arguments_sha256':fingerprint,
                'arguments_match_selected_input':fingerprint==self.config['expected_arguments_sha256'],
                'thread_id':entry['thread'],'phase':'CALL','exception_kind':None,'system_exit_code':None,
                'exception_origin':None,'latest_plugin_operation':deepcopy(self.last_plugins)}
            self.emit('PREPARE',metadata);token=_PREPARE.set(entry);phase='RETURN';kind=exit_code=origin=None
            try:return original(*args,**kwargs)
            except BaseException as error:
                phase='RAISE';kind='SystemExit' if type(error) is SystemExit else 'other'
                exit_code=error.code if type(error) is SystemExit and type(error.code) is int and 0<=error.code<=255 else None
                origin='protected_control_callback' if entry['callback_abort'] else 'native_prepare_call'
                raise
            finally:
                self.emit('PREPARE',{**metadata,'phase':phase,'exception_kind':kind,'system_exit_code':exit_code,'exception_origin':origin})
                try:
                    if phase=='RETURN' and self.on_prepare_return is not None:
                        try:self.on_prepare_return({**deepcopy(metadata),'phase':'RETURN'})
                        except BaseException:
                            self.emit('POST_PREPARE_CONTROL_ABORT',{'parent_prepare_operation':operation});raise
                finally:_PREPARE.reset(token)
        return wrapped

    def _registration_wrapper(self,module,original,code):
        @functools.wraps(original)
        def wrapped(*args,**kwargs):
            result=original(*args,**kwargs)
            if not self.active():return result
            entry=_PREPARE.get();caller=sys._getframe(1)
            parent=bool(type(entry) is dict and entry['probe']==id(self) and entry['pid']==os.getpid()
                and entry['thread']==threading.get_ident() and caller.f_code is entry['code'] and caller.f_globals is entry['globals'])
            del caller
            try:
                parser=args[0] if args else kwargs.get('parser')
                value={'parent_prepare_operation':entry['operation'] if parent else None,'source_qualified':bool(
                    parent and entry['qualified'] and self._identity(module,original,code)),
                    'parser_reference':hmac.new(self.key,f'{os.getpid()}:{id(parser)}'.encode(),hashlib.sha256).hexdigest(),
                    'thread_id':threading.get_ident(),'snapshot':_snapshot(parser),
                    'arguments_sha256':entry['arguments_sha256'] if parent else None,
                    'arguments_match_selected_input':entry['arguments_match_selected_input'] if parent else False}
            except Exception:
                self.emit('OBSERVATION_GAP',{'point':'ServerArgs.add_cli_args'});return result
            self.emit('REGISTRATION',value)
            if value['source_qualified'] and self.on_snapshot is not None:
                scope=_REGISTRATION.set({'probe':id(self),'pid':os.getpid(),'thread':threading.get_ident(),'value':deepcopy(value)})
                try:self.on_snapshot(deepcopy(value))
                except BaseException:
                    entry['callback_abort']=True;self.emit('CONTROL_ABORT',{'parent_prepare_operation':entry['operation']})
                    raise
                finally:_REGISTRATION.reset(scope)
            return result
        return wrapped

    def _plugin_wrapper(self,module,original,code,point):
        @functools.wraps(original)
        def wrapped(*args,**kwargs):
            if not self.active():return original(*args,**kwargs)
            operation=self.serial();root=_PLUGIN.get()
            qualified=bool(self.pid==os.getpid() and not self.closed
                and original.__code__ is code and original.__globals__ is vars(module))
            thread=threading.get_ident()
            if self.plugin_open.get(root)!=thread:root=None
            prior=vars(module).get('_plugins_loaded')
            group=args[0] if args else kwargs.get('group')
            group=group if type(group) is str and group in ('sglang.srt.plugins','sglang.srt.platforms') else None
            metadata={'operation':operation,'point':point,'source_qualified':qualified,'phase':'CALL','thread_id':thread,
                'parent_plugin_operation':root if type(root) is int else None,'group':group,
                'plugins_loaded_before':prior if type(prior) is bool else None,'plugins_loaded_after':None,
                'selected_total':None,'selected_entries':[],'selected_details_omitted':None}
            token=_PLUGIN.set(operation) if point=='load_plugins' else None
            if token is not None:self.plugin_open[operation]=thread
            self.emit('PLUGIN',metadata);phase='RAISE';result=None
            try:
                result=original(*args,**kwargs);phase='RETURN';return result
            finally:
                try:
                    selected=[];total=None
                    if point=='load_plugins_by_group' and type(result) is dict:
                        total=len(result)
                        for name,value in itertools.islice(result.items(),32):
                            if type(name) is not str or not 0<len(name)<=256:continue
                            dist=value[1] if type(value) is tuple and len(value)==2 else None
                            selected.append({'name_sha256':sha(name.encode()),'distribution_sha256':sha(dist.encode())
                                if type(dist) is str and 0<len(dist)<=256 else None})
                    after=vars(module).get('_plugins_loaded')
                    # Do not invoke a late replacement of an observer method.
                    source_after=bool(qualified and self.pid==os.getpid() and not self.closed
                        and original.__code__ is code and original.__globals__ is vars(module))
                    finished={**metadata,'phase':phase,'source_qualified':source_after,'plugins_loaded_after':after if type(after) is bool else None,
                        'selected_total':total,'selected_entries':selected,'selected_details_omitted':total-len(selected) if total is not None else None}
                    self.emit('PLUGIN',finished)
                    if point=='load_plugins':
                        self.last_plugins={'operation':operation,'phase':phase,'source_qualified':source_after,
                            'plugins_loaded_before':metadata['plugins_loaded_before'],'plugins_loaded_after':finished['plugins_loaded_after']}
                except Exception:self.emit('OBSERVATION_GAP',{'point':point})
                finally:
                    if token is not None:
                        self.plugin_open.pop(operation,None);_PLUGIN.reset(token)
        return wrapped
