"""Selected normal renderer/sampling metadata; no token or message contents.

Install only through the independently source-qualified SGLang checked loader.
This wrapper never selects a request, normalizes data, calls a tokenizer or
renderer itself, starts/retries a request, or imports an engine library.
"""
import contextvars
from array import array
from dataclasses import dataclass
import functools
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import threading
import sys
import time
import types
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

CATALOG_SHA256='a1e28a80944623fe9619f5dbdba0642078b19d34a93ab303621ed6cebbd359a1'
PARAMS='sglang.srt.sampling.sampling_params'
CHAT='sglang.srt.entrypoints.openai.serving_chat'
TOKENIZER='sglang.srt.managers.tokenizer_manager'
IO='sglang.srt.managers.io_struct'
POINTS={PARAMS:{'SamplingParams.__post_init__','SamplingParams.normalize','SamplingParams.verify'},
    CHAT:{'OpenAIServingChat._render_and_encode_chat_template'},
    TOKENIZER:{'TokenizerManager._validate_one_request','TokenizerManager._create_tokenized_object'}}
SCALARS=('temperature','top_p','top_k','min_p','max_new_tokens','min_new_tokens',
    'frequency_penalty','presence_penalty','repetition_penalty','beam_width','is_normalized')
COUNTS=('stop_token_ids','stop_strs','stop_regex_strs','logit_bias')
PRESENCE=('json_schema','regex','ebnf','structural_tag','custom_params')


@dataclass(frozen=True)
class SglangReuseAOptionsBinding:
    scope_sha256: str
    external_request_hmac_sha256: str
    asgi_invocation_hmac_sha256: str
    attempt_hmac_sha256: str | None
    context_sha256: str
    source_receipt_sha256: str


def source_release(version):
    path=Path(__file__).parent/'assets'/'sglang_reuse_a_request_options_sources.json'
    raw=path.read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_OPTIONS_CATALOG_CHANGED')
    data=json.loads(raw)
    if data.get('schema')!='guard-sglang-request-options-source-candidates/1':
        raise ValueError('SGLANG_OPTIONS_CATALOG_INVALID')
    rows=[row for row in data['releases'] if row['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_OPTIONS_VERSION_UNSUPPORTED')
    return rows[0]


def _read(owner,name,fields,*,allow_slots=False):
    data=fields(owner)
    if type(data) is dict and name in data:return True,data[name]
    if allow_slots:
        cls=type(owner)
        for ancestor in type.__getattribute__(cls,'__mro__'):
            descriptor=type.__getattribute__(ancestor,'__dict__').get(name)
            if descriptor is None:continue
            if type(descriptor) is types.MemberDescriptorType:
                try:return True,descriptor.__get__(owner,cls)
                except (AttributeError,TypeError):return False,None
            break
    return False,None


def _template(owner,fields,call_kwargs):
    if type(call_kwargs) is not dict or type(call_kwargs.get('template_kwargs')) is not dict:
        return {'kind':'render_branch_unobserved','sha256':None,'bytes':None}
    if 'chat_template' in call_kwargs['template_kwargs']:
        return {'kind':'override_candidate_unverified','sha256':None,'bytes':None}
    data=fields(owner)
    branch=data.get('_prompt_text_round_trip_is_lossy') if type(data) is dict else None
    tm=data.get('template_manager') if type(data) is dict else None
    found,python_template=_read(tm,'python_chat_template',fields)
    if type(branch) is not bool or not branch and not found:
        return {'kind':'render_branch_unobserved','sha256':None,'bytes':None}
    if not branch and python_template is not None:
        return {'kind':'python_renderer_candidate_unverified','sha256':None,'bytes':None}
    manager=data.get('tokenizer_manager') if type(data) is dict else None
    manager_data=fields(manager);tokenizer=manager_data.get('tokenizer') if type(manager_data) is dict else None
    present,value=_read(tokenizer,'chat_template',fields)
    if not present:return {'kind':'unobserved','sha256':None,'bytes':None}
    if type(value) is str:
        if len(value)>262144:return {'kind':'unobserved','sha256':None,'bytes':None}
        raw=value.encode('utf-8')
        if len(raw)>262144:return {'kind':'unobserved','sha256':None,'bytes':None}
        return {'kind':'literal_jinja_string','sha256':sha256_hex(raw),'bytes':len(raw)}
    # Do not evaluate properties, callables, custom renderer objects or iterate
    # unknown mappings. Alternate/Python template selection remains a gap.
    return {'kind':'unobserved','sha256':None,'bytes':None}


def _snapshot(owner,point,fields,call_kwargs):
    if point.startswith('OpenAIServingChat.'):
        return {'kind':'renderer','template_candidate':_template(owner,fields,call_kwargs)}
    scalars={};counts={};presence={}
    for name in SCALARS:
        found,value=_read(owner,name,fields,allow_slots=True)
        valid=(value is None or type(value) in (bool,int) and (type(value) is bool or -(2**63)<=value<2**63)
            or type(value) is float and math.isfinite(value))
        scalars[name]={'present':found,'value':value if found and valid else None,
            'type_supported':valid if found else False}
    for name in COUNTS:
        found,value=_read(owner,name,fields,allow_slots=True)
        literal=type(value) in (list,tuple,set,frozenset,dict)
        counts[name]={'present':found,'is_none':value is None if found else None,
            'count':len(value) if found and literal else None}
    for name in PRESENCE:
        found,value=_read(owner,name,fields,allow_slots=True)
        presence[name]={'present':found,'is_none':value is None if found else None}
    return {'kind':'sampling_params','scalars':scalars,'container_counts':counts,'structured_presence':presence}


def _input_snapshot(point, args, kwargs, result, fields, fingerprint, exported):
    """Exact container length and object identity only; no elements or text.

    Reuse the explicit options object domain so the renderer, normalizer and
    returned tokenized request can be compared within this private session.
    Container conversion is preserved as a different object, never equality
    of token values. Only a checked exact IO export may supply return fields.
    """
    def identity(value):
        if value is None:
            return None
        digest = fingerprint('native-state', b'request-options-object/1\0' + str(id(value)).encode())
        return digest if _hash(digest) else None
    def container(value):
        kind = 'none' if value is None else 'list' if type(value) is list else 'array' if type(value) is array else 'unknown'
        return {'kind': kind, 'length': len(value) if kind in {'list', 'array'} else None,
                'object_hmac_sha256': identity(value)}
    index = 2 if point.endswith('_validate_one_request') else 3
    supplied = args[index] if len(args) > index else kwargs.get('input_ids')
    known = any(type(result) is exported(IO, name) for name in
                ('TokenizedGenerateReqInput', 'TokenizedEmbeddingReqInput'))
    returned_ids = params = None
    if known:
        _, returned_ids = _read(result, 'input_ids', fields, allow_slots=True)
        _, params = _read(result, 'sampling_params', fields, allow_slots=True)
    return {'kind': 'input_boundary', 'argument_input': container(supplied),
            'returned_input': container(returned_ids), 'returned_class_verified': known,
            'returned_sampling_params_object_hmac_sha256': identity(params),
            'returned_object_hmac_sha256': identity(result) if known else None,
            'token_values_equal_verified': False, 'worker_consumption_verified': False}


def wrap_options_call(original,*,module,point,version,binding_provider,context_provider,
        fingerprint,emit,fields,exported):
    """Wrap one exact, already qualified source point, preserving native behavior.

    source_receipt is supplied by the trusted current checked-loader/bootstrap
    binding. This event's hash/labels never self-authenticate the loader.
    """
    release=source_release(version)
    if (type(module) is not str or module not in POINTS or type(point) is not str or point not in POINTS[module]
            or not inspect.isfunction(original) or inspect.iscoroutinefunction(original)
            or inspect.isgeneratorfunction(original) or inspect.isasyncgenfunction(original)
            or not all(callable(f) for f in (binding_provider,context_provider,fingerprint,emit,fields,exported))):
        raise ValueError('SGLANG_OPTIONS_SOURCE_INTERFACE_INVALID')
    source=release['sources'][module.replace('.','/')+'.py']['sha256'];counts={};lock=threading.Lock();global_bound=False
    def output(event,payload):
        try:emit(event,payload)
        except Exception:pass
    @functools.wraps(original)
    def observed(*args,**kwargs):
        nonlocal global_bound
        frame=None;selected=None
        try:
            owner=args[0] if args else kwargs.get('self');cls_name=point.split('.')[0]
            if type(owner) is exported(module,cls_name):
                binding=binding_provider(point,owner);context=context_provider()
                if (type(binding) is SglangReuseAOptionsBinding
                        and all(_hash(getattr(binding,k)) for k in ('scope_sha256','external_request_hmac_sha256',
                            'asgi_invocation_hmac_sha256','context_sha256','source_receipt_sha256'))
                        and (binding.attempt_hmac_sha256 is None or _hash(binding.attempt_hmac_sha256))
                        and _context(context) and context['pid']==os.getpid()
                        and sha256_hex(canonical_json(context))==binding.context_sha256):
                    selected=binding
                    emit_bound=False
                    with lock:
                        key=binding.asgi_invocation_hmac_sha256
                        count=counts.get(key,0)
                        if key not in counts and len(counts)>=32:
                            count=65;emit_bound=not global_bound;global_bound=True
                        elif count<64:counts[key]=count+1
                        elif count==64:counts[key]=65;emit_bound=True
                    if emit_bound:
                        output('SG_REQUEST_OPTIONS_GAP',{'schema':'guard-sglang-request-options-gap/1',
                            'scope_sha256':binding.scope_sha256,'asgi_invocation_hmac_sha256':key,
                            'point':point,'code':'OPTIONS_OBSERVATION_BOUND',
                            'producer_authenticated':False,'whole_scope_complete':False})
                    if count<64:
                        operation=fingerprint('native-state',b'request-options-call/1\0'+os.urandom(32))
                        owner_id=fingerprint('native-state',b'request-options-object/1\0'+str(id(owner)).encode())
                        if not _hash(operation) or not _hash(owner_id):raise ValueError('identity unavailable')
                        frame={'schema':'guard-sglang-request-options-source/1','scope_sha256':binding.scope_sha256,
                            'version':version,'source_commit':release['source_commit'],'source_module':module,'point':point,
                            'source_sha256':source,'source_receipt_sha256':binding.source_receipt_sha256,
                            'external_request_hmac_sha256':binding.external_request_hmac_sha256,
                            'asgi_invocation_hmac_sha256':binding.asgi_invocation_hmac_sha256,
                            'attempt_hmac_sha256':binding.attempt_hmac_sha256,'context':dict(context),
                            'operation_hmac_sha256':operation,'owner_hmac_sha256':owner_id,
                            'started_ns':time.monotonic_ns(),'native_started_ns':None,'finished_ns':None,'phase':'CALL',
                            'state':(_input_snapshot(point,args,kwargs,None,fields,fingerprint,exported)
                                if module==TOKENIZER else _snapshot(owner,point,fields,kwargs)), 'render_result':None,
                            'token_values_observed':False,'runner_consumption_verified':False,
                            'approved_template_verified':False,'producer_authenticated':False,'whole_scope_complete':False}
                        output('SG_REQUEST_OPTIONS',frame)
        except Exception:
            frame=None
            if selected is not None:
                output('SG_REQUEST_OPTIONS_GAP',{'schema':'guard-sglang-request-options-gap/1',
                    'scope_sha256':selected.scope_sha256,'asgi_invocation_hmac_sha256':selected.asgi_invocation_hmac_sha256,
                    'point':point,'code':'OPTIONS_SOURCE_INPUT_UNAVAILABLE',
                    'producer_authenticated':False,'whole_scope_complete':False})
        native_started=time.monotonic_ns() if frame is not None else None
        try:result=original(*args,**kwargs)
        except BaseException:
            native_finished=time.monotonic_ns() if frame is not None else None
            if frame is not None:
                try:output('SG_REQUEST_OPTIONS',{**frame,'phase':'RAISE','native_started_ns':native_started,'finished_ns':native_finished,
                    'state':(_input_snapshot(point,args,kwargs,None,fields,fingerprint,exported)
                        if module==TOKENIZER else _snapshot(owner,point,fields,kwargs))})
                except Exception:pass
            raise
        native_finished=time.monotonic_ns() if frame is not None else None
        if frame is not None:
            try:
                rendered=None
                if point.startswith('OpenAIServingChat.') and type(result) is tuple and len(result)==2 and type(result[0]) is list:
                    identity=fingerprint('native-state',b'request-options-object/1\0'+str(id(result[0])).encode())
                    if _hash(identity):rendered={'token_count':len(result[0]),'list_object_hmac_sha256':identity,
                        'token_values_equal_verified':False}
                output('SG_REQUEST_OPTIONS',{**frame,'phase':'RETURN','native_started_ns':native_started,'finished_ns':native_finished,
                    'state':(_input_snapshot(point,args,kwargs,result,fields,fingerprint,exported)
                        if module==TOKENIZER else _snapshot(owner,point,fields,kwargs)), 'render_result':rendered})
            except Exception:pass
        return result
    return observed


def configure(base,*,version,scope_sha256,bootstrap_receipt_sha256,request_context,
        context_provider,fields,fingerprint):
    """Extend only the private source-qualified SGLang observer instance.

    Main installs this before target modules load, using the same owned
    invocation ContextVar. Existing common/vLLM modules are never reconfigured.
    The actual target/image/source/asset receipt is verified by Main separately.
    """
    release=source_release(version)
    profiles={'sglang-native-request-identity/1':'guard-sglang-request-identity-events/1',
        'sglang-native-request-identity/2':'guard-sglang-request-identity-events/2',
        'sglang-native-request-identity/3':'guard-sglang-request-identity-events/3'}
    if (type(getattr(base,'PROFILE',None)) is not str or profiles.get(base.PROFILE)!=getattr(base,'SCHEMA',None)
            or getattr(base,'COMMIT',None)!=release['source_commit']
            or not _hash(scope_sha256) or not _hash(bootstrap_receipt_sha256)
            or type(request_context) is not contextvars.ContextVar
            or not all(callable(f) for f in (context_provider,fields,fingerprint))):
        raise ValueError('SGLANG_OPTIONS_BASE_OR_SCOPE_UNVERIFIED')
    sources=dict(base.SOURCE_SHA)
    points={module:{name:tuple(methods) for name,methods in classes.items()} for module,classes in base.POINTS.items()}
    for module,selected in POINTS.items():
        expected=release['sources'][module.replace('.','/')+'.py']['sha256']
        if module in sources and sources[module]!=expected:raise ValueError('SGLANG_OPTIONS_SOURCE_CONFLICT')
        sources[module]=expected;classes=points.setdefault(module,{})
        for point in sorted(selected):
            name,method=point.split('.')
            classes[name]=tuple(dict.fromkeys((*classes.get(name,()),method)))
    # IO exact classes are metadata dependencies, not new callable hooks.
    io_source=release['sources'][IO.replace('.','/')+'.py']['sha256']
    if IO in sources and sources[IO]!=io_source:raise ValueError('SGLANG_OPTIONS_SOURCE_CONFLICT')
    sources[IO]=io_source
    parent=base.Observer
    class Observer(parent):
        def wrap(self,module,point,original):
            if module not in POINTS or point not in POINTS[module]:return super().wrap(module,point,original)
            def binding_provider(point,owner):
                context=request_context.get()
                if (type(context) is not dict or context.get('closed') is not False
                        or context.get('pid')!=os.getpid() or not _hash(context.get('request'))
                        or not _hash(context.get('invocation'))):return None
                actual=context_provider()
                if not _context(actual):return None
                return SglangReuseAOptionsBinding(scope_sha256,context['request'],context['invocation'],
                    context.get('attempt'),sha256_hex(canonical_json(actual)),bootstrap_receipt_sha256)
            def exported(module,name):
                if module==IO and module not in getattr(self,'modules',{}):return None
                loaded=sys.modules.get(module)
                return vars(loaded).get(name) if type(loaded) is types.ModuleType else None
            return wrap_options_call(original,module=module,point=point,version=version,
                binding_provider=binding_provider,context_provider=context_provider,
                fingerprint=fingerprint,emit=self.emit,fields=fields,exported=exported)
    base.SOURCE_SHA=sources;base.POINTS=points;base.Observer=Observer
    return base
