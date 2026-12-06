"""Same private input-domain normalization object -> typed native DTO metadata.

No normalizer/tokenizer is invoked. Ordinary sampling events contain no token,
grammar, prompt or output contents. The separate TOKEN channel hashes only
existing built-in CPU integer sequences; raw tokens are never retained or
exported. Original return and exception identity stay unchanged on sink failure.
"""
import functools
import contextvars
import json
import math
import os
import threading
import time
import types
from pathlib import Path

from .sglang_reuse_a_input_path_sensor import (
    IO,TOKENIZER,CHAT,fingerprint as native_fingerprint,SglangReuseANativeMembershipCohort)
from .sglang_reuse_a_input_path_sensor import CATALOG_SHA256 as INPUT_CATALOG_SHA256
from .sglang_reuse_a_request_options_sensor import _snapshot,_read,SCALARS
from .sglang_reuse_a_sampling_binding import PARAMS,binding_source_release
from .sglang_reuse_a_sampling_worker import classify_sampling_scalar
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash


def _input_release(version):
    parent=Path(__file__).parent
    path=parent/'assets'/'sglang_reuse_a_input_sources.json'
    if not path.is_file():path=parent.parent/'sglang_input_path_sources.json'
    raw=path.read_bytes()
    if sha256_hex(raw)!=INPUT_CATALOG_SHA256:raise ValueError('SGLANG_SAMPLING_FRONTEND_INPUT_SOURCE_CHANGED')
    rows=[r for r in json.loads(raw)['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_SAMPLING_FRONTEND_INPUT_VERSION_UNSUPPORTED')
    return rows[0]


def sampling_scalar_snapshot(owner,fields,*,normalization_tokenizer_present=None):
    state=_snapshot(owner,'SamplingParams.normalize',fields,{})
    categories={}
    for name in SCALARS:
        found,value=_read(owner,name,fields,allow_slots=True)
        kind='absent' if not found else classify_sampling_scalar(value)
        categories[name]=kind
    from .sglang_reuse_a_sampling_auxiliary import auxiliary_snapshot
    return dict(snapshot=state,scalar_categories=categories,
        auxiliary_sampling=auxiliary_snapshot(owner,fields,normalization_tokenizer_present=normalization_tokenizer_present))


class SglangReuseASamplingFrontend:
    def __init__(self,version,*,membership,request_context,source_modules,fields,object_fingerprint,
                 context_provider,exported,emit,code_digest,source_receipt_sha256,max_events=256):
        if (type(membership) is not SglangReuseANativeMembershipCohort
                or not all(callable(f) for f in (fields,object_fingerprint,context_provider,exported,emit,code_digest))
                or not _hash(source_receipt_sha256) or type(request_context) is not contextvars.ContextVar
                or type(source_modules) is not dict or type(max_events) is not int or not 1<=max_events<=1024):
            raise ValueError('SGLANG_SAMPLING_FRONTEND_DEPENDENCY_INVALID')
        self.version=version;self.member=membership;self.request_context=request_context;self.modules=source_modules
        self.fields=fields;self.object_id=object_fingerprint;self.context=context_provider;self.exported=exported
        self.emit=emit;self.digest=code_digest;self.receipt=source_receipt_sha256
        self.param_pin=binding_source_release(version)['modules'][PARAMS]
        self.input=_input_release(version);self.maximum=max_events;self.count=0;self.lock=threading.Lock()
        self.normalization_tokenizers={}

    def _scalar_snapshot(self,owner,scope_sha):
        key=(scope_sha,self.object_id(owner))
        with self.lock:present=self.normalization_tokenizers.get(key)
        return sampling_scalar_snapshot(owner,self.fields,
            normalization_tokenizer_present=present)

    def _selected(self):
        request=self.request_context.get()
        if (type(request) is not dict or request.get('closed') is not False or request.get('pid')!=os.getpid()
                or any(not _hash(request.get(k)) for k in ('request','invocation','selection_scope_sha256'))):return None
        member=self.member.by_scope.get(request['selection_scope_sha256']);context=self.context()
        if (member is None or not _context(context) or context['pid']!=os.getpid()
                or sha256_hex(canonical_json(context))!=member.scope['context_sha256']
                or not member.scope['window_ns']['start_ns']<=time.monotonic_ns()<=member.scope['window_ns']['end_ns']):return None
        return request,member,context

    def _write(self,event,payload):
        with self.lock:
            if self.count>=self.maximum:return
            self.count+=1
        try:self.emit(event,payload)
        except BaseException:pass

    def wrap_params(self,point,original):
        if (point not in {'SamplingParams.normalize','SamplingParams.verify'}
                or type(original) is not types.FunctionType):
            raise ValueError('SGLANG_SAMPLING_FRONTEND_POINT_INVALID')
        digest=self.digest(original.__code__)
        @functools.wraps(original)
        def observed(*args,**kwargs):
            selected=None;metadata=None;owner=None
            try:
                owner=args[0] if args else kwargs.get('self');selected=self._selected()
                info=self.modules.get(PARAMS)
                if (selected is not None and type(owner) is self.exported(PARAMS,'SamplingParams')
                        and type(info) is dict and info.get('source_sha256')==self.param_pin['sha256']
                        and _hash(info.get('code_sha256')) and _hash(digest)):
                    request,member,context=selected
                    metadata=dict(schema='guard-sglang-sampling-frontend-call/1',version=self.version,point=point,
                        module=PARAMS,source_sha256=self.param_pin['sha256'],code_sha256=digest,
                        source_receipt_sha256=self.receipt,scope_sha256=member.scope_sha256,context=context,
                        asgi_request_hmac_sha256=request['request'],asgi_invocation_hmac_sha256=request['invocation'],
                        operation_sha256=sha256_hex(os.urandom(32)),owner_object_hmac_sha256=self.object_id(owner),
                        producer_authenticated=False,token_values_observed=False,whole_scope_complete=False)
                    self._write('PARAMS',{**metadata,'phase':'CALL','monotonic_ns':time.monotonic_ns(),
                        'asgi_context_active':True,'state':self._scalar_snapshot(owner,metadata['scope_sha256'])})
            except BaseException:metadata=None
            try:result=original(*args,**kwargs)
            except BaseException as error:
                if metadata is not None:
                    try:self._write('PARAMS',{**metadata,'phase':'RAISE','monotonic_ns':time.monotonic_ns(),
                        'asgi_context_active':selected[0].get('closed') is False,'state':self._scalar_snapshot(owner,metadata['scope_sha256'])})
                    except BaseException:pass
                    try:
                        from .sglang_reuse_a_sampling_error_site import value_error_site
                        self._write('PARAMS_ERROR',{**metadata,'schema':'guard-sglang-sampling-frontend-error/1',
                            'monotonic_ns':time.monotonic_ns(),'asgi_context_active':selected[0].get('closed') is False,
                            'error_site':value_error_site(error,original.__code__)})
                    except BaseException:pass
                raise
            if metadata is not None:
                if point=='SamplingParams.normalize':
                    try:
                        key=(metadata['scope_sha256'],metadata['owner_object_hmac_sha256'])
                        if len(args)>1 or 'tokenizer' in kwargs:
                            present=(args[1] if len(args)>1 else kwargs['tokenizer']) is not None
                            with self.lock:
                                if key in self.normalization_tokenizers or len(self.normalization_tokenizers)<self.maximum:
                                    self.normalization_tokenizers[key]=present
                    except BaseException:pass
                try:self._write('PARAMS',{**metadata,'phase':'RETURN','monotonic_ns':time.monotonic_ns(),
                    'asgi_context_active':selected[0].get('closed') is False,'state':self._scalar_snapshot(owner,metadata['scope_sha256'])})
                except BaseException:pass
            return result
        return observed

    def request_count_call(self,obj):
        """Metadata of the actual GenerateReqInput about to enter the original."""
        try:
            selected=self._selected();info=self.modules.get(IO)
            if (selected is None or type(obj) is not self.exported(IO,'GenerateReqInput')
                    or type(info) is not dict or info.get('source_sha256')!=self.input['sources'][IO.replace('.','/')+'.py']['sha256']
                    or not _hash(info.get('code_sha256'))):return None
            from .sglang_reuse_a_sampling_auxiliary import request_count_snapshot
            request,member,_=selected
            return dict(request_object_hmac_sha256=self.object_id(obj),
                scope_sha256=member.scope_sha256,asgi_request_hmac_sha256=request['request'],
                asgi_invocation_hmac_sha256=request['invocation'],
                source_module=IO,source_sha256=info['source_sha256'],
                observed_monotonic_ns=time.monotonic_ns(),snapshot=request_count_snapshot(obj,self.fields))
        except BaseException:return None

    def dto_return(self,result,original,*,request_count=None):
        """After actual parent _create_tokenized_object RETURN, before native SEND."""
        try:
            selected=self._selected()
            if selected is None:return
            if not any(type(result) is self.exported(IO,name) for name in
                    ('TokenizedGenerateReqInput','TokenizedEmbeddingReqInput')):return
            found,rid=_read(result,'rid',self.fields,allow_slots=True)
            present,params=_read(result,'sampling_params',self.fields,allow_slots=True)
            if (not found or type(rid) is not str or not 0<len(rid)<=512 or not present
                    or type(params) is not self.exported(PARAMS,'SamplingParams')):return
            request,member,context=selected
            payload=dict(schema='guard-sglang-sampling-dto-return/1',version=self.version,
                point='TokenizerManager._create_tokenized_object',module=TOKENIZER,
                source_sha256=self.input['sources'][TOKENIZER.replace('.','/')+'.py']['sha256'],
                code_sha256=self.digest(original.__code__),source_receipt_sha256=self.receipt,
                scope_sha256=member.scope_sha256,context=context,monotonic_ns=time.monotonic_ns(),
                asgi_request_hmac_sha256=request['request'],asgi_invocation_hmac_sha256=request['invocation'],
                native_request_hmac_sha256=native_fingerprint(member.key,'native-request',rid),
                dto_object_hmac_sha256=self.object_id(result),params_object_hmac_sha256=self.object_id(params),
                state=self._scalar_snapshot(params,member.scope_sha256),membership_published=False,
                producer_authenticated=False,token_values_observed=False,whole_scope_complete=False)
            if request_count is not None:payload['request_count']=request_count
            self._write('DTO',payload)
            found,ids=_read(result,'input_ids',self.fields,allow_slots=True)
            if found:self._input_tokens(ids,selected,point='TokenizerManager._create_tokenized_object',
                module=TOKENIZER,original=original,native=native_fingerprint(member.key,'native-request',rid))
        except BaseException:pass

    def _input_tokens(self,value,selected,*,point,module,original,native=None,operation=None):
        from .sglang_reuse_a_token_witness import token_sequence_witness
        try:
            request,member,context=selected
            if request.get('closed') is not False:return
            witness=token_sequence_witness(value,key=member.key)
            if witness is None:return
            self._write('TOKEN',dict(schema='guard-sglang-owned-token-sequence-event/1',version=self.version,
                point=point,module=module,source_sha256=self.input['sources'][module.replace('.','/')+'.py']['sha256'],
                code_sha256=self.digest(original.__code__),source_receipt_sha256=self.receipt,
                scope_sha256=member.scope_sha256,context=context,monotonic_ns=time.monotonic_ns(),
                asgi_request_hmac_sha256=request['request'],asgi_invocation_hmac_sha256=request['invocation'],
                operation_sha256=operation or sha256_hex(os.urandom(32)),native_request_hmac_sha256=native,
                tokens=witness,producer_authenticated=False,whole_scope_complete=False,
                worker_consumption_verified=False,token_values_retained=False))
        except BaseException:pass

    def wrap_renderer(self,original):
        """Same input salt/context; no extra renderer/tokenizer invocation."""
        if type(original) is not types.FunctionType:
            raise ValueError('SGLANG_RENDERER_FRONTEND_POINT_INVALID')
        pin=self.input['sources'][CHAT.replace('.','/')+'.py'];digest=self.digest(original.__code__)
        point='OpenAIServingChat._render_and_encode_chat_template'
        @functools.wraps(original)
        def observed(*args,**kwargs):
            metadata=None;selected=None;owner=None
            try:
                selected=self._selected();owner=args[0] if args else kwargs.get('self');info=self.modules.get(CHAT)
                if (selected is not None and selected[1].scope['path']=='/v1/chat/completions'
                        and type(owner) is self.exported(CHAT,'OpenAIServingChat')
                        and type(info) is dict and info.get('source_sha256')==pin['sha256']
                        and _hash(info.get('code_sha256')) and _hash(digest)):
                    request,member,context=selected
                    metadata=dict(schema='guard-sglang-renderer-frontend-call/1',version=self.version,point=point,module=CHAT,
                        source_sha256=pin['sha256'],code_sha256=digest,source_receipt_sha256=self.receipt,
                        scope_sha256=member.scope_sha256,context=context,
                        asgi_request_hmac_sha256=request['request'],asgi_invocation_hmac_sha256=request['invocation'],
                        operation_sha256=sha256_hex(os.urandom(32)),owner_object_hmac_sha256=self.object_id(owner),
                        producer_authenticated=False,token_values_observed=False,whole_scope_complete=False)
                    self._write('RENDER',{**metadata,'phase':'CALL','monotonic_ns':time.monotonic_ns(),
                        'asgi_context_active':True,'state':_snapshot(owner,point,self.fields,kwargs),'render_result':None})
            except BaseException:metadata=None
            try:result=original(*args,**kwargs)
            except BaseException:
                if metadata is not None:
                    try:self._write('RENDER',{**metadata,'phase':'RAISE','monotonic_ns':time.monotonic_ns(),
                        'asgi_context_active':selected[0].get('closed') is False,
                        'state':_snapshot(owner,point,self.fields,kwargs),'render_result':None})
                    except BaseException:pass
                raise
            if metadata is not None:
                try:
                    value=(dict(kind='list',length=len(result[0]),object_hmac_sha256=self.object_id(result[0]))
                        if type(result) is tuple and len(result)==2 and type(result[0]) is list else None)
                    self._write('RENDER',{**metadata,'phase':'RETURN','monotonic_ns':time.monotonic_ns(),
                        'asgi_context_active':selected[0].get('closed') is False,
                        'state':_snapshot(owner,point,self.fields,kwargs),'render_result':value})
                    if value is not None:self._input_tokens(result[0],selected,point=point,module=CHAT,
                        original=original,operation=metadata['operation_sha256'])
                except BaseException:pass
            return result
        return observed
