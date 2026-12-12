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


def input_validation_snapshot(owner,obj,input_ids,fields):
    """Existing plain metadata only; no properties, token values or defaults."""
    def scalar(found,value,kind):
        if not found:return dict(kind='missing',value=None)
        if value is None:return dict(kind='none',value=None)
        if type(value) is kind and (kind is bool or 0<=value<2**31):return dict(kind='bool' if kind is bool else 'int',value=value)
        return dict(kind='unobserved',value=None)
    limits={}
    for name in ('context_len','num_reserved_tokens','allow_auto_truncate','validate_total_tokens'):
        found,value=_read(owner,name,fields)
        limits[name]=scalar(found,value,bool if name in {'allow_auto_truncate','validate_total_tokens'} else int)
    found,params=_read(obj,'sampling_params',fields,allow_slots=True)
    has_new=found and type(params) is dict and 'max_new_tokens' in params
    count=len(input_ids) if type(input_ids) is list else None
    return dict(schema='guard-sglang-input-validation-snapshot/1',limits=limits,
        input=dict(kind='list' if type(input_ids) is list else 'none' if input_ids is None else 'unobserved',
            tokens=count if type(count) is int and count<2**31 else None),
        max_new_tokens=scalar(has_new,params['max_new_tokens'] if has_new else None,int))


def valid_input_validation_snapshot(value):
    if (type(value) is not dict or set(value)!={'schema','limits','input','max_new_tokens'}
            or value['schema']!='guard-sglang-input-validation-snapshot/1'
            or type(value['limits']) is not dict or set(value['limits'])!={'context_len','num_reserved_tokens',
                'allow_auto_truncate','validate_total_tokens'}):return False
    def valid(v,kind):
        if type(v) is not dict or set(v)!={'kind','value'} or type(v['kind']) is not str:return False
        if v['kind'] in {'missing','none','unobserved'}:return v['value'] is None
        return v['kind']==('bool' if kind is bool else 'int') and type(v['value']) is kind and (kind is bool or 0<=v['value']<2**31)
    for name,v in value['limits'].items():
        if not valid(v,bool if name in {'allow_auto_truncate','validate_total_tokens'} else int):return False
    inp=value['input']
    return (type(inp) is dict and set(inp)=={'kind','tokens'} and type(inp['kind']) is str and inp['kind'] in {'list','none','unobserved'}
        and (type(inp['tokens']) is int and 0<=inp['tokens']<2**31 if inp['kind']=='list' else inp['tokens'] is None)
        and valid(value['max_new_tokens'],int))


def review_input_validation_events(events,*,version,scopes):
    """Closed metadata pairs only; settings/RETURN do not prove enforcement."""
    from .sglang_reuse_a_sampling_error_site import valid_error_site
    if (type(events) is not list or len(events)>256 or type(scopes) is not dict or not scopes
            or any(type(s) is not dict or not _hash(s.get('context_sha256')) for s in scopes.values())):
        raise ValueError('SGLANG_INPUT_VALIDATION_EVENT_SET_INVALID')
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()}
    pin=_input_release(version)['sources'][TOKENIZER.replace('.','/')+'.py'];opened={};pairs=[]
    fields={'schema','version','point','module','source_sha256','code_sha256','source_receipt_sha256','scope_sha256',
        'context','operation_sha256','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256','native_request_hmac_sha256',
        'owner_object_hmac_sha256','request_object_hmac_sha256','producer_authenticated','token_values_observed',
        'whole_scope_complete','phase','monotonic_ns','asgi_context_active','state','error_site'}
    digests={k for k in fields if k.endswith('_sha256')}
    for row in events:
        if (type(row) is not dict or set(row)!=fields or row['schema']!='guard-sglang-input-validation-call/1'
                or row['version']!=version or row['point']!='TokenizerManager._validate_one_request' or row['module']!=TOKENIZER
                or row['source_sha256']!=pin['sha256'] or any(not _hash(row[k]) for k in digests)
                or not _context(row['context']) or row['scope_sha256'] not in selected
                or row['context'] is None or sha256_hex(canonical_json(row['context']))!=selected[row['scope_sha256']]['context_sha256']
                or type(row['monotonic_ns']) is not int
                or not selected[row['scope_sha256']]['window_ns']['start_ns']<=row['monotonic_ns']<=selected[row['scope_sha256']]['window_ns']['end_ns']
                or type(row['asgi_context_active']) is not bool or type(row['phase']) is not str or row['phase'] not in {'CALL','RETURN','RAISE'}
                or any(row[k] is not False for k in ('producer_authenticated','token_values_observed','whole_scope_complete'))
                or not valid_input_validation_snapshot(row['state'])
                or (not (type(row['error_site']) is dict and type(row['error_site'].get('kind')) is str
                    and valid_error_site(row['error_site'])) if row['phase']=='RAISE' else row['error_site'] is not None)):
            raise ValueError('SGLANG_INPUT_VALIDATION_EVENT_INVALID')
        operation=row['operation_sha256']
        if row['phase']=='CALL':
            if operation in opened or not row['asgi_context_active']:raise ValueError('SGLANG_INPUT_VALIDATION_OPERATION_INVALID')
            opened[operation]=[row,None]
        else:
            prior=opened.get(operation)
            changes={'phase','monotonic_ns','asgi_context_active','state','error_site'}
            if (prior is None or prior[1] is not None or row['monotonic_ns']<prior[0]['monotonic_ns']
                    or any(row[k]!=prior[0][k] for k in fields-changes)):
                raise ValueError('SGLANG_INPUT_VALIDATION_RETURN_INVALID')
            prior[1]=row;before=prior[0];limits=before['state']['limits']
            observed=(limits['context_len']['kind']=='int' and limits['context_len']['value']>0
                and limits['num_reserved_tokens']['kind']=='int'
                and all(limits[k]['kind']=='bool' for k in ('allow_auto_truncate','validate_total_tokens')))
            pairs.append(dict(call=before,returned=row,owner_settings_observed=observed,
                settings_unchanged=limits==row['state']['limits'],asgi_active_through_call=row['asgi_context_active'],
                original_value_error_raise_observed=row['phase']=='RAISE' and row['error_site']['original_raise_instruction_observed'],
                settings_read_by_validation_body_verified=False,
                actual_limit_enforcement_verified=False,token_values_verified=False,worker_consumption_verified=False))
    return dict(schema='guard-sglang-input-validation-review/1',pairs=pairs,
        incomplete_calls=sum(p[1] is None for p in opened.values()),event_bound_reached=len(events)>=256,
        producer_authenticated=False,current_target_and_source_qualified=False,whole_scope_complete=False)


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

    def wrap_input_validation(self,wrapped,original):
        """Enclose the existing input wrapper, without replacing its source body.

        The interval encloses SG_INPUT_CALL; it is not a new Python body/device
        completion event. Exceptions and return identity remain untouched.
        """
        if (type(original) is not types.FunctionType or not callable(wrapped)
                or original.__code__.co_qualname!='TokenizerManager._validate_one_request'):
            raise ValueError('SGLANG_INPUT_VALIDATION_SOURCE_POINT_INVALID')
        pin=self.input['sources'][TOKENIZER.replace('.','/')+'.py'];digest=self.digest(original.__code__)
        @functools.wraps(wrapped)
        def observed(*args,**kwargs):
            metadata=None;selected=None;owner=obj=ids=None
            try:
                selected=self._selected();owner=args[0] if args else kwargs.get('self')
                obj=args[1] if len(args)>1 else kwargs.get('obj');ids=args[2] if len(args)>2 else kwargs.get('input_ids')
                info=self.modules.get(TOKENIZER)
                if (selected is not None and type(owner) is self.exported(TOKENIZER,'TokenizerManager')
                        and any(type(obj) is self.exported(IO,name) for name in ('GenerateReqInput','EmbeddingReqInput'))
                        and type(info) is dict and info.get('source_sha256')==pin['sha256'] and _hash(info.get('code_sha256'))):
                    found,rid=_read(obj,'rid',self.fields,allow_slots=True)
                    if found and type(rid) is str and 0<len(rid)<=512:
                        request,member,context=selected
                        metadata=dict(schema='guard-sglang-input-validation-call/1',version=self.version,
                            point='TokenizerManager._validate_one_request',module=TOKENIZER,
                            source_sha256=pin['sha256'],code_sha256=digest,source_receipt_sha256=self.receipt,
                            scope_sha256=member.scope_sha256,context=context,operation_sha256=sha256_hex(os.urandom(32)),
                            asgi_request_hmac_sha256=request['request'],asgi_invocation_hmac_sha256=request['invocation'],
                            native_request_hmac_sha256=native_fingerprint(member.key,'native-request',rid),
                            owner_object_hmac_sha256=self.object_id(owner),request_object_hmac_sha256=self.object_id(obj),
                            producer_authenticated=False,token_values_observed=False,whole_scope_complete=False)
                        self._write('INPUT_VALIDATE',{**metadata,'phase':'CALL','monotonic_ns':time.monotonic_ns(),
                            'asgi_context_active':True,'state':input_validation_snapshot(owner,obj,ids,self.fields),'error_site':None})
            except BaseException:metadata=None
            try:result=wrapped(*args,**kwargs)
            except BaseException as error:
                if metadata is not None:
                    try:
                        from .sglang_reuse_a_sampling_error_site import value_error_site
                        self._write('INPUT_VALIDATE',{**metadata,'phase':'RAISE','monotonic_ns':time.monotonic_ns(),
                            'asgi_context_active':selected[0].get('closed') is False,
                            'state':input_validation_snapshot(owner,obj,ids,self.fields),
                            'error_site':value_error_site(error,original.__code__)})
                    except BaseException:pass
                raise
            if metadata is not None:
                try:self._write('INPUT_VALIDATE',{**metadata,'phase':'RETURN','monotonic_ns':time.monotonic_ns(),
                    'asgi_context_active':selected[0].get('closed') is False,
                    'state':input_validation_snapshot(owner,obj,ids,self.fields),'error_site':None})
                except BaseException:pass
            return result
        return observed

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
