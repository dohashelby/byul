"""One source-issued exact Gateway ID selects observation, never authorization.

There is no general-ID regex selector, JSON permit loader, prefix fallback,
request replay, network client, policy mutation or body inspection.
"""
import contextvars
from dataclasses import dataclass
import hashlib
import json
import os
import threading
import time
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import SglangReuseASendBinding,wrap_send,_hash,canonical_json,sha256_hex


@dataclass(frozen=True)
class SglangReuseAExactPermit:
    scope_sha256: str
    header_sha256: str
    registration_sha256: str
    context_sha256: str
    gateway_source_sha256: str
    verification_receipt_sha256: str
    attempt_hmac_sha256: str | None


class ExactInvocationRegistry:
    """Finite source-current registration; Main issues the actual live permit.

    Permit issuance requires the real strict Gateway upstream ID original,
    before forwarding its one approved request to this exact owned target.
    A response received after dispatch cannot retroactively arm observation.
    """
    def __init__(self,scope,*,fingerprint,context_provider):
        keys={'schema','version','plan_ref','policy_ref','environment_ref','attempt_id',
            'target_sha256','binding_sha256','source_manifest_sha256','gateway_source_sha256',
            'identity_session_sha256','context_sha256','path','window_ns','max_selections'}
        if (type(scope) is not dict or set(scope)!=keys
                or scope['schema']!='guard-sglang-exact-asgi-selection-scope/1'
                or type(scope['version']) is not str or scope['version'] not in {'0.5.22','0.5.23'}
                or type(scope['attempt_id']) is not str or not 0<len(scope['attempt_id'])<=128
                or any(not _hash(scope[k]) for k in ('target_sha256','binding_sha256','source_manifest_sha256',
                    'gateway_source_sha256','identity_session_sha256','context_sha256'))
                or scope['path'] not in ('/v1/chat/completions','/v1/completions')
                or type(scope['max_selections']) is not int or scope['max_selections']!=1
                or type(scope['window_ns']) is not dict or set(scope['window_ns'])!={'start_ns','end_ns'}
                or any(not _integer(v) for v in scope['window_ns'].values())
                or scope['window_ns']['start_ns']>scope['window_ns']['end_ns']
                or not callable(fingerprint) or not callable(context_provider)):
            raise ValueError('SGLANG_EXACT_ASGI_SCOPE_INVALID')
        for key,kind in (('plan_ref','PLAN'),('policy_ref','POL'),('environment_ref','ENV')):
            ref=scope[key]
            if (type(ref) is not dict or set(ref)!={'kind','id','revision','sha256'} or ref['kind']!=kind
                    or type(ref['id']) is not str or not 0<len(ref['id'])<=128
                    or type(ref['revision']) is not int or not 1<=ref['revision']<2**63
                    or not _hash(ref['sha256'])):
                raise ValueError('SGLANG_EXACT_ASGI_REFERENCE_INVALID')
        self.scope=json.loads(canonical_json(scope))
        self.scope_sha256=sha256_hex(canonical_json(self.scope));self.fingerprint=fingerprint
        self.context_provider=context_provider;self.pid=os.getpid();self.lock=threading.Lock()
        self.permit=None;self.ever_registered=False;self.consumed=False
        self.request_context=contextvars.ContextVar('sglang_owned_exact_invocation',default=None)

    def _current(self):
        try:context=self.context_provider();stamp=time.monotonic_ns()
        except Exception:return False
        return (sha256_hex(canonical_json(self.scope))==self.scope_sha256 and os.getpid()==self.pid and _context(context) and context['pid']==self.pid
            and sha256_hex(canonical_json(context))==self.scope['context_sha256']
            and self.scope['window_ns']['start_ns']<=stamp<=self.scope['window_ns']['end_ns'])

    def register_exact(self,permit):
        if (type(permit) is not SglangReuseAExactPermit
                or permit.scope_sha256!=self.scope_sha256
                or any(not _hash(getattr(permit,k)) for k in ('header_sha256','registration_sha256',
                    'context_sha256','gateway_source_sha256','verification_receipt_sha256'))
                or permit.context_sha256!=self.scope['context_sha256']
                or permit.gateway_source_sha256!=self.scope['gateway_source_sha256']
                or permit.attempt_hmac_sha256 is not None and not _hash(permit.attempt_hmac_sha256)
                or not self._current()):
            raise ValueError('SGLANG_EXACT_ASGI_PERMIT_UNVERIFIED')
        with self.lock:
            if self.ever_registered:raise ValueError('SGLANG_EXACT_ASGI_ALREADY_REGISTERED')
            self.permit=permit;self.ever_registered=True

    def registration_receipt(self):
        """Content-free registration metadata, never a live permit loader."""
        with self.lock:
            permit=self.permit
            if permit is None:return None
            return {'schema':'guard-sglang-exact-asgi-registration/1',
                'scope_sha256':self.scope_sha256,'header_sha256':permit.header_sha256,
                'registration_sha256':permit.registration_sha256,
                'context_sha256':permit.context_sha256,'gateway_source_sha256':permit.gateway_source_sha256,
                'verification_receipt_sha256':permit.verification_receipt_sha256,
                'attempt_hmac_sha256':permit.attempt_hmac_sha256,'consumed':self.consumed,
                'request_authorization_verified':False,'producer_authenticated':False,'whole_scope_complete':False}

    def admit(self,scope):
        # Ordinary traffic still runs unchanged. Unselected IDs are neither
        # fingerprinted nor emitted. No fallback to an owned prefix exists.
        try:
            if (type(scope) is not dict or scope.get('type')!='http' or scope.get('method')!='POST'
                    or scope.get('path')!=self.scope['path'] or not self._current()):return None
            headers=scope.get('headers')
            if type(headers) not in (list,tuple) or len(headers)>128:return None
            values=[row[1] for row in headers if type(row) in (list,tuple) and len(row)==2
                and type(row[0]) is bytes and row[0].lower()==b'x-request-id']
            if len(values)!=1 or type(values[0]) is not bytes or len(values[0])!=32:return None
            header=values[0]
            with self.lock:
                permit=self.permit
                if (permit is None or self.consumed or hashlib.sha256(header).hexdigest()!=permit.header_sha256):return None
                request=self.fingerprint('asgi-header',header)
                invocation=self.fingerprint('asgi-invocation',os.urandom(32))
                if not _hash(request) or not _hash(invocation):return None
                self.consumed=True
            context={'pid':self.pid,'scope_id':id(scope),'closed':False,
                'request':request,'invocation':invocation}
            if permit.attempt_hmac_sha256 is not None:context['attempt']=permit.attempt_hmac_sha256
            return context
        except Exception:return None


class OwnedInvocationMiddleware:
    """Real ASGI callback path, armed only by one current exact source permit.

    SGLang flow/assignment hooks must explicitly receive registry.request_context
    during their private configure step; no module global is replaced here.
    """
    def __init__(self,app,*,registry,emit,observe_send_wait=False):
        from .sglang_reuse_a_case_cohort import CaseInvocationRegistry
        if (type(registry) not in (ExactInvocationRegistry,CaseInvocationRegistry) or not callable(app) or not callable(emit)
                or type(observe_send_wait) is not bool):
            raise ValueError('SGLANG_EXACT_ASGI_MIDDLEWARE_INVALID')
        self.app=app;self.registry=registry;self.emit=emit;self.observe_send_wait=observe_send_wait

    async def __call__(self,scope,receive,send):
        context=self.registry.admit(scope)
        if context is None:return await self.app(scope,receive,send)
        token=self.registry.request_context.set(context)
        def emit(phase,more_body=None,http_status=None):
            try:
                self.emit('SG_IDENTITY_ASGI',{'phase':phase,
                    'asgi_request_hmac_sha256':context['request'],
                    'asgi_invocation_hmac_sha256':context['invocation'],
                    'more_body':more_body,'output_delivery_verified':False,
                    **({'asgi_attempt_hmac_sha256':context['attempt']} if phase=='APP_ENTER' and 'attempt' in context else {}),
                    **({'selection_scope_sha256':context['selection_scope_sha256']}
                       if phase=='APP_ENTER' and 'selection_scope_sha256' in context else {}),
                    **({'http_status':http_status} if phase=='RESPONSE_START_SEND_RETURN' else {})})
            except Exception:pass
        observed_send=send
        try:
            if self.observe_send_wait:
                selected_scope=(self.registry.selected_scope(context)
                                if 'selection_scope_sha256' in context else self.registry.scope)
                binding=SglangReuseASendBinding(context.get('selection_scope_sha256',self.registry.scope_sha256),context['request'],
                    context['invocation'],context.get('attempt'),selected_scope['context_sha256'])
                observed_send=wrap_send(send,binding=binding,fingerprint=self.registry.fingerprint,
                    emit=self.emit,context_provider=self.registry.context_provider,
                    app_closed=lambda:context['closed'],window_ns=selected_scope['window_ns'])
        except Exception:
            try:self.emit('SG_ASGI_SEND_WAIT_GAP',{'schema':'guard-sglang-asgi-send-wait-gap/1',
                'scope_sha256':self.registry.scope_sha256,
                'asgi_invocation_hmac_sha256':context['invocation'],
                'code':'send_wait_source_input_unavailable','producer_authenticated':False,'whole_scope_complete':False})
            except Exception:pass
        async def received():
            message=await receive()
            if type(message) is dict and message.get('type')=='http.disconnect':emit('DISCONNECT_RECEIVED')
            return message
        async def sent(message):
            result=await observed_send(message)
            if not context['closed'] and type(message) is dict:
                if message.get('type')=='http.response.body':
                    more=message.get('more_body',False);emit('BODY_SEND_RETURN',more if type(more) is bool else None)
                elif message.get('type')=='http.response.start':
                    status=message.get('status')
                    if type(status) is int and 100<=status<=599:emit('RESPONSE_START_SEND_RETURN',http_status=status)
            return result
        returned=False
        try:
            emit('APP_ENTER');result=await self.app(scope,received,sent);returned=True;return result
        finally:
            emit('APP_RETURN' if returned else 'APP_RAISE');context['closed']=True
            self.registry.request_context.reset(token)
