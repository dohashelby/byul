"""Opt-in finite own-case attribution before the original Gateway relay.

The signature authorizes observation only. Original auth, policy, input reading,
records, relay, return and exceptions remain upstream operations. No listener,
network call, ID-pattern selector or body record is introduced.
"""
import base64
import contextvars
import hashlib
import hmac
import json
import os
import threading

from .sglang_reuse_a_case_cohort import _cases
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

HEADER='X-Byul-Guard-Case'
DOMAIN=b'guard-sglang-owned-gateway-case/1\0'
SCHEMA='guard-sglang-owned-gateway-case/1'
FLOW_SHA256='40e58fe32db6065f0b59e5a8c8f35068f17d895f5aa0ae1d954b29375c9ed483'


_CHECKOUT_BASES = (
    ('request_validation', 'RequestValidation', 'd7dd0847795bd0150831ef78033780ffb96c214adbffd31df0757f488a0e6904'),
    ('request_delivery', 'RequestDelivery', '0b7e83fa43e2c3cfd59dc981f3d75ff2427dba13c813861bcd6e3d101ee6791f'),
)


def _check_flow_code(original, module, owner, raw):
    """Match loaded methods against the pinned source, including inherited dispatch."""
    import sys, types
    compiled = compile(raw, vars(module)['__file__'], 'exec', dont_inherit=True, optimize=sys.flags.optimize)
    bodies = [code for code in compiled.co_consts
              if type(code) is types.CodeType and code.co_name == owner.__name__]
    if len(bodies) != 1:
        raise ValueError('SGLANG_GATEWAY_CASE_FLOW_CODE_INVALID')
    for code in bodies[0].co_consts:
        if type(code) is not types.CodeType or code.co_qualname != owner.__name__ + '.' + code.co_name:
            continue
        name = code.co_name
        actual = vars(owner).get(name)
        if (name in vars(original) or (owner is not type(original) and name in vars(type(original)))):
            raise ValueError('SGLANG_GATEWAY_CASE_FLOW_CODE_INVALID')
        if type(actual) in (staticmethod, classmethod):
            actual = actual.__func__
        if (type(actual) is not types.FunctionType or actual.__globals__ is not vars(module)
                or actual.__code__ != code):
            raise ValueError('SGLANG_GATEWAY_CASE_FLOW_CODE_INVALID')


def signed_gateway_case_header(request,*,encoded_body,scope,key):
    """Main's trusted own-input sender signs its exact bytes before one send.

    Only an existing private prepared request is accepted. Whitespace may differ
    from canonical JSON; decoded semantic bytes must match the prepared body.
    Nothing here authenticates a Gateway actor or registers an upstream ID.
    """
    from guard.runtime.bounded import strict_json
    from .sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
    if (type(request) is not SglangReuseAPrivateFieldRequest
            or type(key) is not bytes or len(key)!=32
            or type(encoded_body) is not bytes or not 0<len(encoded_body)<=1024**2):
        raise ValueError('SGLANG_GATEWAY_CASE_INPUT_INVALID')
    selected=_cases({request.case_id:scope})[request.case_id]
    if (request.method!='POST' or request.path!=selected['path'] or not _hash(request.case_binding_sha256)
            or request.body_sha256!=sha256_hex(canonical_json(request.body))):
        raise ValueError('SGLANG_GATEWAY_CASE_INPUT_INVALID')
    try:body_sha=sha256_hex(canonical_json(strict_json(encoded_body,limit=1024**2)))
    except Exception:raise ValueError('SGLANG_GATEWAY_CASE_BODY_INVALID') from None
    if body_sha!=request.body_sha256:raise ValueError('SGLANG_GATEWAY_CASE_BODY_INVALID')
    value=dict(schema=SCHEMA,case_id=request.case_id,scope_sha256=sha256_hex(canonical_json(selected)),
        path=request.path,case_binding_sha256=request.case_binding_sha256,canonical_body_sha256=body_sha,
        encoded_body_sha256=sha256_hex(encoded_body),encoded_body_bytes=len(encoded_body),nonce=os.urandom(16).hex())
    raw=canonical_json(dict(value=value,hmac_sha256=hmac.new(key,DOMAIN+canonical_json(value),hashlib.sha256).hexdigest()))
    return base64.urlsafe_b64encode(raw).decode('ascii')


class SglangOwnedGatewayCaseBinding:
    """Per-instance, per-process, one-use selection, isolated with ContextVar.

    Main chooses finite actual case scopes. Missing/invalid/nonowned metadata
    never consumes the sequential fallback: signed mode has no such fallback.
    A consumed own case is never rearmed after incomplete body/record/ACK.
    """
    def __init__(self,scopes,*,key,case_stream_modes=None,gateway_image=None,version=None):
        self.scopes=_cases(scopes)
        if type(key) is not bytes or len(key)!=32:raise ValueError('SGLANG_GATEWAY_CASE_KEY_INVALID')
        if gateway_image is not None:
            from .sglang_reuse_a_gateway_image_sources import gateway_flow_source_sha256
            from .sglang_reuse_a_gateway_permits import _checked_source_file
            gateway_flow_source_sha256(gateway_image=gateway_image,version=version,read=_checked_source_file)
            if any(scope['version']!=version for scope in self.scopes.values()):
                raise ValueError('SGLANG_GATEWAY_CASE_IMAGE_SCOPE_UNMATCHED')
        elif version is not None and (type(version) is not str or version not in {'0.5.22','0.5.23'}
                or any(scope['version']!=version for scope in self.scopes.values())):
            raise ValueError('SGLANG_GATEWAY_CASE_IMAGE_SCOPE_UNMATCHED')
        self.gateway_image=gateway_image;self.version=version
        if case_stream_modes is None:case_stream_modes={name:False for name in self.scopes}
        if (type(case_stream_modes) is not dict or set(case_stream_modes)!=set(self.scopes)
                or any(type(v) is not bool for v in case_stream_modes.values())):
            raise ValueError('SGLANG_GATEWAY_CASE_STREAM_MODES_INVALID')
        # This is a finite observation scope, never a policy/route/ID rule.
        # The caller's mutable map cannot widen an installed selection later.
        from types import MappingProxyType
        self.stream_modes=MappingProxyType(dict(case_stream_modes))
        self.key=key;self.pid=os.getpid();self.lock=threading.Lock();self.used=set()
        self.current=contextvars.ContextVar('sglang_owned_gateway_case_binding',default=None)
        self.response_observer=None;self.response_observer_failures=0

    def bind_response_observer(self,observer):
        with self.lock:
            if os.getpid()!=self.pid or self.used or self.response_observer is not None or not callable(observer):
                raise ValueError('SGLANG_GATEWAY_RESPONSE_OBSERVER_BIND_INVALID')
            self.response_observer=observer

    def _begin(self,header,route,request_id):
        if (os.getpid()!=self.pid or type(header) is not str or not 0<len(header)<=4096
                or type(request_id) is not str or len(request_id)!=32
                or any(c not in '0123456789abcdef' for c in request_id)):return None
        try:
            encoded=header.encode('ascii');raw=base64.b64decode(encoded,altchars=b'-_',validate=True)
            if base64.urlsafe_b64encode(raw)!=encoded:return None
            if len(raw)>3072:return None
            obj=json.loads(raw)
            if type(obj) is not dict or set(obj)!={'value','hmac_sha256'} or canonical_json(obj)!=raw:return None
            value=obj['value'];signature=obj['hmac_sha256']
            keys={'schema','case_id','scope_sha256','path','case_binding_sha256','canonical_body_sha256',
                'encoded_body_sha256','encoded_body_bytes','nonce'}
            if (type(value) is not dict or set(value)!=keys or not _hash(signature)
                    or not hmac.compare_digest(signature,hmac.new(self.key,DOMAIN+canonical_json(value),hashlib.sha256).hexdigest())):return None
            name=value['case_id'];scope=self.scopes.get(name) if type(name) is str else None
            if (scope is None or value['schema']!=SCHEMA or value['path']!=route or scope['path']!=route
                    or value['scope_sha256']!=sha256_hex(canonical_json(scope))
                    or any(not _hash(value[k]) for k in ('case_binding_sha256','canonical_body_sha256','encoded_body_sha256'))
                    or type(value['encoded_body_bytes']) is not int or not 0<value['encoded_body_bytes']<=1024**2
                    or type(value['nonce']) is not str or len(value['nonce'])!=32
                    or any(c not in '0123456789abcdef' for c in value['nonce'])):return None
            with self.lock:
                if name in self.used:return None
                self.used.add(name)
            return dict(value=value,request_id=request_id,body_reads=0,body_matched=False,claimed=False)
        except Exception:return None

    def claim(self,record):
        state=self.current.get()
        if (os.getpid()!=self.pid or type(state) is not dict or state['claimed']
                or state['body_reads']!=1 or state['body_matched'] is not True
                or record.get('request_id')!=state['request_id'] or record.get('upstream_request_id')!=state['request_id']
                or record.get('route')!='POST '+state['value']['path']
                or record.get('stream') is not self.stream_modes[state['value']['case_id']]):return None
        state['claimed']=True
        value=state['value']
        return dict(case_id=value['case_id'],scope_sha256=value['scope_sha256'],
            case_binding_sha256=value['case_binding_sha256'],canonical_body_sha256=value['canonical_body_sha256'],
            encoded_body_sha256=value['encoded_body_sha256'],encoded_body_bytes=value['encoded_body_bytes'],
            stream=self.stream_modes[value['case_id']],
            selection_kind='signed_owned_case_and_actual_read_body',producer_authenticated=False)

    def wrap_flow(self,original):
        """Verify actual upstream class/source, then use its existing ChatIO API."""
        import sys,types
        from .sglang_reuse_a_gateway_permits import _checked_source_file
        module=sys.modules.get('serving_runtime.gateway.request_flow')
        cls=vars(module).get('RequestFlow') if type(module) is types.ModuleType else None
        if type(original) is not cls or cls.__module__!='serving_runtime.gateway.request_flow':
            raise ValueError('SGLANG_GATEWAY_CASE_FLOW_SOURCE_INVALID')
        selected_flow_sha=FLOW_SHA256
        if self.gateway_image is not None:
            from .sglang_reuse_a_gateway_image_sources import gateway_flow_source_sha256
            selected_flow_sha=gateway_flow_source_sha256(gateway_image=self.gateway_image,version=self.version,read=_checked_source_file)
        owners = [(module, cls, selected_flow_sha)]
        if self.gateway_image is None:
            # Local Runtime split validation and delivery out of RequestFlow.
            # The fixed image retains the original single-class contract.
            for name, owner_name, digest in _CHECKOUT_BASES:
                owner_module = sys.modules.get('serving_runtime.gateway.' + name)
                owner = vars(owner_module).get(owner_name) if type(owner_module) is types.ModuleType else None
                if type(owner) is not type or owner.__module__ != owner_module.__name__:
                    raise ValueError('SGLANG_GATEWAY_CASE_FLOW_SOURCE_INVALID')
                owners.append((owner_module, owner, digest))
            if cls.__bases__ != tuple(owner for _, owner, _ in owners[1:]):
                raise ValueError('SGLANG_GATEWAY_CASE_FLOW_CODE_INVALID')
        for owner_module, owner, digest in owners:
            raw = _checked_source_file(vars(owner_module)['__file__'], digest)
            _check_flow_code(original, owner_module, owner, raw)
        return _CaseFlow(original,self)


class _CaseIO:
    def __init__(self,original,state):self.original=original;self.state=state
    def __getattr__(self,name):return getattr(self.original,name)
    def read_request_body(self,length):
        body=self.original.read_request_body(length)
        try:
            self.state['body_reads']+=1
            self.state['body_matched']=(self.state['body_reads']==1 and type(body) is bytes
                and len(body)==self.state['value']['encoded_body_bytes']
                and sha256_hex(body)==self.state['value']['encoded_body_sha256'])
        except Exception:self.state['body_matched']=False
        return body


class _CaseFlow:
    def __init__(self,original,binding):self.original=original;self.binding=binding
    def __getattr__(self,name):return getattr(self.original,name)
    def _call(self,name,route,response,request_id):
        state=None
        try:state=self.binding._begin(response.request_header(HEADER),route,request_id)
        except Exception:pass
        token=self.binding.current.set(state);selected=None;succeeded=False
        target=_CaseIO(response,state) if state is not None else response
        try:
            if state is not None and self.binding.response_observer is not None:
                try:
                    selected=self.binding.response_observer(target,state)
                    from .sglang_reuse_a_entity_arrival import _GatewayIO
                    if type(selected) is not _GatewayIO:raise ValueError()
                    target=selected
                except Exception:
                    selected=None
                    with self.binding.lock:self.binding.response_observer_failures+=1
            result=getattr(self.original,name)(target,request_id);succeeded=True;return result
        finally:
            try:
                if selected is not None:selected.observation_finished(succeeded)
            except Exception:
                with self.binding.lock:self.binding.response_observer_failures+=1
            self.binding.current.reset(token)
    def chat(self,response,request_id):return self._call('chat','/v1/chat/completions',response,request_id)
    def completions(self,response,request_id):return self._call('completions','/v1/completions',response,request_id)
