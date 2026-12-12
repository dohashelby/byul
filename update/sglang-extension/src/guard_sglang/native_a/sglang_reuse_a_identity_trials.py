"""Finite owned JSON/SSE ID inputs; no sender, retry or recipient is invented.

The two requests in a named case are independent manual trial inputs, not an
automatic retry or an inferred before/after recovery. Runtime policy remains
the authority for request_id fields; a blocked branch is never sent directly
to an engine to make the case appear supported.
"""
from copy import deepcopy
from dataclasses import dataclass,field
import secrets
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_options_preparation import _scope
from .sglang_reuse_a_field_inputs import _alias
from .sglang_reuse_a_field_review import gateway_source_preflight,GATEWAY_CATALOG_SHA256
from .sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest

VARIANTS=('generated','distinct-body','collision-body','collision-header')


def identity_route_probe(scope,*,policy_original,installed_gateway_files,gateway_image=None):
    selected,digest=_scope(scope)
    source=gateway_source_preflight(installed_gateway_files,gateway_image=gateway_image,
        version=selected['version'] if gateway_image is not None else None)
    if (type(policy_original) is not bytes or not 0<len(policy_original)<=1024**2
            or selected['path'] not in {'/v1/chat/completions','/v1/completions'}):
        raise ValueError('SGLANG_IDENTITY_ROUTE_PROBE_INVALID')
    policy=strict_json(policy_original,limit=1024**2);extra=policy.get('extra_fields',{}) if type(policy) is dict else None
    if (type(policy) is not dict or policy.get('profile')!='default' or policy.get('schema_version')!='runtime-mvp/1.2'
            or type(extra) is not dict or len(extra)>128 or any(type(k) is not str or type(v) is not dict
            or v.get('mode') not in {'validate','forward'} for k,v in extra.items())):
        raise ValueError('SGLANG_IDENTITY_STRICT_POLICY_UNQUALIFIED')
    exposed=selected['path']=='/v1/chat/completions' and 'request_id' in extra
    result=dict(schema='guard-sglang-owned-identity-route-probe/1',version=selected['version'],scope_sha256=digest,
        runtime_policy_sha256=sha256_hex(policy_original),gateway_catalog_sha256=source['catalog_sha256'],
        request_id_gateway_exposed=exposed,request_id_policy_mode=extra['request_id']['mode'] if exposed else None,
        unexposed_body_expected_code=None if exposed else 'UNSUPPORTED_FIELD',
        native_request_id_support_verified=False,header_forwarding_verified=False,
        source_bytes_matched=True,installed_target_qualified=False,whole_scope_complete=False)
    if gateway_image is not None:result['selected_gateway_image']=source['selected_gateway_image']
    result['probe_sha256']=sha256_hex(canonical_json(result));return result


@dataclass(frozen=True)
class SglangReuseAIdentityRequest:
    case_id:str
    variant:str
    stream:bool
    method:str
    path:str
    case_binding_sha256:str
    body_sha256:str
    body:dict=field(repr=False)
    headers:dict=field(repr=False)

    def observation_request(self):
        return SglangReuseAPrivateFieldRequest(self.case_id,self.case_binding_sha256,
            self.method,self.path,self.body_sha256,deepcopy(self.body))


class SglangReuseAIdentityPlan:
    """Eight cases, two finite one-shot slots per case; private own ID hints."""
    def __init__(self,scope,*,model_alias,policy_original,installed_gateway_files,gateway_image=None):
        self.scope,self.scope_sha=_scope(scope);self.model=_alias(model_alias)
        self.probe=identity_route_probe(scope,policy_original=policy_original,installed_gateway_files=installed_gateway_files,
            gateway_image=gateway_image)
        self.scopes={};self.stream_modes={};self._requests={};self.cases={}
        for index in range(8):
            stream=index>=4;variant=VARIANTS[index%4];shared=secrets.token_hex(16)
            for phase in ('before','after'):
                name=str(index)+'-'+phase
                body=dict(model=self.model,max_tokens=1,stream=stream)
                # Separate inert own inputs are necessary for downstream input
                # attribution. Their text is never part of the public manifest.
                control='guard identity '+('A' if phase=='before' else 'B')+' control'
                if self.scope['path']=='/v1/chat/completions':body['messages']=[dict(role='user',content=control)]
                else:body['prompt']=control
                headers={}
                if variant=='distinct-body':body['request_id']=secrets.token_hex(16)
                elif variant=='collision-body':body['request_id']=shared
                elif variant=='collision-header':
                    headers['X-Request-ID']=shared
                    body['request_id']=secrets.token_hex(16)
                selected={**self.scope,'attempt_id':self.scope['attempt_id']+'/'+name}
                self.scopes[name]=selected;self.stream_modes[name]=stream
                binding=sha256_hex(canonical_json(dict(scope=selected,probe_sha256=self.probe['probe_sha256'],
                    variant=variant,stream=stream,body_sha256=sha256_hex(canonical_json(body)),
                    headers_sha256=sha256_hex(canonical_json(headers)))))
                self._requests[name]=SglangReuseAIdentityRequest(name,variant,stream,'POST',self.scope['path'],
                    binding,sha256_hex(canonical_json(body)),body,headers)
                self.cases[name]=dict(variant=variant,stream=stream,manual_trial_phase=phase)

    def request(self,name):
        if type(name) is not str or name not in self._requests:raise ValueError('SGLANG_IDENTITY_CASE_INVALID')
        return deepcopy(self._requests[name])

    def public_manifest(self):
        return dict(schema='guard-sglang-owned-identity-input-plan/1',version=self.scope['version'],
            scope_sha256=self.scope_sha,route_probe=self.probe,cases={name:dict(**self.cases[name],
                case_binding_sha256=request.case_binding_sha256,body_sha256=request.body_sha256,
                headers_sha256=sha256_hex(canonical_json(request.headers)),scope_sha256=sha256_hex(canonical_json(self.scopes[name])))
                for name,request in self._requests.items()},case_stream_modes=dict(self.stream_modes),
            original_case_count=8,manual_request_count=16,requests_sent=False,
            automatic_retry_proof=False,independent_receiver_proof=False,native_worker_proof=False,whole_scope_complete=False)
