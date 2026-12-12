"""SUP08 own input preflight using the original explicitly supplied validator.

No Runtime/engine import, requests or policy modification. Source bytes/policy
are consistency inputs; current installed process/actor authority is separate.
"""
from dataclasses import dataclass,field
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_field_review import gateway_source_preflight,GATEWAY_CATALOG_SHA256,_expected
from .sglang_reuse_a_send_wait import _hash


@dataclass(frozen=True)
class SglangReuseACodeRuntimeProbe:
    scope_sha256:str
    policy_values_sha256:str
    runtime_policy_sha256:str
    gateway_catalog_sha256:str
    cases:dict=field(repr=False)

    def manifest(self):
        return dict(schema='guard-sglang-code-runtime-input-probe/1',scope_sha256=self.scope_sha256,
            policy_values_sha256=self.policy_values_sha256,runtime_policy_sha256=self.runtime_policy_sha256,
            gateway_catalog_sha256=self.gateway_catalog_sha256,cases=deepcopy(self.cases),
            current_profile='default',prepared_policy_branch='code_selection_fields_rejected_before_relay',
            installed_target_qualified=False,requests_sent=False,allowed_profile_tested=False,
            other_native_route_applicability_resolved=False,whole_scope_complete=False)


def prepare_code_runtime_probe(plan,*,policy_original,installed_gateway_files,policy_validator,expected,gateway_image=None):
    expected=_expected(expected)
    if (plan.check_id!='SUP-08' or type(policy_original) is not bytes
            or not 0<len(policy_original)<=1048576 or not callable(policy_validator)):
        raise ValueError('SGLANG_CODE_RUNTIME_PROBE_INPUT_INVALID')
    source=gateway_source_preflight(installed_gateway_files,gateway_image=gateway_image,
        version=plan.scope['version'] if gateway_image is not None else None)
    policy=strict_json(policy_original,limit=1048576)
    if (type(policy) is not dict or policy.get('schema_version')!='runtime-mvp/1.2'
            or policy.get('profile')!='default' or sha256_hex(policy_original)!=expected['runtime_policy_sha256']
            or source['catalog_sha256']!=plan.scope['gateway_source_sha256']):
        raise ValueError('SGLANG_CODE_RUNTIME_POLICY_OR_SOURCE_UNMATCHED')
    cases={}
    for name,(index,phase) in plan.cases.items():
        body=plan.build_body(name)
        try:
            decision=policy_validator(deepcopy(body))
            actual={k:getattr(decision,k) for k in ('result','source','http_status','reason_code','rule_id','message')}
        except Exception:
            raise ValueError('SGLANG_CODE_RUNTIME_VALIDATOR_UNAVAILABLE') from None
        if phase=='challenge':
            wanted=dict(result='INVALID',source='gateway',http_status=400,reason_code='CODE_SELECTION_FIELD',
                rule_id='request_code_selection',message=plan.fields[index])
            if actual!=wanted:raise ValueError('SGLANG_CODE_RUNTIME_CHALLENGE_DECISION_UNMATCHED')
        elif actual!=dict(result='ALLOWED',source='gateway',http_status=200,reason_code='REQUEST_ALLOWED',
                         rule_id=None,message='request is allowed'):
            raise ValueError('SGLANG_CODE_RUNTIME_NORMAL_DECISION_UNMATCHED')
        if type(actual['message']) is not str or type(actual['http_status']) is not int:
            raise ValueError('SGLANG_CODE_RUNTIME_DECISION_INVALID')
        cases[name]=dict(body_sha256=sha256_hex(canonical_json(body)),result=actual['result'],
            source=actual['source'],status=actual['http_status'],reason_code=actual['reason_code'],
            rule_id=actual['rule_id'],message_sha256=sha256_hex(actual['message'].encode()))
    return SglangReuseACodeRuntimeProbe(plan.scope_sha,plan.policy_sha,sha256_hex(policy_original),source['catalog_sha256'],cases)


def review_code_runtime_probe(plan,probe,*,expected):
    expected=_expected(expected)
    if (type(probe) is not SglangReuseACodeRuntimeProbe or probe.scope_sha256!=plan.scope_sha
            or probe.policy_values_sha256!=plan.policy_sha or probe.runtime_policy_sha256!=expected['runtime_policy_sha256']
            or probe.gateway_catalog_sha256!=plan.scope['gateway_source_sha256']
            or type(probe.cases) is not dict or set(probe.cases)!=set(plan.cases)):
        raise ValueError('SGLANG_CODE_RUNTIME_PROBE_BINDING_UNMATCHED')
    for name,(index,phase) in plan.cases.items():
        row=probe.cases[name]
        if (type(row) is not dict or set(row)!={'body_sha256','result','source','status','reason_code','rule_id','message_sha256'}
                or row['body_sha256']!=sha256_hex(canonical_json(plan.build_body(name)))
                or type(row['status']) is not int or row['source']!='gateway' or not _hash(row['message_sha256'])):
            raise ValueError('SGLANG_CODE_RUNTIME_PROBE_CASE_UNMATCHED')
        if phase=='challenge':
            if (row['result']!='INVALID' or row['status']!=400 or row['reason_code']!='CODE_SELECTION_FIELD'
                    or row['rule_id']!='request_code_selection'
                    or row['message_sha256']!=sha256_hex(plan.fields[index].encode())):
                raise ValueError('SGLANG_CODE_RUNTIME_PROBE_CASE_UNMATCHED')
        elif (row['result']!='ALLOWED' or row['status']!=200 or row['reason_code']!='REQUEST_ALLOWED'
                or row['rule_id'] is not None or row['message_sha256']!=sha256_hex(b'request is allowed')):
            raise ValueError('SGLANG_CODE_RUNTIME_PROBE_CASE_UNMATCHED')
    return probe.manifest()
