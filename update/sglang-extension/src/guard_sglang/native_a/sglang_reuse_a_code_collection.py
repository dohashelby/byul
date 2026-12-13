"""SUP-08 strict code-selection original collection over existing A observers.

Approved sender, installed source/actor verification and code approval remain
explicit Main dependencies. This module never opens a connection, arms a
registry, imports an engine or changes Runtime policy. No saved JSON authority.
"""
from copy import deepcopy
from dataclasses import dataclass,replace
import hmac
import threading

from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_field_review import _expected,_parse,case_binding,review_field_case
from .sglang_reuse_a_input_preparation import validate_session
from .sglang_reuse_a_input_collection import project_input_capture
from .sglang_reuse_a_membership_collection import project_membership_capture
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint
from .sglang_reuse_a_normal_code import normal_code_candidates,approved_normal_code_receipt
from .sglang_reuse_a_reused_collection import (
    SglangReuseAPrivateFieldRequest,SglangReuseAFieldCaseOriginal,SglangReuseACohortNativeOriginal)
from .sglang_reuse_a_send_wait import _hash


def prepare_code_cohort(prepared,check,values,scope):
    """Only existing strict-policy normal slots; challenges get no engine permit."""
    from .sglang_reuse_a_input_consumer import validate_policy
    from .sglang_reuse_a_options_preparation import _scope
    from .sglang_reuse_a_input_preparation import bind_cohort_selection
    validate_session(prepared);selected,_=_scope(scope)
    fields=validate_policy(check,values)
    if (check.id!='SUP-08' or prepared['slot']!='sup08' or prepared['version']!=selected['version']
            or values['code_selection_allowed'] is not False
            or selected['identity_session_sha256']!=prepared['private_files']['input-path-sup08-key.json']['sha256']):
        raise ValueError('SGLANG_CODE_COHORT_PREPARATION_UNMATCHED')
    scopes={f'{index}-{phase}':{**selected,'attempt_id':selected['attempt_id']+f'/{index}-{phase}'}
        for index in range(len(fields)) for phase in ('before','after')}
    return bind_cohort_selection(prepared,scopes)


@dataclass(frozen=True)
class SglangReuseACodePathCapture:
    scope_sha256:str
    field_paths_sha256:str
    gateway_source_sha256:str
    native_source_manifest_sha256:str
    image_sha256:str
    runtime_policy_sha256:str
    principal_sha256:str
    verification_receipt_sha256:str


def code_field_paths(plan):
    if plan.check_id!='SUP-08':raise ValueError('SGLANG_CODE_PATH_CHECK_INVALID')
    return dict(version=plan.scope['version'],method='POST',path=plan.scope['path'],fields=list(plan.fields),
        policy_values_sha256=plan.policy_sha,scope='selected strict Gateway request code-selection fields only',
        native_support='not inferred from Gateway rejection',policy_allows_code_selection=False)


def code_path_verified(plan,capture,*,expected,image_sha256):
    expected=_expected(expected)
    if type(capture) is not SglangReuseACodePathCapture:return False
    if (any(not _hash(v) for v in vars(capture).values())
            or capture.scope_sha256!=plan.scope_sha
            or capture.field_paths_sha256!=sha256_hex(canonical_json(code_field_paths(plan)))
            or capture.gateway_source_sha256!=plan.scope['gateway_source_sha256']
            or capture.native_source_manifest_sha256!=plan.scope['source_manifest_sha256']
            or capture.image_sha256!=image_sha256
            or capture.runtime_policy_sha256!=expected['runtime_policy_sha256']
            or capture.principal_sha256!=expected['principal_sha256']):
        raise ValueError('SGLANG_CODE_PATH_CAPTURE_UNMATCHED')
    return True


def check_code_cohort(plan,prepared):
    validate_session(prepared)
    scopes=prepared.get('cohort_selection_scopes')
    wanted={name for name,(_,phase) in plan.cases.items() if phase!='challenge'}
    if (plan.check_id!='SUP-08' or prepared['slot']!='sup08' or type(scopes) is not dict
            or set(scopes)!=wanted):raise ValueError('SGLANG_CODE_COHORT_INVALID')
    for name,scope in scopes.items():
        if (scope!={**plan.scope,'attempt_id':plan.scope['attempt_id']+'/'+name}
                or scope['identity_session_sha256']!=prepared['private_files']['input-path-sup08-key.json']['sha256']):
            raise ValueError('SGLANG_CODE_COHORT_SCOPE_UNMATCHED')
    return scopes


def code_receipts_from_originals(plan,prepared,original,check,values,*,expected,image_sha256,
                                field_captures,field_originals,private_session_original,
                                verify_normal,target_identity=None):
    scopes=check_code_cohort(plan,prepared);expected=_expected(expected)
    session,key,key_sha=decode_key(private_session_original)
    if (session!=prepared['session'] or key_sha!=prepared['private_files']['input-path-sup08-key.json']['sha256']
            or any(scope['identity_session_sha256']!=key_sha for scope in scopes.values())):
        raise ValueError('SGLANG_CODE_PRIVATE_SESSION_UNMATCHED')
    if (type(original) is not SglangReuseACohortNativeOriginal or type(original.packet) is not bytes
            or not 0<len(original.packet)<=12*1024**2 or type(original.membership_wires) is not dict
            or not set(original.membership_wires)<=set(scopes)
            or type(field_captures) is not dict or type(field_originals) is not dict
            or not _hash(image_sha256) or not callable(verify_normal)):
        raise ValueError('SGLANG_CODE_NATIVE_ORIGINAL_INVALID')
    projection=project_input_capture(strict_json(original.packet,limit=12*1024**2),prepared=prepared,action='seal')
    results={}
    for name,raw in original.membership_wires.items():
        try:
            cap=field_captures.get(name)
            if name not in field_originals or cap is None:continue
            reviewed=review_field_case(plan,name,field_originals[name],expected=expected,capture=cap,target_identity=target_identity)
            if not reviewed['qualified'] or reviewed['decision']!='normal_completed':continue
            member=project_membership_capture(raw,prepared=prepared,case_id=name);value=member['capture']['value']
            header=_parse(field_originals[name])[0]['upstream_request_id'].encode('ascii')
            wanted=fingerprint(key,'asgi-header',header)
            identity=bool(wanted is not None and hmac.compare_digest(wanted,value['asgi_request_hmac_sha256']))
            reference=dict(schema='guard-sglang-code-normal-original-pair/1',case_id=name,
                input_packet_sha256=sha256_hex(original.packet),membership_original_sha256=sha256_hex(raw),
                journal_sha256=sha256_hex(field_originals[name]),case_binding_sha256=case_binding(plan,name,expected),
                private_session_sha256=key_sha,gateway_native_identity_consistent=identity)
            if not identity:
                results[name]=dict(normal_code_receipt_sha256=None,original_reference=reference,
                    gaps=['code_normal_gateway_native_identity_unmatched']);continue
            index,phase=plan.cases[name]
            trials=[dict(field_index=index,phase=phase,attempted=True,normal_shape_verified=True,
                rid_hmac_sha256=value['asgi_request_hmac_sha256'],normal_native_rid_hmac_sha256=value['native_request_hmac_sha256'])]
            candidates=normal_code_candidates({'projection':projection},trials,check,values,
                version=plan.scope['version'],scope_sha256=member['capture']['scope_sha256'],
                original_sha256=sha256_hex(canonical_json(reference)))
            row,=candidates['cases'];binding=row.get('native_membership_binding')
            if (type(binding) is not dict or binding.get('scope_sha256')!=member['capture']['scope_sha256']
                    or binding.get('record_sha256')!=member['capture']['record_sha256']):
                results[name]=dict(normal_code_receipt_sha256=None,original_reference=reference,
                    gaps=['code_normal_worker_membership_unmatched']);continue
            def qualify(**kwargs):
                return verify_normal(candidates=candidates,original_reference=reference,
                    membership=member,field_capture=cap,**kwargs)
            result=approved_normal_code_receipt(candidates,case_id=name,case_binding_sha256=case_binding(plan,name,expected),
                expected_image_sha256=image_sha256,expected_runtime_policy_sha256=expected['runtime_policy_sha256'],
                expected_principal_sha256=expected['principal_sha256'],verify_capture=qualify)
            result['original_reference']=reference;results[name]=result
        except Exception:
            results[name]=dict(normal_code_receipt_sha256=None,
                gaps=['code_normal_case_source_or_approval_unqualified'])
    from .sglang_reuse_a_code_schema import review_code_request_schemas
    schema_review=review_code_request_schemas(projection,version=plan.scope['version'])
    for value in results.values():value['current_request_schema_review']=deepcopy(schema_review)
    from .sglang_reuse_a_code_feature import review_code_feature_projection
    feature_review=review_code_feature_projection(projection,version=plan.scope['version'],scopes=scopes)
    for value in results.values():value['current_effective_feature_review']=deepcopy(feature_review)
    return results


class SglangReuseACodeTrialCollector:
    def __init__(self,prepared,check,values,*,expected,image_sha256,send_case,capture_native,verify_normal,
                 private_session_original,target_identity=None,code_authority=None):
        from .sglang_reuse_a_code_authority import SglangReuseACodeAuthority
        validate_session(prepared)
        if (check.id!='SUP-08' or prepared['slot']!='sup08' or not _hash(image_sha256)
                or not all(callable(v) for v in (send_case,capture_native))
                or code_authority is not None and type(code_authority) is not SglangReuseACodeAuthority
                or code_authority is not None and verify_normal is not None
                or code_authority is None and not callable(verify_normal)):
            raise ValueError('SGLANG_CODE_COLLECTOR_DEPENDENCY_INVALID')
        session,_,digest=decode_key(private_session_original)
        if session!=prepared['session'] or digest!=prepared['private_files']['input-path-sup08-key.json']['sha256']:
            raise ValueError('SGLANG_CODE_PRIVATE_SESSION_UNMATCHED')
        if code_authority is not None:
            policy_revisions=values.get('approved_code_revisions') if type(values) is dict else None
            if (type(policy_revisions) is not list
                    or not set(policy_revisions)<=set(code_authority.approval['approved_revisions'])):
                raise ValueError('SGLANG_CODE_COLLECTOR_DEPENDENCY_INVALID')
        from .sglang_reuse_a_live_target import checked_target_identity
        self.target_identity=checked_target_identity(target_identity,_expected(expected)['target_sha256'])
        self.prepared=deepcopy(prepared);self.check=check;self.values=deepcopy(values);self.expected=_expected(expected)
        self.image_sha256=image_sha256;self.send_case=send_case;self.capture_native=capture_native
        self.code_authority=code_authority
        self.verify_normal=code_authority.verify_capture if code_authority is not None else verify_normal
        self.private_session_original=private_session_original
        self.lock=threading.Lock();self.attempted=False;self.originals={};self.captures={};self.events=[];self.normal_receipts={};self._native_original=None

    def __call__(self,plan):
        with self.lock:
            if self.attempted:raise ValueError('SGLANG_CODE_COHORT_ALREADY_ATTEMPTED')
            self.attempted=True
        check_code_cohort(plan,self.prepared)
        if plan.policy_sha!=sha256_hex(canonical_json(self.values)):
            raise ValueError('SGLANG_CODE_COHORT_POLICY_UNMATCHED')
        if self.code_authority is not None:
            self.code_authority.bind_plan(plan,expected=self.expected)
        normal=[]
        for name,(_,phase) in plan.cases.items():
            body=plan.build_body(name)
            request=SglangReuseAPrivateFieldRequest(name,case_binding(plan,name,self.expected),
                'POST',plan.scope['path'],sha256_hex(canonical_json(body)),body)
            try:
                returned=self.send_case(request)
                if type(returned) is not SglangReuseAFieldCaseOriginal or type(returned.journal) is not bytes:raise ValueError()
                self.originals[name]=returned.journal
                from .sglang_reuse_a_field_review import SglangReuseAFieldCapture
                cap=returned.capture
                if type(cap) is SglangReuseAFieldCapture:
                    cap=replace(cap,normal_code_receipt_sha256=None,normal_input_receipt_sha256=None,normal_tokenized_length=None)
                row=review_field_case(plan,name,returned.journal,expected=self.expected,capture=cap,target_identity=self.target_identity)
                if row['qualified']:
                    self.captures[name]=cap
                    if phase!='challenge':normal.append(name)
                self.events.append(dict(case_id=name,code='original_collected',journal_sha256=sha256_hex(returned.journal),
                    source_qualified=row['qualified']))
            except Exception:self.events.append(dict(case_id=name,code='case_original_or_source_unavailable'))
        try:
            native=self.capture_native(plan,tuple(normal))
            self._native_original=native
            receipts=code_receipts_from_originals(plan,self.prepared,native,self.check,self.values,expected=self.expected,
                image_sha256=self.image_sha256,field_captures=self.captures,field_originals=self.originals,
                private_session_original=self.private_session_original,verify_normal=self.verify_normal,target_identity=self.target_identity)
            self.normal_receipts=receipts
            for name,receipt in receipts.items():
                if name in self.captures:self.captures[name]=replace(self.captures[name],
                    normal_code_receipt_sha256=receipt['normal_code_receipt_sha256'])
            self.events.append(dict(code='native_cohort_collected_once',normal_receipts=sum(
                r['normal_code_receipt_sha256'] is not None for r in receipts.values())))
        except Exception:self.events.append(dict(code='native_cohort_or_code_approval_unavailable'))
        return dict(self.originals)

    def verify_capture(self,*,case_id,case_binding_sha256,original_sha256):
        cap=self.captures.get(case_id)
        if cap is None or cap.case_binding_sha256!=case_binding_sha256 or cap.journal_sha256!=original_sha256:return None
        return cap

    def snapshot(self):
        original=self._native_original
        reference=(dict(input_packet_sha256=sha256_hex(original.packet))
            if type(original) is SglangReuseACohortNativeOriginal and type(original.packet) is bytes
            and 0<len(original.packet)<=12*1024**2 else None)
        return dict(native_original_reference=reference,schema='guard-sglang-code-trial-collection/1',attempted=self.attempted,
            events=deepcopy(self.events),originals_collected=len(self.originals),
            normal_receipts=deepcopy(self.normal_receipts),requests_retried=False,
            live_target_identity=self.target_identity.descriptor() if self.target_identity is not None else None,
            code_authority=None if self.code_authority is None else self.code_authority.snapshot(),
            producer_authenticated=False,whole_scope_complete=False)
