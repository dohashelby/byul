"""Finite strict REQ-08 trial orchestration over explicit approved callbacks.

No network/engine/deployment is created. Main supplies the actual independent
HTTP/journal sender, sealed native reader and current source qualifiers. The
same installed observer is sealed once, after every normal/challenge/after
request, not between cases. Private bodies and originals have no public repr.
"""
from copy import deepcopy
from dataclasses import dataclass,field,replace
import threading

from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_field_review import (
    SglangReuseAFieldCapture,_expected,case_binding,review_field_case)
from .sglang_reuse_a_input_preparation import validate_session
from .sglang_reuse_a_input_collection import project_input_capture
from .sglang_reuse_a_membership_collection import project_membership_capture
from .sglang_reuse_a_normal_code import normal_code_candidates
from .sglang_reuse_a_reused_executor import normal_input_receipt


@dataclass(frozen=True)
class SglangReuseAPrivateFieldRequest:
    case_id:str
    case_binding_sha256:str
    method:str
    path:str
    body_sha256:str
    body:dict=field(repr=False)


@dataclass(frozen=True)
class SglangReuseAFieldCaseOriginal:
    """Actual callback originals; typed authority is not deserialized from JSON."""
    journal:bytes=field(repr=False)
    capture:SglangReuseAFieldCapture|None=None


@dataclass(frozen=True)
class SglangReuseACohortNativeOriginal:
    """One sealed existing-reader packet plus exact per-case private witnesses."""
    packet:bytes=field(repr=False)
    membership_wires:dict=field(repr=False)


def _check_cohort(plan,prepared):
    validate_session(prepared)
    scopes=prepared.get('cohort_selection_scopes')
    wanted={name for name,(_,phase) in plan.cases.items() if phase!='challenge'}
    if (plan.check_id!='REQ-08' or prepared['slot']!='req08' or type(scopes) is not dict
            or set(scopes)!=wanted):
        raise ValueError('SGLANG_REUSED_COLLECTION_COHORT_INVALID')
    for name,scope in scopes.items():
        if (scope['attempt_id']!=plan.scope['attempt_id']+'/'+name
                or any(scope[k]!=plan.scope[k] for k in plan.scope if k!='attempt_id')):
            raise ValueError('SGLANG_REUSED_COLLECTION_SCOPE_MISMATCH')
    return scopes


def normal_receipts_from_originals(plan,prepared,original,check,values,*,expected,
                                  field_captures,verify_normal=None,field_originals=None,private_session_original=None,target_identity=None):
    """Parse real reader framing and local HMAC witnesses before normal join.

    Consistent source/clock/FD metadata is still not channel authority. Only
    Main's separately issued exact SglangReuseANormalInputCapture can qualify
    the actual candidate. An incoming field cap cannot bypass this join by
    supplying its own normal receipt hash.
    """
    scopes=_check_cohort(plan,prepared);expected=_expected(expected)
    if (type(original) is not SglangReuseACohortNativeOriginal
            or type(original.packet) is not bytes or not 0<len(original.packet)<=12*1024**2
            or type(original.membership_wires) is not dict
            or not set(original.membership_wires)<=set(scopes)):
        raise ValueError('SGLANG_REUSED_COLLECTION_NATIVE_INVALID')
    projected=project_input_capture(strict_json(original.packet,limit=12*1024**2),prepared=prepared,action='seal')
    native={'projection':projected}
    packet_sha=sha256_hex(original.packet)
    if private_session_original is not None and type(field_originals) is not dict:
        raise ValueError('SGLANG_REUSED_NORMAL_IDENTITY_ORIGINALS_REQUIRED')
    results={}
    for name,raw in original.membership_wires.items():
        cap=field_captures.get(name)
        if type(cap) is not SglangReuseAFieldCapture:continue
        member=project_membership_capture(raw,prepared=prepared,case_id=name)
        value=member['capture']['value']
        index,phase=plan.cases[name]
        trial={'field_index':index,'phase':phase,'attempted':True,
            'normal_shape_verified':cap.response_status==200 and cap.response_complete,
            'rid_hmac_sha256':value['asgi_request_hmac_sha256'],
            'normal_native_rid_hmac_sha256':value['native_request_hmac_sha256']}
        reference={'schema':'guard-sglang-reused-normal-original-pair/1','case_id':name,
            'input_packet_sha256':packet_sha,'membership_capture_sha256':sha256_hex(raw)}
        identity=None
        if private_session_original is not None:
            from .sglang_reuse_a_reused_identity import bind_gateway_native_identity
            identity=bind_gateway_native_identity(plan,prepared,name,field_originals.get(name),cap,raw,
                private_session_original,expected=expected,target_identity=target_identity)
            reference['gateway_native_identity_binding_sha256']=identity.get('binding_sha256')
            if not identity['identity_consistent']:
                results[name]=dict(normal_input_receipt_sha256=None,normal_tokenized_length=None,
                    gateway_native_identity=identity,gaps=['normal_gateway_native_identity_unmatched'])
                continue
        candidates=normal_code_candidates(native,[trial],check,values,version=plan.scope['version'],
            scope_sha256=member['capture']['scope_sha256'],original_sha256=sha256_hex(canonical_json(reference)))
        def qualifier(**kwargs):
            if verify_normal is None:return None
            return verify_normal(candidates=candidates,original_reference=reference,
                                 membership=member,field_capture=cap,**kwargs)
        results[name]=normal_input_receipt(candidates,case_id=name,
            case_binding_sha256=case_binding(plan,name,expected),
            expected_source_manifest_sha256=plan.scope['source_manifest_sha256'],
            expected_runtime_policy_sha256=expected['runtime_policy_sha256'],
            expected_principal_sha256=expected['principal_sha256'],verify_capture=qualifier)
        if identity is not None:results[name]['gateway_native_identity']=identity
    return results


class SglangReuseAReusedTrialCollector:
    """Nine cases, once each; one end-of-cohort reader, no automatic retry.

    send_case(private_request) -> SglangReuseAFieldCaseOriginal.
    capture_native(plan, normal_cases) -> SglangReuseACohortNativeOriginal.
    Source/response caps come only from the approved source qualifier, not a
    JSON flag, HTTP status, send return or this collector's own observation.
    Failures preserve collected originals and expose bounded error codes only.
    """
    def __init__(self,prepared,check,values,*,expected,send_case,capture_native,verify_normal=None,
                 private_session_original=None,target_identity=None):
        validate_session(prepared)
        if (check.id!='REQ-08' or not callable(send_case) or not callable(capture_native)
                or verify_normal is not None and not callable(verify_normal)):
            raise ValueError('SGLANG_REUSED_COLLECTION_DEPENDENCY_INVALID')
        self.prepared=deepcopy(prepared);self.check=check;self.values=deepcopy(values)
        self.expected=_expected(expected);self.send_case=send_case
        self.capture_native=capture_native;self.verify_normal=verify_normal
        if private_session_original is not None:
            from .sglang_reuse_a_identity_sensor import decode_key
            session,_,digest=decode_key(private_session_original)
            if (session!=prepared['session']
                    or digest!=prepared['private_files']['input-path-req08-key.json']['sha256']):
                raise ValueError('SGLANG_REUSED_COLLECTION_PRIVATE_SESSION_MISMATCH')
        from .sglang_reuse_a_live_target import checked_target_identity
        self.target_identity=checked_target_identity(target_identity,self.expected['target_sha256'])
        self.private_session_original=private_session_original
        self.lock=threading.Lock();self.attempted=False;self.captures={};self.originals={};self.events=[]
        self.scope_sha=None

    def __call__(self,plan):
        with self.lock:
            if self.attempted:raise ValueError('SGLANG_REUSED_COLLECTION_ALREADY_ATTEMPTED')
            self.attempted=True
        _check_cohort(plan,self.prepared)
        if (plan.fixture is None or plan.policy_sha!=sha256_hex(canonical_json(self.values))):
            raise ValueError('SGLANG_REUSED_COLLECTION_INPUT_UNPREPARED')
        self.scope_sha=plan.scope_sha
        normal=[]
        for name,(_,phase) in plan.cases.items():
            body=plan.build_body(name)
            spec=SglangReuseAPrivateFieldRequest(name,case_binding(plan,name,self.expected),'POST',
                plan.scope['path'],sha256_hex(canonical_json(body)),body)
            try:
                returned=self.send_case(spec)
                if type(returned) is not SglangReuseAFieldCaseOriginal or type(returned.journal) is not bytes:
                    raise ValueError()
                # Preserve this private original even when source/normal joins
                # are unavailable. Never trust prefilled normal receipt hashes.
                self.originals[name]=returned.journal
                cap=returned.capture
                if type(cap) is SglangReuseAFieldCapture:
                    cap=replace(cap,normal_code_receipt_sha256=None,
                                normal_input_receipt_sha256=None,normal_tokenized_length=None)
                reviewed=review_field_case(plan,name,returned.journal,expected=self.expected,capture=cap,target_identity=self.target_identity)
                if reviewed['qualified']:
                    self.captures[name]=cap
                    if phase!='challenge':normal.append(name)
                self.events.append({'case_id':name,'code':'original_collected',
                    'journal_sha256':sha256_hex(returned.journal),'source_qualified':reviewed['qualified']})
            except Exception:
                self.events.append({'case_id':name,'code':'case_original_or_source_unavailable'})
        if normal:
            try:
                original=self.capture_native(plan,tuple(normal))
                receipts=normal_receipts_from_originals(plan,self.prepared,original,self.check,self.values,
                    expected=self.expected,field_captures=self.captures,verify_normal=self.verify_normal,
                    field_originals=self.originals,private_session_original=self.private_session_original,target_identity=self.target_identity)
                for name,result in receipts.items():
                    if name not in self.captures:continue
                    self.captures[name]=replace(self.captures[name],
                        normal_input_receipt_sha256=result['normal_input_receipt_sha256'],
                        normal_tokenized_length=result['normal_tokenized_length'])
                self.events.append({'code':'native_cohort_collected_once',
                    'normal_receipts':sum(r['normal_input_receipt_sha256'] is not None for r in receipts.values())})
            except Exception:
                self.events.append({'code':'native_cohort_or_source_unavailable'})
        return dict(self.originals)

    def verify_capture(self,*,case_id,case_binding_sha256,original_sha256):
        cap=self.captures.get(case_id)
        if (type(cap) is not SglangReuseAFieldCapture or cap.case_binding_sha256!=case_binding_sha256
                or cap.journal_sha256!=original_sha256):return None
        return cap

    def snapshot(self):
        return {'schema':'guard-sglang-reused-trial-collection/1','scope_sha256':self.scope_sha,
            'gateway_native_identity_required':self.private_session_original is not None,
            'live_target_identity':self.target_identity.descriptor() if self.target_identity is not None else None,
            'attempted':self.attempted,'events':deepcopy(self.events),'requests_retried':False,
            'originals_collected':len(self.originals),'producer_authenticated':False,
            'whole_scope_complete':False}
