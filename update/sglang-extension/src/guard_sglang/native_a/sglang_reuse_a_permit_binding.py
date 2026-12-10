"""Selected REQ-08 control originals joined to the existing native membership.

File commit ACK is a control-file event, never engine consumption or GPU work.
Only the existing normal-source qualifier can establish actual worker use.
No request, retry, authorization change or new target producer is introduced.
"""
from dataclasses import dataclass,field
import hmac
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_case_cohort import signed_case_permit
from .sglang_reuse_a_identity_sensor import decode_key
from .sglang_reuse_a_field_review import _parse
from .sglang_reuse_a_reused_identity import bind_gateway_native_identity
from .sglang_reuse_a_send_wait import _hash


@dataclass(frozen=True)
class SglangReuseAPermitCaseOriginal:
    permit:bytes|None=field(default=None,repr=False)
    registration:bytes|None=field(default=None,repr=False)
    relay_status:bytes|None=field(default=None,repr=False)
    relay_ack:bytes|None=field(default=None,repr=False)


@dataclass(frozen=True)
class SglangReuseAPermitChainCapture:
    """Main issues only after independent current source/target/readback checks."""
    version:str
    case_binding_sha256:str
    scope_sha256:str
    originals_sha256:str
    source_receipt_sha256:str
    verification_receipt_sha256:str


def bind_permit_chain(plan,prepared,case_id,journal,field_capture,membership_original,
        private_session_original,original,*,expected,target_identity=None,verify_capture=None):
    if type(original) is not SglangReuseAPermitCaseOriginal:
        raise ValueError('SGLANG_PERMIT_CHAIN_ORIGINAL_INVALID')
    identity=bind_gateway_native_identity(plan,prepared,case_id,journal,field_capture,membership_original,
        private_session_original,expected=expected,target_identity=target_identity)
    scope=prepared['cohort_selection_scopes'][case_id]
    scope_sha=sha256_hex(canonical_json(scope));stages={name:False for name in (
        'gateway_permit_issued','gateway_target_commit_ack','relay_engine_control_file_commit_ack',
        'relay_gateway_ack','native_asgi_membership_bound')}
    digests={};documents={};gaps=[]
    limits={'permit':4096,'registration':65536,'relay_status':4096,'relay_ack':4096}
    for name,limit in limits.items():
        raw=getattr(original,name)
        if raw is None:digests[name]=None;continue
        if type(raw) is not bytes or not 0<len(raw)<=limit:
            raise ValueError('SGLANG_PERMIT_CHAIN_ORIGINAL_INVALID')
        digests[name]=sha256_hex(raw)
        try:documents[name]=strict_json(raw,limit=limit)
        except (ValueError,TypeError):gaps.append(name+'_original_invalid')
    pair=dict(schema='guard-sglang-permit-original-pair/1',case_id=case_id,version=prepared['version'],
        scope_sha256=scope_sha,case_binding_sha256=field_capture.case_binding_sha256,
        journal_sha256=sha256_hex(journal),membership_sha256=sha256_hex(membership_original),
        originals=digests,gateway_native_identity_binding_sha256=identity.get('binding_sha256'))
    originals_sha=sha256_hex(canonical_json(pair));session,key,_=decode_key(private_session_original)
    start=_parse(journal)[0];registration_sha=sha256_hex(canonical_json(start))
    permit_sha=None;source_sha=None
    permit=documents.get('permit')
    if type(permit) is dict and set(permit)=={'value','hmac_sha256'} and type(permit.get('value')) is dict:
        value=permit['value'];source_sha=value.get('verification_receipt_sha256')
        if _hash(source_sha):
            wanted=signed_case_permit(case_id=case_id,scope=scope,header_sha256=field_capture.request_id_sha256,
                registration_sha256=registration_sha,verification_receipt_sha256=source_sha,key=key)
            if hmac.compare_digest(wanted,original.permit):
                permit_sha=digests['permit'];stages['gateway_permit_issued']=True
    registration=documents.get('registration')
    if (type(registration) is dict and registration.get('schema')=='guard-sglang-gateway-case-registration/1'
            and type(registration.get('events')) is list and len(registration['events'])<=32
            and registration.get('source_qualification_receipt_sha256')==source_sha
            and registration.get('producer_authenticated') is False
            and registration.get('whole_scope_complete') is False):
        selected=[e for e in registration['events'] if type(e) is dict and e.get('case_id')==case_id]
        if len(selected)==1 and stages['gateway_permit_issued']:
            event=selected[0];owned=event.get('own_case_binding')
            stages['gateway_target_commit_ack']=(event.get('scope_sha256')==scope_sha
                and event.get('started_document_sha256')==registration_sha and event.get('permit_sha256')==permit_sha
                and event.get('registration_digest_kind')=='canonical_runtime_started_document'
                and event.get('target_commit_ack_matched') is True and event.get('code')=='registered_before_relay'
                and type(owned) is dict and owned.get('case_id')==case_id and owned.get('scope_sha256')==scope_sha
                and owned.get('case_binding_sha256')==field_capture.case_binding_sha256
                and owned.get('canonical_body_sha256')==sha256_hex(canonical_json(plan.build_body(case_id)))
                and owned.get('stream') is False and owned.get('selection_kind')=='signed_owned_case_and_actual_read_body'
                and owned.get('producer_authenticated') is False)
    ack=documents.get('relay_ack');status=documents.get('relay_status')
    ack_keys={'schema','case_id','session','target_sha256','permit_sha256','request_sha256',
        'registration_sha256','engine_commit_ack'}
    if (stages['gateway_permit_issued'] and type(ack) is dict and set(ack)==ack_keys
            and ack['schema']=='guard-sglang-req08-permit-relay/1' and ack['case_id']==case_id
            and ack['session']==session and ack['target_sha256']==scope['target_sha256']
            and ack['permit_sha256']==permit_sha and ack['request_sha256']==field_capture.request_id_sha256
            and ack['registration_sha256']==registration_sha and ack['engine_commit_ack'] is True):
        stages['relay_engine_control_file_commit_ack']=True
        stages['relay_gateway_ack']=(type(status) is dict and set(status)=={'schema','case_id','stage','outcome'}
            and status['schema']=='guard-sglang-req08-permit-status/1' and status['case_id']==case_id
            and status['stage']=='gateway_ack' and status['outcome']=='verified')
    stages['native_asgi_membership_bound']=identity['identity_consistent']
    for name,matched in stages.items():
        if not matched:gaps.append(name+'_unobserved_or_unmatched')
    cap=None
    if all(stages.values()) and verify_capture is not None:
        try:cap=verify_capture(case_id=case_id,scope_sha256=scope_sha,originals_sha256=originals_sha,
            source_receipt_sha256=source_sha)
        except Exception:pass
    qualified=(type(cap) is SglangReuseAPermitChainCapture and cap.version==prepared['version']
        and cap.case_binding_sha256==field_capture.case_binding_sha256 and cap.scope_sha256==scope_sha
        and cap.originals_sha256==originals_sha and cap.source_receipt_sha256==source_sha
        and _hash(cap.verification_receipt_sha256))
    if not qualified:gaps.append('permit_current_source_target_readback_unqualified')
    # Safe closed projection only. Do not export arbitrary status/error strings,
    # registry contents, original request IDs, keys or incoming free-form fields.
    result=dict(schema='guard-sglang-permit-chain-binding/1',case_id=case_id,version=prepared['version'],
        originals_sha256=originals_sha,original_sha256=digests,stages=stages,
        permit_chain_consistent=all(stages.values()),permit_chain_qualified=qualified,gaps=gaps,
        engine_control_file_commit_is_consumption=False,actual_worker_consumption_verified=False,
        request_authorization_verified=False,device_execution_verified=False,whole_scope_complete=False)
    result['binding_sha256']=sha256_hex(canonical_json(result))
    return result
