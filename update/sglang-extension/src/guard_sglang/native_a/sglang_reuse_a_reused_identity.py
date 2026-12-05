"""Private same-case Gateway ID -> exact native ASGI HMAC consistency.

This consumes already collected originals. It never registers an ID, sends a
request or replaces independent source/actor/target/transport qualification.
The key, upstream ID and native RID plaintext never leave this function.
"""
import hmac
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint
from .sglang_reuse_a_field_review import SglangReuseAFieldCapture,_parse,_expected,review_field_case
from .sglang_reuse_a_membership_collection import project_membership_capture
from .sglang_reuse_a_reused_collection import _check_cohort


def bind_gateway_native_identity(plan,prepared,case_id,journal,capture,membership_original,private_session_original,*,expected,target_identity=None):
    scopes=_check_cohort(plan,prepared);expected=_expected(expected)
    if case_id not in scopes or type(capture) is not SglangReuseAFieldCapture:
        raise ValueError('SGLANG_REUSED_IDENTITY_CASE_OR_CAPTURE_INVALID')
    session,key,key_sha=decode_key(private_session_original)
    filename='input-path-req08-key.json'
    if (session!=prepared['session'] or key_sha!=prepared['private_files'][filename]['sha256']
            or key_sha!=scopes[case_id]['identity_session_sha256']):
        raise ValueError('SGLANG_REUSED_IDENTITY_PRIVATE_SESSION_MISMATCH')
    reviewed=review_field_case(plan,case_id,journal,expected=expected,capture=capture,target_identity=target_identity)
    result=dict(schema='guard-sglang-reused-gateway-native-identity/1',case_id=case_id,
        identity_consistent=False,case_binding_sha256=capture.case_binding_sha256,
        case_attempt_sha256=capture.case_attempt_sha256,journal_sha256=sha256_hex(journal),
        membership_original_sha256=sha256_hex(membership_original),private_session_sha256=key_sha,
        request_id_sha256=capture.request_id_sha256,gaps=[],
        current_source_target_actor_qualified=False,registered_before_relay_verified=False,
        actual_worker_consumption_verified=False,producer_authenticated=False,whole_scope_complete=False)
    if not reviewed['qualified'] or capture.response_status!=200 or not capture.response_complete:
        result['gaps'].append('gateway_normal_original_source_or_response_unqualified');return result
    # Existing reader checks scope/session/clock/window/file hash/identity. This
    # is consistency only; its JSON cannot authenticate the real producer.
    member=project_membership_capture(membership_original,prepared=prepared,case_id=case_id)
    value=member['capture']['value'];rows=_parse(journal)
    header=rows[0]['upstream_request_id'].encode('ascii')
    expected_hmac=fingerprint(key,'asgi-header',header)
    result.update(native_scope_sha256=value['scope_sha256'],membership_record_sha256=member['capture']['record_sha256'],
        asgi_invocation_hmac_sha256=value['asgi_invocation_hmac_sha256'],
        native_request_hmac_sha256=value['native_request_hmac_sha256'],
        asgi_request_hmac_sha256=value['asgi_request_hmac_sha256'])
    result['identity_consistent']=bool(expected_hmac is not None
        and hmac.compare_digest(expected_hmac,value['asgi_request_hmac_sha256']))
    if not result['identity_consistent']:result['gaps'].append('gateway_header_native_asgi_hmac_mismatch')
    result['binding_sha256']=sha256_hex(canonical_json(result))
    return result
