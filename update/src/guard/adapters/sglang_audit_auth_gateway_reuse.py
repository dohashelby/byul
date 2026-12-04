"""Shared normal Gateway evidence and distinct public/private receipt hash domains."""
import math
import re

from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json

_HASH=re.compile('[0-9a-f]{64}')
_CHECKS=('REQ-01','REQ-03','REQ-13','OBS-01')
_ATTEMPT_KEYS=('journal_sha256','request_sha256','scope_sha256','started_line_sha256',
               'final_line_sha256','upstream_request_sha256')


def receipt_reference_link(policy_raw,support_raw,*,version,test_policy_sha256,private_raw=None):
    """Resolve a reference without equating a public projection to private bytes.

    The R22 public support document has a private_original_sha256 pointer. Its
    own serialized file SHA is a different domain. No JSON normalization repairs
    a file hash and a shared pointer alone cannot identify an inference request.
    """
    policy,support=strict_json(policy_raw,limit=65536),strict_json(support_raw,limit=65536)
    if (type(policy) is not dict or policy.get('schema')!='byul-owned-normal-gateway-model-allow-observation/1'
            or policy.get('version')!=version or policy.get('test_policy_sha256')!=test_policy_sha256
            or type(test_policy_sha256) is not str or not _HASH.fullmatch(test_policy_sha256)
            or type(policy.get('normal_gw_receipt_sha256')) is not str
            or not _HASH.fullmatch(policy['normal_gw_receipt_sha256'])
            or type(policy.get('normal_http_status')) is not int or policy['normal_http_status']!=200
            or type(support) is not dict
            or set(support)!={'http_status','wall_ms','model','choices_observed','private_original_sha256'}
            or type(support['http_status']) is not int or support['http_status']!=200
            or support['choices_observed'] is not True or support['model']!=policy.get('model_alias')
            or type(support['wall_ms']) not in (int,float) or not math.isfinite(support['wall_ms']) or support['wall_ms']<0
            or type(support['private_original_sha256']) is not str or not _HASH.fullmatch(support['private_original_sha256'])):
        raise ValueError('C_GATEWAY_RECEIPT_REFERENCE_INVALID')
    reference=policy['normal_gw_receipt_sha256'];public_sha=sha256_hex(support_raw)
    private_sha=support['private_original_sha256']
    private_verified=False
    if private_raw is not None:
        if type(private_raw) is not bytes or not 0<len(private_raw)<=2*1024**2 or sha256_hex(private_raw)!=private_sha:
            raise ValueError('C_GATEWAY_PRIVATE_RECEIPT_PIN_MISMATCH')
        private_verified=True
    pointer_match,public_match=reference==private_sha,reference==public_sha
    domain=('private_receipt_reference' if pointer_match else 'public_support_file_bytes' if public_match else 'unresolved')
    gaps=['private_receipt_request_identity_unverified','projection_producer_authenticity_unverified']
    if not private_verified:gaps.append('private_receipt_original_bytes_missing')
    if domain=='unresolved':gaps.append('policy_reference_not_resolved_in_supplied_support')
    return {'schema':'guard-gateway-public-private-reference-review/1','version':version,
        'policy_document_sha256':sha256_hex(policy_raw),'public_support_document_sha256':public_sha,
        'policy_receipt_reference_sha256':reference,'public_private_receipt_reference_sha256':private_sha,
        'policy_reference_matches_private_pointer':pointer_match,'policy_reference_matches_public_file_bytes':public_match,
        'reference_domain':domain,'private_original_bytes_verified':private_verified,
        'same_normal_request_correlated':False,'producer_authenticated':False,'whole_scope_complete':False,'gaps':gaps}


def shared_views(normal,*,approval_sha256=None,reader=None):
    """Use one already-validated normal result for four views, not four stimuli."""
    chain=None;reader_correlated=False
    if normal is not None:
        if (normal.get('schema')!='guard-existing-runtime-normal-capture-review/1'
                or normal.get('attempt',{}).get('same_gateway_attempt_correlated') is not True
                or normal.get('normal',{}).get('schema')!='guard-owned-gateway-normal-evidence/1'
                or normal['normal']['request_sha256']!=normal['attempt']['request_sha256']
                or normal['input_sha256']['journal']!=normal['attempt']['journal_sha256']
                or type(approval_sha256) is not str or not _HASH.fullmatch(approval_sha256)):
            raise ValueError('C_GATEWAY_SHARED_NORMAL_INVALID')
        chain={k:normal['attempt'][k] for k in _ATTEMPT_KEYS}
        chain.update(canonical_final_record_sha256=normal['normal']['record_sha256'],
            response_capture_sha256=normal['input_sha256']['capture'],response_body_sha256=normal['input_sha256']['body'],
            target_sha256=normal['target_sha256'],gateway_preparation_sha256=normal['gateway_preparation_sha256'],
            approval_inputs_sha256=approval_sha256)
        if any(type(v) is not str or not _HASH.fullmatch(v) for v in chain.values()):
            raise ValueError('C_GATEWAY_SHARED_NORMAL_INVALID')
    if reader is not None:
        if (normal is None or reader.get('schema')!='guard-sglang-local-normal-record-read/1'
                or reader.get('normal_record_read_completed') is not True or reader.get('observer_clock_sampled') is not True
                or reader.get('gateway_journal_sha256')!=normal['input_sha256']['journal']
                or any(reader.get('attempt',{}).get(k)!=normal['attempt'][k] for k in _ATTEMPT_KEYS)
                or any(reader.get(k) is not False for k in ('event_arrival_time_verified','source_writer_identity_verified',
                    'observer_process_authenticated','producer_authenticated','whole_scope_complete'))
                or reader.get('clock_reference_error_ns') is not None or reader.get('within_collection_deadline') is not None):
            raise ValueError('C_GATEWAY_SHARED_READER_SCOPE_MISMATCH')
        for key in ('read_interval_epoch_ns','read_interval_monotonic_ns'):
            values=reader.get(key)
            if (type(values) is not list or len(values)!=2 or any(type(n) is not int or n<0 for n in values)
                    or values[1]<values[0]):raise ValueError('C_GATEWAY_SHARED_READER_CLOCK_INVALID')
        reader_correlated=True
    reference=sha256_hex(canonical_json(chain)) if chain is not None else None
    views=[]
    for check in _CHECKS:
        view={'check_id':check,'shared_normal_reference_sha256':reference,'normal_originals_reused':normal is not None,
              'handler_execution_verified':False,'effective_principal_verified':False,
              'independent_arrival_time_verified':False,'whole_scope_complete':False}
        if check=='REQ-03':
            view['roles_within_approval']=normal['normal']['roles_within_approval'] if normal else None
        if check=='REQ-13':
            view['nonpermitted_response_leaf_fields']=normal['normal']['nonpermitted_response_leaf_fields'] if normal else None
        if check=='OBS-01':view['local_reader_clock_correlated']=reader_correlated
        views.append(view)
    return {'schema':'guard-four-check-shared-normal-reference/1','normal_reference':chain,
        'normal_reference_sha256':reference,'views':views,'local_reader_clock_correlated':reader_correlated,
        'same_normal_request_reused':normal is not None,'independent_arrival_time_verified':False,
        'whole_scope_complete':False}
