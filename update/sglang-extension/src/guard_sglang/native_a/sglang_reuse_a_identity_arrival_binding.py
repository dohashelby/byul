"""Current same-request Gateway egress -> independent application-read join.

The existing normal Gateway qualifier remains mandatory. This component proves
only its bounded entity-arrival boundary, never native/model output origin,
SSE event semantics, actor grants, device completion or the whole eight cases.
"""
from dataclasses import dataclass,field
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_identity_gateway_collection import review_identity_gateway_case
from .sglang_reuse_a_field_review import gateway_source_candidates
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_entity_arrival import GAPS


@dataclass(frozen=True)
class SglangReuseAEntityArrivalOriginal:
    gateway:bytes=field(repr=False)
    receiver:bytes=field(repr=False)


@dataclass(frozen=True)
class SglangReuseAEntityArrivalCapture:
    version:str
    case_binding_sha256:str
    scope_sha256:str
    gateway_original_sha256:str
    receiver_original_sha256:str
    registration_sha256:str
    gateway_context_sha256:str
    receiver_context_sha256:str
    expected_context_sha256:str
    target_sha256:str
    source_manifest_sha256:str
    clock_receipt_sha256:str
    recipient_receipt_sha256:str
    verification_receipt_sha256:str


IDENTITY={'version','case_id','scope_sha256','case_binding_sha256','key_id_sha256','request_id_sha256','stream'}


def _snapshot(value,role):
    keys={'schema',*IDENTITY,'role','context','source_sha256','source_receipt_sha256','registered_ns','finished_ns','status',
        'records','entity_bytes','prefix_hmac_sha256','complete','gaps','emit_failures','registration_sha256',
        'connection_sha256','content_encoding','boundary','body_content_retained','producer_authenticated','whole_scope_complete'}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-selected-entity-arrival/1'
            or value['version'] not in {'0.5.22','0.5.23'} or value['role']!=role or not _context(value['context'])
            or type(value['case_id']) is not str or type(value['stream']) is not bool
            or any(not _hash(value[k]) for k in ('scope_sha256','case_binding_sha256','key_id_sha256','request_id_sha256',
                'source_sha256','source_receipt_sha256','prefix_hmac_sha256'))
            or not _integer(value['registered_ns'],1) or value['finished_ns'] is not None and not _integer(value['finished_ns'],1)
            or value['status'] is not None and (type(value['status']) is not int or not 100<=value['status']<=599)
            or type(value['complete']) is not bool or not _integer(value['entity_bytes']) or value['entity_bytes']>1048576
            or not _integer(value['emit_failures']) or type(value['records']) is not list or len(value['records'])>256
            or type(value['gaps']) is not list or any(type(g) is not str or g not in GAPS for g in value['gaps'])
            or value['content_encoding']!='identity'
            or value['boundary']!=('Gateway_ChatIO_original_return' if role=='gateway' else 'HTTPResponse_application_read_return')
            or any(value[k] is not False for k in ('body_content_retained','producer_authenticated','whole_scope_complete'))
            or any(not _hash(value[k]) if role=='receiver' else value[k] is not None for k in ('registration_sha256','connection_sha256'))):
        raise ValueError('SGLANG_ENTITY_ARRIVAL_SNAPSHOT_INVALID')
    previous=0;by_offset={}
    for seq,row in enumerate(value['records'],1):
        if (type(row) is not dict or set(row)!={'sequence','entity_bytes','prefix_hmac_sha256'} or type(row['sequence']) is not int
                or row['sequence']!=seq or not _integer(row['entity_bytes']) or not previous<=row['entity_bytes']<=1048576
                or not _hash(row['prefix_hmac_sha256'])
                or row['entity_bytes'] in by_offset and by_offset[row['entity_bytes']]!=row['prefix_hmac_sha256']):
            raise ValueError('SGLANG_ENTITY_ARRIVAL_RECORD_INVALID')
        previous=row['entity_bytes'];by_offset[previous]=row['prefix_hmac_sha256']
    if (previous!=value['entity_bytes'] or value['records'] and value['records'][-1]['prefix_hmac_sha256']!=value['prefix_hmac_sha256']
            or value['complete'] and (value['gaps'] or value['emit_failures'] or value['finished_ns'] is None
                or value['finished_ns']<value['registered_ns'])):
        raise ValueError('SGLANG_ENTITY_ARRIVAL_COMPLETION_INVALID')
    return by_offset


def review_identity_entity_arrival(plan,case_id,field_original,original,*,expected,target_identity=None,verify_capture=None):
    if type(original) is not SglangReuseAEntityArrivalOriginal or any(type(b) is not bytes or not 0<len(b)<=262144
            for b in (original.gateway,original.receiver)):
        raise ValueError('SGLANG_ENTITY_ARRIVAL_ORIGINAL_INVALID')
    row=review_identity_gateway_case(plan,case_id,field_original,expected=expected,target_identity=target_identity)
    gateway=strict_json(original.gateway,limit=262144);receiver=strict_json(original.receiver,limit=262144)
    if type(receiver) is not dict or set(receiver)!={'registration','arrival'}:raise ValueError('SGLANG_ENTITY_ARRIVAL_READER_INVALID')
    client=receiver['arrival'];registration=receiver['registration'];gw_points=_snapshot(gateway,'gateway');rx_points=_snapshot(client,'receiver')
    reg_keys={'schema',*IDENTITY,'context','connection_sha256','http_source_sha256','source_receipt_sha256','registered_ns','nonce_sha256'}
    if (type(registration) is not dict or set(registration)!=reg_keys or registration['schema']!='guard-sglang-independent-reader-registration/1'
            or any(registration.get(k)!=client[k] for k in IDENTITY|{'context','connection_sha256','source_receipt_sha256','registered_ns'})
            or registration['http_source_sha256']!=client['source_sha256'] or not _hash(registration['nonce_sha256'])
            or sha256_hex(canonical_json(registration))!=client['registration_sha256']):
        raise ValueError('SGLANG_ENTITY_ARRIVAL_REGISTRATION_UNMATCHED')
    request=plan.request(case_id);scope=plan.scopes[case_id];scope_sha=sha256_hex(canonical_json(scope))
    reference=dict(case_id=case_id,scope_sha256=scope_sha,gateway_original_sha256=sha256_hex(original.gateway),
        receiver_original_sha256=sha256_hex(original.receiver),registration_sha256=client['registration_sha256'],
        gateway_context_sha256=sha256_hex(canonical_json(gateway['context'])),receiver_context_sha256=sha256_hex(canonical_json(client['context'])),
        expected_context_sha256=sha256_hex(canonical_json(expected)))
    result=dict(schema='guard-sglang-identity-entity-arrival-binding/1',**reference,case_binding_sha256=request.case_binding_sha256,
        entity_arrival_consistent=False,independent_gateway_entity_arrival_qualified=False,gaps=[],
        native_output_origin_verified=False,asgi_send_return_is_arrival=False,network_first_byte_time_verified=False,
        sse_event_semantics_verified=False,whole_scope_complete=False)
    process=lambda c:tuple(c[k] for k in ('boot_sha256','pid_namespace','pid','start_ticks'))
    selected=gateway_source_candidates(gateway_image=plan.probe.get('selected_gateway_image'),version=scope['version'] if plan.probe.get('selected_gateway_image') else None)
    pins=[p['sha256'] for p in selected['sources'] if p['path']=='serving_runtime/gateway/http_handler.py']
    shared={k:gateway[k] for k in IDENTITY}
    identities=(row['gateway_original_consistent'] and row['decision_class']=='gateway_response_id_consistent_only'
        and all(client[k]==v for k,v in shared.items()) and shared['version']==scope['version']
        and shared['case_id']==case_id and shared['scope_sha256']==scope_sha
        and shared['case_binding_sha256']==request.case_binding_sha256 and shared['key_id_sha256']==scope['identity_session_sha256']
        and shared['request_id_sha256']==row['request_id_sha256'] and shared['stream'] is request.stream
        and process(gateway['context'])!=process(client['context'])
        and gateway['status']==client['status']==row['response_status'] and pins==[gateway['source_sha256']])
    complete=(gateway['complete'] and client['complete'] and not gateway['gaps'] and not client['gaps']
        and not gateway['emit_failures'] and not client['emit_failures'])
    equal=(gateway['entity_bytes']==client['entity_bytes'] and gateway['prefix_hmac_sha256']==client['prefix_hmac_sha256']
        and all(gw_points[k]==rx_points[k] for k in set(gw_points)&set(rx_points)))
    if not identities:result['gaps'].append('arrival_request_scope_source_or_independent_process_unmatched')
    if not complete:result['gaps'].append('arrival_original_stream_completion_unobserved')
    if not equal:result['gaps'].append('gateway_entity_independent_read_bytes_unmatched')
    result['entity_arrival_consistent']=bool(identities and complete and equal)
    cap=None
    if result['entity_arrival_consistent'] and verify_capture is not None:
        try:cap=verify_capture(**reference)
        except Exception:pass
    match=(type(cap) is SglangReuseAEntityArrivalCapture and cap.version==scope['version']
        and cap.case_binding_sha256==request.case_binding_sha256 and cap.target_sha256==scope['target_sha256']
        and cap.source_manifest_sha256==scope['source_manifest_sha256']
        and all(getattr(cap,k)==v for k,v in reference.items() if k!='case_id')
        and all(_hash(getattr(cap,k)) for k in ('clock_receipt_sha256','recipient_receipt_sha256','verification_receipt_sha256')))
    result['independent_gateway_entity_arrival_qualified']=bool(match)
    if not match:result['gaps'].append('actual_receiver_source_target_clock_recipient_unqualified')
    result['binding_sha256']=sha256_hex(canonical_json(result))
    return result
