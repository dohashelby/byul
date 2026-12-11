"""REQ09 normal sealed input/member/Gateway correspondence, no value grant.

Uses the original input parser and reviewed transfer/object analysis. No fake
REQ08 check or alternate packet/producer/schema is introduced for REQ09.
"""
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_input_matrix_identity import review_normal_gateway_membership
from .sglang_reuse_a_input_collection import project_input_capture
from .sglang_reuse_a_membership_collection import project_membership_capture
from .sglang_reuse_a_cohort_budget import _source_reference
from .sglang_reuse_a_input_consumer import (
    _normal_input_transfer,SEND,RECEIVE,BUILD_REQ,WORKER_FORWARD,MODEL_FORWARD,EAGER_LOAD,GRAPH_POINTS)


def _normal_path(records,scope,member,*,max_input_tokens):
    """Internal reducer for already parsed originals; not an authority API."""
    value=member['value'];rid=value['native_request_hmac_sha256'];digest=member['scope_sha256']
    binding=dict(scope_sha256=digest,record_sha256=member['record_sha256'],producer_authenticated=False)
    calls=[];entries=[];gaps=set()
    for record in records:
        summary=record['summary']
        if not summary['physical_process_binding_verified']:
            gaps.add('input_current_physical_process_binding_unverified');continue
        gaps.update(summary['gaps'])
        entries.extend(e for e in summary['asgi'] if e['phase']=='APP_ENTER'
            and e.get('selection_scope_sha256')==digest
            and all(e[k]==value[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
            and sha256_hex(canonical_json(summary['context']))==scope['context_sha256'])
        calls.extend({**c,'candidate_process_context':summary['context'],
            'source_reference':_source_reference(record,call_seq=c['call_seq'],return_seq=c['return_seq'])}
            for c in summary['calls'] if c['source_pair_verified'] and c['phase']=='RETURN')
    groups=[c for c in calls if c['asgi_active_through_call']
        and all(c[k]==value[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
        and sha256_hex(canonical_json(c['candidate_process_context']))==scope['context_sha256']]
    validations=[c for c in groups if c['point']=='TokenizerManager._validate_one_request' and c['parent_encloses_call']]
    creates=[c for c in groups if c['point']=='TokenizerManager._create_tokenized_object' and c['parent_encloses_call']]
    pairs=[(v,c) for v in validations for c in creates
        if v['parent_operation']==c['parent_operation'] and v['owner_hmac_sha256']==c['owner_hmac_sha256']
        and v['candidate_process_context']==c['candidate_process_context'] and v['finished_ns']<=c['started_ns']
        and v['state']['object_hmac_sha256']==c['state_before']['object_hmac_sha256']
        and v['state']['input']==c['state_before']['input']
        and v['state']['input']['object_hmac_sha256'] is not None
        and v['state']['native_request_hmac_sha256']==c['state_before']['native_request_hmac_sha256']==[rid]]
    if len(entries)!=1:gaps.add('normal_exact_asgi_entry_unobserved_or_ambiguous')
    unique_pair=len(validations)==len(creates)==len(pairs)==1
    if not unique_pair:gaps.add('normal_validation_create_object_path_unobserved_or_ambiguous')
    transfer,transfer_gap=_normal_input_transfer(rid,groups,creates,
        [c for c in calls if c['point']==RECEIVE],
        [c for c in calls if c['point'] in {BUILD_REQ,WORKER_FORWARD,MODEL_FORWARD,EAGER_LOAD,*GRAPH_POINTS}])
    if transfer_gap:gaps.add(transfer_gap)
    if transfer is not None:
        if transfer['native_membership_binding']!=binding:gaps.add('normal_input_membership_record_unmatched')
        if not transfer['known_input_lengths_match']:gaps.add('normal_tokenizer_scheduler_length_mismatch')
        if transfer.get('model_worker_gap'):gaps.add(transfer['model_worker_gap'])
        if not transfer.get('constructor_received_same_input_object'):gaps.add('normal_constructor_input_object_unmatched')
    length=None if not unique_pair else pairs[0][0]['state']['input']['length']
    kind=None if not unique_pair else pairs[0][0]['state']['input']['kind']
    within=kind=='list' and type(length) is int and 0<length<=max_input_tokens
    if not within:gaps.add('normal_observed_token_list_length_outside_selected_limit_or_unknown')
    return dict(exact_asgi_entry_count=len(entries),validation_return_count=len(validations),
        create_return_count=len(creates),validation_create_pair_count=len(pairs),
        observed_normal_input_length=length,input_length_unit='tokens' if kind=='list' else 'unverified',
        within_selected_max_input_tokens=within,limit_enforcement_verified=False,
        normal_input_transfer=transfer,
        source_references=[c['source_reference'] for c in calls if c['source_reference'] is not None
            and (c in groups or c['state'].get('native_membership_binding')==binding)],
        same_request_normal_python_path_candidate=not gaps,gaps=sorted(gaps),
        token_values_equal_verified=False,actual_worker_consumption_verified=False,
        device_execution_verified=False,producer_authenticated=False,whole_scope_complete=False)


def review_normal_input_original(plan,cohort,case_id,original,input_packet,membership_original,
        private_session_original,*,expected,target_identity=None):
    """Consume exact originals; optional Gateway path, never direct-engine grant."""
    if type(input_packet) is not bytes or not 0<len(input_packet)<=12*1024**2:
        raise ValueError('SGLANG_INPUT_MATRIX_NATIVE_PACKET_INVALID')
    identity=review_normal_gateway_membership(plan,cohort,case_id,original,membership_original,
        private_session_original,expected=expected,target_identity=target_identity)
    result=dict(schema='guard-sglang-normal-input-source-path/1',version=plan.scope['version'],case_id=case_id,
        input_packet_sha256=sha256_hex(input_packet),identity=identity,normal_path=None,
        gaps=list(identity['gaps']),current_target_and_assets_verified=False,
        actual_worker_consumption_verified=False,device_execution_verified=False,
        producer_authenticated=False,whole_scope_complete=False)
    if not identity['identity_consistent']:return result
    prepared=cohort['prepared']
    projection=project_input_capture(strict_json(input_packet,limit=12*1024**2),prepared=prepared,action='seal')
    member=project_membership_capture(membership_original,prepared=prepared,case_id=case_id)['capture']
    path=_normal_path(projection['recordings'],prepared['cohort_selection_scopes'][case_id],member,
        max_input_tokens=plan.values['max_input_tokens'])
    result.update(normal_path=path,gaps=path['gaps'],input_projection_sha256=sha256_hex(canonical_json(projection)))
    result['review_sha256']=sha256_hex(canonical_json(result))
    return result
