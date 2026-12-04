"""Same-request Python normal-code receipt consumer, not a device/weight claim.

Reuse the actual input transfer/Eager/Python source correspondence algorithm.
Actual code authorization is a separate current trusted input. A source match,
HTTP success, image string or expected HF revision cannot replace that input.
"""
from dataclasses import dataclass
import re

from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_input_consumer import analyze
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_recording_context import _context,_integer


@dataclass(frozen=True)
class SglangReuseAApprovedCodeCapture:
    """Issued only after Main's current target/source/policy/actor verification.

    Approval refers to native SG module bytes in the actual approved image.
    It never fills a missing HF/model revision, approves cached code by path,
    or asserts that tensor/weight bytes or a device operation were consumed.
    No JSON loader or generic boolean permit is provided.
    """
    version: str
    case_binding_sha256: str
    scope_sha256: str
    candidate_sha256: str
    source_original_sha256: str
    image_sha256: str
    runtime_policy_sha256: str
    principal_sha256: str
    approved_source_sha256: str
    verification_receipt_sha256: str


def normal_code_candidates(native, trials, check, values, *, version, scope_sha256, original_sha256):
    """Input must be the independently parsed/pinned native source projection.

    Reanalysis of an archived original keeps that cycle/version scope intact.
    This candidate function cannot qualify its own upstream source or actor.
    """
    if (version not in {'0.5.22','0.5.23'} or not _hash(scope_sha256) or not _hash(original_sha256)
            or type(native) is not dict or type(trials) is not list or not 1 <= len(trials) <= 16):
        raise ValueError('SGLANG_NORMAL_CODE_INPUT_INVALID')
    for trial in trials:
        if (type(trial) is not dict or trial.get('phase') not in {'before','after'}
                or type(trial.get('field_index')) is not int or not 0 <= trial['field_index'] <= 7
                or any(type(trial.get(k)) is not bool for k in ('attempted','normal_shape_verified'))
                or any(not _hash(trial.get(k)) for k in ('rid_hmac_sha256','normal_native_rid_hmac_sha256'))):
            raise ValueError('SGLANG_NORMAL_CODE_TRIAL_INVALID')
    analysis = analyze(native,trials,check,values)
    result = []
    for row in analysis['trials']:
        case_id = str(row['field_index'])+'-'+row['phase']
        transfer = row.get('normal_input_transfer')
        candidates = []
        if transfer is not None:
            for model in transfer.get('model_runner_input_candidates',[]):
                for call in model['selected_python_forward_bindings']['candidates']:
                    # The explicit Eager RETURN -> Python argument relation may
                    # account for a real change of outer runner objects. Never
                    # turn it into token-value/copy/device completion proof.
                    argument_bound = (call['same_input_object_at_runner_boundaries'] is True
                        and call['same_forward_batch_at_runner_boundaries'] is True
                        or call['unique_eager_return_arguments_observed'] is True)
                    if not argument_bound:
                        continue
                    ref=call['runner_source_reference']
                    if (not _hash(call['source_sha256']) or not _hash(call['code_sha256'])
                            or type(call['module']) is not str
                            or re.fullmatch(r'sglang\.srt\.models(?:\.[A-Za-z_][A-Za-z_0-9]*)+',call['module']) is None
                            or len(call['module'])>256
                            or type(call['class_name']) is not str or not call['class_name'].isidentifier()
                            or len(call['class_name'])>256
                            or type(call['source_bytes']) is not int or not 0 < call['source_bytes'] <= 1024**2
                            or not _context(call['process_context'])
                            or not _integer(call['entered_ns']) or not _integer(call['return_event_ns'])
                            or call['entered_ns']>call['return_event_ns']
                            or type(ref) is not dict or set(ref)!={'recording_name','recording_sha256',
                                'recording_bytes','call_seq','return_seq'}
                            or ref['recording_name']!=f"pid-{call['process_context']['pid']}-{call['process_context']['start_ticks']}.jsonl"
                            or not _hash(ref['recording_sha256']) or not _integer(ref['recording_bytes'],1)
                            or not _integer(ref['call_seq']) or not _integer(ref['return_seq'])
                            or ref['call_seq']>=ref['return_seq']):
                        raise ValueError('SGLANG_NORMAL_CODE_CANDIDATE_INVALID')
                    candidates.append({k:call[k] for k in ('module','class_name','source_sha256','source_bytes',
                        'code_sha256','forward_wrapper_depth','runner_source_reference','process_context',
                        'entered_ns','return_event_ns','same_input_object_at_runner_boundaries',
                        'same_forward_batch_at_runner_boundaries','unique_eager_return_arguments_observed')})
        membership=transfer.get('native_membership_binding') if transfer else None
        if membership is not None and (type(membership) is not dict
                or set(membership)!={'scope_sha256','record_sha256','producer_authenticated'}
                or any(not _hash(membership[k]) for k in ('scope_sha256','record_sha256'))
                or membership['producer_authenticated'] is not False):
            raise ValueError('SGLANG_NORMAL_CODE_MEMBERSHIP_INVALID')
        candidate = {'case_id':case_id,'phase':row['phase'],'field_index':row['field_index'],
            'asgi_request_hmac_sha256':row['rid_hmac_sha256'],
            'native_request_hmac_sha256':row['normal_native_rid_hmac_sha256'],
            'normal_shape_reported':row['attempted'] and row['normal_shape_verified'],
            'validation_create_object_correspondence':row['validation_create_object_correspondence'],
            'normal_tokenized_length':transfer.get('tokenizer_input_length') if transfer else None,
            'normal_scheduler_length':transfer.get('scheduler_input_length') if transfer else None,
            'native_membership_binding':membership,
            'normal_input_transfer_gap':row.get('normal_input_transfer_gap'),
            'python_code_candidates':candidates,
            'outer_wrapper_execution_verified':False,'approved_revision_binding_verified':False,
            'actual_worker_consumption_verified':False,'device_execution_verified':False,
            'token_values_equal_verified':False}
        candidate['candidate_sha256']=sha256_hex(canonical_json(candidate))
        result.append(candidate)
    if len({row['case_id'] for row in result}) != len(result):
        raise ValueError('SGLANG_NORMAL_CODE_CASE_REUSED')
    return {'schema':'guard-sglang-normal-code-candidates/1','version':version,
        'scope_sha256':scope_sha256,'source_original_sha256':original_sha256,
        'cases':result,'current_source_authority_verified':False,'producer_authenticated':False,
        'whole_scope_complete':False}


def approved_normal_code_receipt(candidates, *, case_id, case_binding_sha256, expected_image_sha256,
        expected_runtime_policy_sha256, expected_principal_sha256, verify_capture=None):
    """Produce a receipt hash only from a current explicitly qualified code cap.

    Main's verifier must check the full candidate original/reference closure and
    selected native code approval in the real image. In particular, nonzero
    wrapper depth does not assert wrapper approval/execution from an inner call.
    The verifier must retain that distinction in its source/approval receipt.
    """
    if (type(candidates) is not dict or candidates.get('schema') != 'guard-sglang-normal-code-candidates/1'
            or candidates.get('version') not in {'0.5.22','0.5.23'}
            or not _hash(candidates.get('scope_sha256'))
            or not _hash(candidates.get('source_original_sha256'))
            or any(not _hash(value) for value in (case_binding_sha256,expected_image_sha256,
                 expected_runtime_policy_sha256,expected_principal_sha256))
            or verify_capture is not None and not callable(verify_capture)):
        raise ValueError('SGLANG_NORMAL_CODE_RECEIPT_INPUT_INVALID')
    selected=[row for row in candidates['cases'] if row['case_id']==case_id]
    if len(selected) != 1:
        raise ValueError('SGLANG_NORMAL_CODE_CASE_UNMATCHED')
    row=selected[0]
    actual={k:v for k,v in row.items() if k!='candidate_sha256'}
    if row['candidate_sha256'] != sha256_hex(canonical_json(actual)):
        raise ValueError('SGLANG_NORMAL_CODE_CANDIDATE_CHANGED')
    output={'schema':'guard-sglang-approved-normal-code-receipt/1','case_id':case_id,
        'candidate_sha256':row['candidate_sha256'],'case_binding_sha256':case_binding_sha256,
        'normal_code_receipt_sha256':None,'normal_code_bound_to_approval':False,
        'device_execution_verified':False,'weight_revision_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False,'gaps':[]}
    if (not row['normal_shape_reported'] or not row['validation_create_object_correspondence']
            or row['normal_input_transfer_gap'] is not None or not row['python_code_candidates']):
        output['gaps'].append('normal_code_same_request_python_correspondence_unobserved')
        return output
    capture=None
    if verify_capture is not None:
        try:
            capture=verify_capture(case_id=case_id,case_binding_sha256=case_binding_sha256,
                candidate_sha256=row['candidate_sha256'],source_original_sha256=candidates['source_original_sha256'])
        except Exception:
            pass
    if type(capture) is not SglangReuseAApprovedCodeCapture:
        output['gaps'].append('normal_code_current_image_source_actor_policy_capture_unqualified')
        return output
    if (capture.version!=candidates['version']
            or capture.case_binding_sha256!=case_binding_sha256 or capture.scope_sha256!=candidates['scope_sha256']
            or capture.candidate_sha256!=row['candidate_sha256'] or capture.image_sha256!=expected_image_sha256
            or capture.source_original_sha256!=candidates['source_original_sha256']
            or capture.runtime_policy_sha256!=expected_runtime_policy_sha256
            or capture.principal_sha256!=expected_principal_sha256
            or not _hash(capture.approved_source_sha256) or not _hash(capture.verification_receipt_sha256)
            or {call['source_sha256'] for call in row['python_code_candidates']}!={capture.approved_source_sha256}):
        raise ValueError('SGLANG_NORMAL_CODE_APPROVAL_BINDING_INVALID')
    receipt={'version':capture.version,'source_original_sha256':capture.source_original_sha256,
        'case_binding_sha256':case_binding_sha256,'scope_sha256':candidates['scope_sha256'],
        'candidate_sha256':row['candidate_sha256'],'image_sha256':capture.image_sha256,
        'approved_native_source_sha256':capture.approved_source_sha256,
        'runtime_policy_sha256':capture.runtime_policy_sha256,'principal_sha256':capture.principal_sha256,
        'verification_receipt_sha256':capture.verification_receipt_sha256,
        'qualification':'actual normal native Python code bound to supplied current image/source authorization; no HF revision, weights, tokens or device claim'}
    output.update(normal_code_bound_to_approval=True,normal_code_receipt_sha256=sha256_hex(canonical_json(receipt)),
                  receipt=receipt)
    return output
