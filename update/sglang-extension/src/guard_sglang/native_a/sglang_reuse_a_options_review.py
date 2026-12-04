"""Per-check review of the current sealed private source capture.

This is an explicit SGLang analysis entry, not a new common judge or producer
registration. Source-qualified Python boundaries stay separate from policy
decisions, final token values, independent recipients and device consumption.
"""
from guard.models import canonical_json, sha256_hex
from .sglang_reuse_a_identity_collection import identity_capture_contract
from .sglang_reuse_a_options_preparation import _policy
from .sglang_reuse_a_send_wait import _hash


def review_options_capture(packet, prepared, *, reader_template, check_id, policy_values,
                           external_request_hmac_sha256, asgi_invocation_hmac_sha256,
                           attempt_hmac_sha256, source_receipt_sha256):
    values = _policy(check_id, policy_values)
    if (any(not _hash(v) for v in (external_request_hmac_sha256,
                                  asgi_invocation_hmac_sha256, source_receipt_sha256))
            or attempt_hmac_sha256 is not None and not _hash(attempt_hmac_sha256)
            or prepared.get('request_options_enabled') is not True):
        raise ValueError('SGLANG_OPTIONS_REVIEW_SELECTION_INVALID')
    # Existing packet parser revalidates full wire, source files, private key
    # metadata, settings, bounds, process contexts, mode and recording closure.
    capture = identity_capture_contract(prepared, reader_template=reader_template,
                                        action='seal')['project'](packet)
    selection = prepared['exact_selection_scope']
    if selection is None:
        raise ValueError('SGLANG_OPTIONS_REVIEW_SELECTION_INVALID')
    wanted = {
        'external_request_hmac_sha256': external_request_hmac_sha256,
        'asgi_invocation_hmac_sha256': asgi_invocation_hmac_sha256,
        'attempt_hmac_sha256': attempt_hmac_sha256,
        'source_receipt_sha256': source_receipt_sha256,
    }
    pairs, originals = [], []
    for record in capture['recordings']:
        summary = record['summary']
        eligible = (summary['recording_closed'] is True
                    and summary['physical_process_binding_verified'] is True)
        for pair in summary.get('request_options', {}).get('pairs', []):
            if (eligible and pair.get('source_pair_verified') is True
                    and all(pair[k] == v for k, v in wanted.items())):
                pairs.append(pair)
                originals.append({'name': record['name'], 'sha256': record['sha256'],
                                  'call_seq': pair['call_seq'], 'return_seq': pair['return_seq']})
    conditions, missing = {}, []
    if check_id == 'REQ-07':
        rendered = [p for p in pairs if p['state']['kind'] == 'renderer' and p['phase'] == 'RETURN']
        literal = [p for p in rendered if p['state']['template_candidate']['kind'] == 'literal_jinja_string']
        conditions['selected_python_renderer_return_count'] = len(rendered)
        conditions['literal_template_digest_candidates'] = sorted({p['state']['template_candidate']['sha256'] for p in literal})
        conditions['literal_template_matches_policy_candidates'] = [
            digest in values['allowed_template_sha256']
            for digest in conditions['literal_template_digest_candidates']]
        conditions['rendered_length_candidates'] = [p['render_result']['token_count']
                                                   for p in rendered if p['render_result'] is not None]
        validated = [p for p in pairs if p['point']=='TokenizerManager._validate_one_request'
                     and p['phase']=='RETURN']
        conditions['rendered_list_to_validation_argument_candidates'] = sum(any(
            render['render_result'] is not None
            and render['context']==validation['context']
            and render['return_seq']<validation['call_seq']
            and render['render_result']['list_object_hmac_sha256']==validation['state']['argument_input']['object_hmac_sha256']
            for render in rendered) for validation in validated)
        if len(rendered) != 1:
            missing.append('selected_renderer_return_not_unique')
        missing.extend(['selected_template_identity_and_approval_unverified',
                        'rendered_values_to_actual_consumed_input_unverified',
                        'boundary_plus_one_and_override_decisions_uncollected'])
    else:
        normalized = [p for p in pairs if p['point'] == 'SamplingParams.normalize' and p['phase'] == 'RETURN']
        verified = [p for p in pairs if p['point'] == 'SamplingParams.verify' and p['phase'] == 'RETURN']
        conditions['selected_python_normalize_return_count'] = len(normalized)
        conditions['selected_python_verify_return_count'] = len(verified)
        # Do not combine methods on different SamplingParams objects or files.
        identities = {(p['owner_hmac_sha256'], canonical_json(p['context'])) for p in normalized}
        conditions['same_object_verify_after_normalize_candidates'] = sum(
            any((p['owner_hmac_sha256'], canonical_json(p['context'])) in identities
                and p['owner_hmac_sha256'] == q['owner_hmac_sha256'] and p['context'] == q['context']
                and q['return_seq'] < p['call_seq'] for q in normalized) for p in verified)
        conditions['normalized_scalar_candidates'] = [p['state']['scalars'] for p in normalized]
        tokenized = [p for p in pairs if p['point']=='TokenizerManager._create_tokenized_object'
                     and p['phase']=='RETURN' and p['state']['returned_class_verified'] is True]
        conditions['normalized_object_to_tokenized_request_candidates'] = sum(any(
            normalize['owner_hmac_sha256']==created['state']['returned_sampling_params_object_hmac_sha256']
            and normalize['context']==created['context']
            and created['call_seq']<normalize['call_seq']<normalize['return_seq']<created['return_seq']
            for normalize in normalized) for created in tokenized)
        if len(normalized) != 1 or len(verified) != 1:
            missing.append('selected_normalize_or_verify_return_not_unique')
        missing.extend(['normalized_fields_to_actual_worker_consumption_unverified',
                        'policy_rejection_and_downstream_nonarrival_uncollected',
                        'parallel_and_after_normal_results_uncollected',
                        'structured_schema_tools_support_and_policy_probe_required'])
    if not pairs:
        missing.append('same_request_source_bound_options_unobserved')
    return {
        'schema': 'guard-sglang-owned-options-review/1', 'check_id': check_id,
        'version': prepared['version'], 'scope_sha256': sha256_hex(canonical_json(selection)),
        'plan_ref': selection['plan_ref'], 'policy_ref': selection['policy_ref'],
        'environment_ref': selection['environment_ref'], 'attempt_id': selection['attempt_id'],
        'target_sha256': selection['target_sha256'], 'binding_sha256': selection['binding_sha256'],
        'source_manifest_sha256': selection['source_manifest_sha256'],
        'policy_values_sha256': sha256_hex(canonical_json(values)),
        'capture_sha256': sha256_hex(canonical_json(packet)),
        'selected_identity': wanted, 'original_refs': originals, 'conditions': conditions,
        'missing': sorted(set(missing) | set(capture['gaps'])),
        'current_target_and_assets_verified': False, 'producer_authenticated': False,
        'runner_consumption_verified': False, 'token_values_equal_verified': False,
        'collection_complete': False, 'whole_scope_complete': False,
        'verdict': 'UNKNOWN', 'reason': 'LIMITED_PYTHON_BOUNDARY_EVIDENCE',
    }
