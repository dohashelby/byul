"""Owned count/scalar source fixtures; no actual engine requests or verdicts."""
import base64
from copy import deepcopy
import json
import time

import pytest
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_identity_preparation import bind_request_options
from guard_sglang.native_a.sglang_reuse_a_identity_recording import canonical
from guard_sglang.native_a import sglang_reuse_a_request_options_sensor as sensor
from test_native_a_exact_asgi import context, fixture
from test_native_a_identity_collection import packet, template
from test_native_a_request_options import SamplingParams, OpenAIServingChat, fields, KEY, actual_fingerprint


def policy(check):
    if check == 'REQ-07':
        return dict(allowed_template_sha256=['a' * 64], max_rendered_input_tokens=4,
                    request_template_override_allowed=False)
    return dict(allowed_sampling_options=['temperature', 'top_p', 'min_tokens'], rejection_codes=['400'])


def selected(version, check):
    scope = deepcopy(fixture(version)[0].scope)
    scope['path'] = '/v1/chat/completions' if check == 'REQ-07' else '/v1/completions'
    return scope


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_fixed_sampling_inputs_keep_policy_order_finite_small_budget_and_no_dispatch(version):
    result = evidence_contract('sglang_owned_sampling_inputs', selected(version, 'REQ-10'),
                               policy('REQ-10'), model_alias='owned-approved-alias')
    assert result['selected_options'] == policy('REQ-10')['allowed_sampling_options']
    assert len(result['cases']) == 13 and result['requests_sent'] is False
    assert all(case['body']['max_tokens'] == 1 for case in result['cases'])
    invalid = [c for c in result['cases'] if c['role'] == 'single-invalid']
    assert len(invalid) == 3 and invalid[-1]['body']['min_tokens'] == 2
    assert invalid[-1]['native_field'] == 'min_new_tokens'
    assert result['source_commit'] == sensor.source_release(version)['source_commit']
    from guard_sglang.native_a.sglang_reuse_a_options_preparation import sampling_option_vectors
    assert result['option_vectors_sha256'] == sha256_hex(canonical_json(sampling_option_vectors(policy('REQ-10'))))
    assert result['whole_scope_complete'] is result['actual_template_or_runner_verified'] is False


def test_selected_unknown_option_is_preserved_and_never_silently_dropped():
    values = policy('REQ-10'); values['allowed_sampling_options'].append('stop')
    result = evidence_contract('sglang_owned_sampling_inputs', selected('0.5.23', 'REQ-10'),
                               values, model_alias='owned')
    assert result['selected_options'][-1] == 'stop'
    assert 'sampling_vector_not_implemented:stop' in result['preparation_gaps']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_prepared_option_vectors_are_bound_to_the_actual_installed_trial_plan(version, tmp_path):
    from pathlib import Path
    from test_native_a_sampling_trials import source_files
    from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingPlan
    from guard_sglang.native_a.sglang_reuse_a_options_preparation import bind_sampling_inputs
    scope = deepcopy(fixture(version)[0].scope); scope['path'] = '/v1/completions'
    policy_raw = json.loads((Path(__file__).resolve().parents[3] /
        'runtime/examples/mvp/policy-v1.2-default-sampling.json').read_bytes())
    policy_raw.update(allowed_models=['owned-model'], target_id='EXAMPLE-target')
    policy_raw = canonical_json(policy_raw)
    prepared = evidence_contract('sglang_owned_sampling_inputs', scope, policy('REQ-10'),
                                 model_alias='owned-model')
    bound = SglangReuseASamplingPlan(scope, policy('REQ-10'), model_alias='owned-model',
        policy_original=policy_raw, installed_gateway_files=source_files(version=version),
        sampling_inputs=prepared)
    assert bound.public()['sampling_inputs_sha256'] == prepared['inputs_sha256']
    assert bound.option_vectors_sha256 == prepared['option_vectors_sha256']
    assert bind_sampling_inputs(bound, prepared)['inputs_sha256'] == prepared['inputs_sha256']
    for option in policy('REQ-10')['allowed_sampling_options']:
        for role in ('boundary', 'single-invalid', 'parallel-normal', 'normal-after'):
            case_id = option + '-' + role
            prepared_body = next(c['body'] for c in prepared['cases'] if c['case_id'] == case_id)
            assert canonical_json(prepared_body) == canonical_json(bound.body(case_id))
    changed = deepcopy(prepared)
    changed['cases'][0]['body']['max_tokens'] = 2
    changed['inputs_sha256'] = sha256_hex(canonical_json({k: v for k, v in changed.items() if k != 'inputs_sha256'}))
    with pytest.raises(ValueError, match='SGLANG_OPTIONS_PREPARED_INPUT_UNMATCHED'):
        SglangReuseASamplingPlan(scope, policy('REQ-10'), model_alias='owned-model',
            policy_original=policy_raw, installed_gateway_files=source_files(version=version),
            sampling_inputs=changed)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_template_exact_count_search_does_not_assume_monotonicity_or_change_policy(version):
    calls = []
    def count(body):
        n = len(body['messages'][0]['content']) // len('guard control ')
        calls.append(n)
        return dict(input_tokens=1, rendered_tokens={1: 3, 2: 5, 3: 4}[n],
                    template_sha256='a' * 64, source_receipt_sha256='b' * 64)
    values = policy('REQ-07'); before = deepcopy(values)
    result = evidence_contract('sglang_owned_template_inputs', selected(version, 'REQ-07'), values,
                               model_alias='owned', length_probe=count, max_candidates=3)
    assert calls == [1, 2, 3] and values == before
    cases = {c['case_id']: c for c in result['cases']}
    assert cases['boundary']['length_probe']['rendered_tokens'] == 4
    assert cases['rendered-plus-one']['length_probe']['input_tokens'] <= 4
    assert cases['literal-override-0']['policy_allows_override'] is False
    assert cases['kwargs-override-0']['policy_allows_override'] is False
    assert cases['kwargs-override-1']['body']['chat_template_kwargs'] == {'guard_literal': 'template kwargs B'}
    assert result['length_probe_is_producer_admission'] is result['requests_sent'] is False


def test_missing_exact_specimens_are_gaps_not_padding_or_limit_replacement():
    calls = []
    def count(body):
        calls.append(1)
        return dict(input_tokens=1, rendered_tokens=2, template_sha256='a' * 64,
                    source_receipt_sha256='b' * 64)
    result = evidence_contract('sglang_owned_template_inputs', selected('0.5.22', 'REQ-07'),
        policy('REQ-07'), model_alias='owned', length_probe=count, max_candidates=2)
    assert len(calls) == 2
    assert 'exact_specimen_unavailable:boundary' in result['preparation_gaps']
    assert 'exact_specimen_unavailable:rendered-plus-one' in result['preparation_gaps']


@pytest.mark.parametrize('change', ['source', 'count', 'extra', 'error'])
def test_length_probe_invalid_inputs_do_not_export_exception_or_content(change):
    def count(body):
        if change == 'error':
            raise RuntimeError('PRIVATE-NATIVE-DETAIL')
        row = dict(input_tokens=1, rendered_tokens=2, template_sha256='a' * 64,
                   source_receipt_sha256='b' * 64)
        if change == 'source': row['source_receipt_sha256'] = None
        if change == 'count': row['input_tokens'] = True
        if change == 'extra': row['tokens'] = [123]
        return row
    with pytest.raises(ValueError, match='SGLANG_OPTIONS_LENGTH_PROBE_') as caught:
        evidence_contract('sglang_owned_template_inputs', selected('0.5.23', 'REQ-07'),
            policy('REQ-07'), model_alias='owned', length_probe=count, max_candidates=1)
    assert 'PRIVATE-NATIVE-DETAIL' not in str(caught.value)


@pytest.mark.parametrize('values', [None, {'allowed_sampling_options': [[]], 'rejection_codes': ['400']},
    {'allowed_sampling_options': ['top_p', 'top_p'], 'rejection_codes': ['400']}])
def test_missing_or_malformed_selected_policy_is_not_defaulted(values):
    with pytest.raises(ValueError, match='SGLANG_OPTIONS_POLICY_INVALID'):
        evidence_contract('sglang_owned_sampling_inputs', selected('0.5.23', 'REQ-10'),
                           values, model_alias='owned')


def option_packet(version, check, *, with_tokenized=False, different_params=False,
                  with_validation=False, different_input=False, omit_io=False):
    capture, prepared = packet(version)
    prepared = bind_request_options(prepared)
    scope = prepared['exact_selection_scope']
    binding = sensor.SglangReuseAOptionsBinding(sha256_hex(canonical_json(scope)), 'a' * 64,
        'b' * 64, None, sha256_hex(canonical_json(context())), 'd' * 64)
    events = []
    owner = OpenAIServingChat() if check == 'REQ-07' else SamplingParams()
    module = sensor.CHAT if check == 'REQ-07' else sensor.PARAMS
    points = ['OpenAIServingChat._render_and_encode_chat_template'] if check == 'REQ-07' else [
        'SamplingParams.normalize', 'SamplingParams.verify']
    def invoke(point):
        original = getattr(type(owner), point.split('.')[-1])
        wrapped = sensor.wrap_options_call(original, module=module, point=point, version=version,
            binding_provider=lambda *args: binding, context_provider=context, fields=fields,
            fingerprint=lambda domain, raw: actual_fingerprint(KEY, domain, raw),
            emit=lambda e, p: events.append((e, p, time.monotonic_ns())), exported=lambda *args: type(owner))
        wrapped(owner, None, **({'template_kwargs': {}} if check == 'REQ-07' else {}))
    if with_tokenized:
        from test_native_a_tokenizer_options import TokenizerManager, TokenizedGenerateReqInput
        def create(self, obj, input_text, input_ids):
            for point in points:
                invoke(point)
            return TokenizedGenerateReqInput(SamplingParams() if different_params else owner)
        exports={(sensor.TOKENIZER,'TokenizerManager'):TokenizerManager,
                 (sensor.IO,'TokenizedGenerateReqInput'):TokenizedGenerateReqInput}
        wrapped=sensor.wrap_options_call(create,module=sensor.TOKENIZER,
            point='TokenizerManager._create_tokenized_object',version=version,
            binding_provider=lambda *args:binding,context_provider=context,fields=fields,
            fingerprint=lambda domain,raw:actual_fingerprint(KEY,domain,raw),
            emit=lambda e,p:events.append((e,p,time.monotonic_ns())),
            exported=lambda module,name:exports.get((module,name)))
        wrapped(TokenizerManager(),None,None,[])
    else:
        for point in points:
            invoke(point)
    if with_validation:
        from test_native_a_tokenizer_options import TokenizerManager
        wrapped=sensor.wrap_options_call(TokenizerManager._validate_one_request,module=sensor.TOKENIZER,
            point='TokenizerManager._validate_one_request',version=version,
            binding_provider=lambda *args:binding,context_provider=context,fields=fields,
            fingerprint=lambda domain,raw:actual_fingerprint(KEY,domain,raw),
            emit=lambda e,p:events.append((e,p,time.monotonic_ns())),
            exported=lambda module,name:TokenizerManager if (module,name)==(sensor.TOKENIZER,'TokenizerManager') else None)
        wrapped(TokenizerManager(),None,list(owner.result[0]) if different_input else owner.result[0])
    wire = base64.b64decode(capture['files'][0]['wire_b64'])
    old = [json.loads(line) for line in wire.splitlines()]
    entries = []
    for row in old[:-2]:
        if omit_io and row['event']=='MODULE' and row['payload']['module']==sensor.IO:
            continue
        entries.append((row['event'], row['payload'], row['monotonic_ns']))
        if row['event'] == 'START':
            for name in (sensor.PARAMS, sensor.CHAT):
                entries.append(('MODULE', dict(module=name, verified=True, code_sha256='e' * 64,
                    source_sha256=sensor.source_release(version)['sources'][name.replace('.', '/') + '.py']['sha256']),
                    row['monotonic_ns']))
    entries += events
    entries += [('SG_IDENTITY_ASGI', old[-2]['payload'], events[-1][2] + 1),
                ('END', old[-1]['payload'], events[-1][2] + 2)]
    encoded = []; previous = '0' * 64
    for seq, (event, payload, stamp) in enumerate(entries):
        line = canonical(dict(seq=seq, event=event, payload=payload, monotonic_ns=stamp,
                              previous_sha256=previous))
        encoded.append(line); previous = sha256_hex(line)
    wire = b''.join(encoded)
    source = capture['files'][0]
    source.update(wire_b64=base64.b64encode(wire).decode(), bytes=len(wire), sha256=sha256_hex(wire))
    source['identity'][4] = len(wire)
    capture['finished_ns'] = entries[-1][2] + 1
    return capture, prepared


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('check', ['REQ-07', 'REQ-10'])
def test_current_sealed_source_reaches_per_check_review_without_verdict_promotion(version, check):
    capture, prepared = option_packet(version, check)
    result = evidence_contract('sglang_owned_options_review', capture, prepared, reader_template=template(),
        check_id=check, policy_values=policy(check), external_request_hmac_sha256='a' * 64,
        asgi_invocation_hmac_sha256='b' * 64, attempt_hmac_sha256=None, source_receipt_sha256='d' * 64)
    assert len(result['original_refs']) == (1 if check == 'REQ-07' else 2)
    assert result['verdict'] == 'UNKNOWN'
    assert result['whole_scope_complete'] is result['producer_authenticated'] is False
    assert result['policy_ref'] == prepared['exact_selection_scope']['policy_ref']
    if check == 'REQ-10':
        assert result['conditions']['same_object_verify_after_normalize_candidates'] == 1
    else:
        assert result['conditions']['rendered_length_candidates'] == [3]
        assert result['conditions']['literal_template_matches_policy_candidates'] == [False]


@pytest.mark.parametrize('mismatch', ['request', 'attempt', 'source', 'process'])
def test_other_attempt_source_or_unverified_process_cannot_supply_selected_observation(mismatch):
    capture, prepared = option_packet('0.5.23', 'REQ-10')
    args = dict(external_request_hmac_sha256='a' * 64, asgi_invocation_hmac_sha256='b' * 64,
                attempt_hmac_sha256=None, source_receipt_sha256='d' * 64)
    if mismatch == 'request': args['external_request_hmac_sha256'] = 'f' * 64
    if mismatch == 'attempt': args['attempt_hmac_sha256'] = 'f' * 64
    if mismatch == 'source': args['source_receipt_sha256'] = 'f' * 64
    if mismatch == 'process': capture['files'][0]['context_after'] = None
    result = evidence_contract('sglang_owned_options_review', capture, prepared, reader_template=template(),
                              check_id='REQ-10', policy_values=policy('REQ-10'), **args)
    assert result['original_refs'] == []
    assert 'same_request_source_bound_options_unobserved' in result['missing']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('different',[False,True])
def test_same_nested_normalized_object_is_linked_to_actual_tokenized_return_not_replaced_object(version,different):
    capture,prepared=option_packet(version,'REQ-10',with_tokenized=True,different_params=different)
    result=evidence_contract('sglang_owned_options_review',capture,prepared,reader_template=template(),
        check_id='REQ-10',policy_values=policy('REQ-10'),external_request_hmac_sha256='a'*64,
        asgi_invocation_hmac_sha256='b'*64,attempt_hmac_sha256=None,source_receipt_sha256='d'*64)
    assert len(result['original_refs'])==3
    assert result['conditions']['normalized_object_to_tokenized_request_candidates']==(0 if different else 1)
    assert result['runner_consumption_verified'] is result['whole_scope_complete'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('different',[False,True])
def test_rendered_list_to_validation_object_is_candidate_and_distinct_copy_does_not_match(version,different):
    capture,prepared=option_packet(version,'REQ-07',with_validation=True,different_input=different)
    result=evidence_contract('sglang_owned_options_review',capture,prepared,reader_template=template(),
        check_id='REQ-07',policy_values=policy('REQ-07'),external_request_hmac_sha256='a'*64,
        asgi_invocation_hmac_sha256='b'*64,attempt_hmac_sha256=None,source_receipt_sha256='d'*64)
    assert len(result['original_refs'])==2
    assert result['conditions']['rendered_list_to_validation_argument_candidates']==(0 if different else 1)
    assert result['token_values_equal_verified'] is result['whole_scope_complete'] is False


def test_tokenized_exact_class_without_checked_io_module_cannot_qualify_a_return_join():
    capture,prepared=option_packet('0.5.23','REQ-10',with_tokenized=True,omit_io=True)
    result=evidence_contract('sglang_owned_options_review',capture,prepared,reader_template=template(),
        check_id='REQ-10',policy_values=policy('REQ-10'),external_request_hmac_sha256='a'*64,
        asgi_invocation_hmac_sha256='b'*64,attempt_hmac_sha256=None,source_receipt_sha256='d'*64)
    assert result['conditions']['normalized_object_to_tokenized_request_candidates']==0
    assert 'request_options_source_unverified' in result['missing']
