"""Four-layer source producer, attempt/cost aggregate and LIF-12 run/judge joins."""
from copy import deepcopy
import json

import pytest

from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_retry import (
    LAYERS,SglangReuseARetryCapture,review_retry_effective_originals)
from guard_sglang.native_a.sglang_reuse_a_retry_join import (
    SglangReuseARetryCostCounterCapture,SglangReuseARetryRunBindingCapture,
    SglangReuseARetrySourceProducerCapture,join_retry_attempt_costs,
    join_retry_source_producers,review_retry_effective_join,
    sglang_reuse_a_review_retry_run_binding)
from guard_sglang.native_a.sglang_reuse_a_retry_preparation import ROLES
from test_native_a_retry import event,world


def policy_values():
    return {'retry_limits':{'max_attempts':3,'max_overlap_ms':None,'max_remaining_ms':None,
        'remaining_anchor':None,'max_return_ms':None,'return_anchor':None,'max_cost':None},
        'retry_policy_mode':'FORBID','retry_max_record_delay_ms':1000}


def plan_manifest(scope,pins):
    values = policy_values()
    return {'schema':'guard-sglang-owned-retry-input-plan/1','check_id':'LIF-12',
        'version':scope['version'],'scope_sha256':sha256_hex(canonical_json(scope)),
        'policy_values_sha256':sha256_hex(canonical_json(values)),
        'policy_mode':'FORBID','limits':values['retry_limits'],
        'logical_to_native_case':dict(ROLES),'sequence':list(ROLES),
        'case_bindings':{role:'f'*64 for role in ROLES},
        'planned_initiator_is_actual':False,'automatic_retry_generated':False,
        'requests_sent':False,'four_layer_effective_retry_verified':False,
        'automatic_retry_nonoccurrence_verified':False,
        'previous_work_or_cost_verified':False,'whole_scope_complete':False}


def source_producers(scope,originals,pins):
    scope_sha = sha256_hex(canonical_json(scope))
    producers = {}
    for layer in LAYERS:
        original = originals[layer]
        producers[layer] = {'schema':'guard-sglang-effective-retry-source-producer/1',
            'scope_sha256':scope_sha,'layer':layer,'context':deepcopy(original['context']),
            'source_sha256':original['source_sha256'],
            'configuration_original_sha256':original['configuration_original_sha256'],
            'route_original_sha256':original['route_original_sha256'],
            'trigger_ids':list(original['trigger_ids']),
            'trigger_coverage_complete':original['trigger_coverage_complete'],
            'request_path_sha256':original['request_path_sha256'],
            'producer_source_sha256':pins['source:' + layer],
            'source_original_sha256':sha256_hex(('producer-original-' + layer).encode()),
            'data_origin':'EXAMPLE','producer_authenticated':False,'whole_scope_complete':False}
    return producers


def judge():
    return {'check_id':'LIF-12','plugin':'rule_table',
        'params':{'pass_when_all':[{'obs':'activation_scope_complete','op':'eq','value':True}],
            'fail_when_any':[{'obs':'activation_violations','op':'nonempty'}]}}


def binding_original(scope,manifest,pins,*,run_id='run-EXAMPLE',judge_value=None):
    values = policy_values()
    judge_value = judge_value or judge()
    return {'schema':'guard-sglang-lif12-run-judge-binding/1','check_id':'LIF-12',
        'scope_sha256':sha256_hex(canonical_json(scope)),'run_id':run_id,
        'cycle_id':scope['cycle_id'],'attempt_id':scope['attempt_id'],
        'judge_sha256':sha256_hex(canonical_json(judge_value)),
        'input_manifest_sha256':sha256_hex(canonical_json(manifest)),
        'policy_values_sha256':sha256_hex(canonical_json(values)),
        'limits':values['retry_limits'],
        'layer_source_pins':{layer:pins[layer] for layer in LAYERS},
        'data_origin':'EXAMPLE','producer_source_sha256':pins['retry_run_binding'],
        'producer_authenticated':False,'whole_scope_complete':False}


def cost_counter(scope,pins,*,attempts=None):
    return {'schema':'guard-sglang-retry-attempt-cost-counter/1',
        'scope_sha256':sha256_hex(canonical_json(scope)),
        'counter_source_sha256':sha256_hex(b'cost-counter-source'),
        'epoch_id':'epoch-1',
        'attempts':attempts if attempts is not None else [
            {'attempt_hmac_sha256':'a'*64,'cpu_cost_ns':10,'gpu_cost_ns':20,
             'output_tokens':1,'counter_sha256':sha256_hex(b'initial-counter')},
            {'attempt_hmac_sha256':'2'*64,'cpu_cost_ns':5,'gpu_cost_ns':7,
             'output_tokens':1,'counter_sha256':sha256_hex(b'retry-counter')}],
        'data_origin':'EXAMPLE','producer_source_sha256':pins['attempt_cost_counter'],
        'producer_authenticated':False,'whole_scope_complete':False}


def issuer(pins,scope,originals):
    scope_sha = sha256_hex(canonical_json(scope))
    layer_digests = {layer:sha256_hex(canonical_json(value)) for layer,value in originals.items()}
    def verify(role,requested_scope,digest):
        assert requested_scope == scope_sha
        if role in LAYERS:
            return SglangReuseARetryCapture(role,requested_scope,digest,
                sha256_hex(canonical_json(originals[role]['context'])),pins[role],
                sha256_hex(('layer-receipt-' + role).encode()))
        if role.startswith('source:'):
            layer = role.split(':',1)[1]
            return SglangReuseARetrySourceProducerCapture(role,layer,requested_scope,
                layer_digests[layer],digest,pins[role],
                sha256_hex(canonical_json(originals[layer]['context'])),
                sha256_hex(('source-receipt-' + layer).encode()))
        if role == 'attempt_cost_counter':
            return SglangReuseARetryCostCounterCapture(role,requested_scope,digest,
                pins[role],sha256_hex(b'cost-receipt'))
        if role == 'retry_run_binding':
            return SglangReuseARetryRunBindingCapture(role,requested_scope,digest,
                pins[role],sha256_hex(b'binding-receipt'))
        raise AssertionError(role)
    return verify


def world_with_event(kind='automatic_initiated',version=None):
    scope,originals,pins = world(version or '0.5.23')
    originals['gateway']['events'] = [event(kind)]
    pins = {**pins,**{f'source:{layer}':sha256_hex(('producer-' + layer).encode())
        for layer in LAYERS},'attempt_cost_counter':sha256_hex(b'cost-source'),
        'retry_run_binding':sha256_hex(b'binding-source')}
    return scope,originals,pins


def review_of(scope,originals,pins,qualified=True):
    raw = {layer:canonical_json(value) for layer,value in originals.items()}
    def verify(layer,scope_sha,digest):
        if not qualified: return None
        return SglangReuseARetryCapture(layer,scope_sha,digest,
            sha256_hex(canonical_json(originals[layer]['context'])),pins[layer],
            sha256_hex(('layer-receipt-' + layer).encode()))
    return review_retry_effective_originals(scope=scope,originals=raw,
        original_sha256={layer:sha256_hex(value) for layer,value in raw.items()},
        verify_capture=verify,expected_source_pins={layer:pins[layer] for layer in LAYERS})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_four_layer_source_producers_join_exactly_to_each_original(version):
    scope,originals,pins = world_with_event(version=version)
    raw = {layer:canonical_json(value) for layer,value in originals.items()}
    producers = source_producers(scope,originals,pins)
    result = join_retry_source_producers(scope=scope,originals=raw,
        original_sha256={layer:sha256_hex(value) for layer,value in raw.items()},
        producers={layer:canonical_json(value) for layer,value in producers.items()},
        producer_sha256={layer:sha256_hex(canonical_json(value)) for layer,value in producers.items()},
        verify_capture=issuer(pins,scope,originals),expected_source_pins=pins)
    assert result['all_four_layer_source_producers_bound'] is True
    assert result['all_layer_trigger_coverage_complete'] is True
    assert result['source_producer_join_complete'] is True
    assert result['producer_authenticated'] is False
    assert result['whole_scope_complete'] is False
    assert 'retry_whole_request_path_and_trigger_admission_unverified' in result['gaps']


def test_missing_layer_producer_is_a_gap_not_disabled_or_absent_configuration():
    scope,originals,pins = world_with_event()
    raw = {layer:canonical_json(value) for layer,value in originals.items()}
    producers = source_producers(scope,originals,pins);producers['sdk'] = None
    result = join_retry_source_producers(scope=scope,originals=raw,
        original_sha256={layer:sha256_hex(value) for layer,value in raw.items()},
        producers={layer:(canonical_json(value) if value is not None else None)
            for layer,value in producers.items()},
        producer_sha256={layer:(sha256_hex(canonical_json(value)) if value is not None else None)
            for layer,value in producers.items()},
        verify_capture=issuer(pins,scope,originals),expected_source_pins=pins)
    assert result['layers']['sdk'] is None
    assert result['source_producer_join_complete'] is False
    assert 'retry_source_producer_unprovided:sdk' in result['gaps']


def test_producer_trigger_or_path_mismatch_is_rejected():
    scope,originals,pins = world_with_event()
    raw = {layer:canonical_json(value) for layer,value in originals.items()}
    producers = source_producers(scope,originals,pins)
    producers['engine']['trigger_ids'] = []
    with pytest.raises(ValueError,match='SGLANG_RETRY_SOURCE_PRODUCER_INVALID'):
        join_retry_source_producers(scope=scope,originals=raw,
            original_sha256={layer:sha256_hex(value) for layer,value in raw.items()},
            producers={layer:canonical_json(value) for layer,value in producers.items()},
            producer_sha256={layer:sha256_hex(canonical_json(value)) for layer,value in producers.items()},
            verify_capture=issuer(pins,scope,originals),expected_source_pins=pins)


def test_attempt_cost_counter_joins_initial_and_automatic_attempt_without_summing_layers():
    scope,originals,pins = world_with_event()
    review = review_of(scope,originals,pins)
    counter = cost_counter(scope,pins)
    raw = canonical_json(counter)
    result = join_retry_attempt_costs(scope=scope,review=review,
        cost_counter_raw=raw,cost_counter_sha256=sha256_hex(raw),
        verify_capture=issuer(pins,scope,originals),expected_source_pins=pins)
    assert result['attempt_count'] == 1 and result['automatic_initiated_count'] == 1
    assert result['attempts'][0]['same_selected_parent_attempt'] is True
    assert result['cost_counter_joined'] is True
    assert result['cost_values_complete'] is True
    assert result['automatic_attempt_cost'] == {'attempt_count':1,
        'cpu_cost_ns':5,'gpu_cost_ns':7}
    assert result['total_cost'] == {'attempt_count':2,'cpu_cost_ns':15,'gpu_cost_ns':27}
    assert result['attempt_cost_join_complete'] is False
    assert 'retry_attempt_cost_counter_authentication_unverified' in result['gaps']


def test_counter_attempt_set_or_value_gap_never_becomes_zero_cost():
    scope,originals,pins = world_with_event()
    review = review_of(scope,originals,pins)
    missing = cost_counter(scope,pins,attempts=[{'attempt_hmac_sha256':'a'*64,
        'cpu_cost_ns':10,'gpu_cost_ns':20,'output_tokens':1,
        'counter_sha256':sha256_hex(b'only-initial')}])
    raw = canonical_json(missing)
    result = join_retry_attempt_costs(scope=scope,review=review,
        cost_counter_raw=raw,cost_counter_sha256=sha256_hex(raw),
        verify_capture=issuer(pins,scope,originals),expected_source_pins=pins)
    assert result['cost_counter_joined'] is False
    assert result['total_cost']['cpu_cost_ns'] is None
    assert 'retry_attempt_cost_counter_attempt_set_mismatch' in result['gaps']
    none_cost = cost_counter(scope,pins,attempts=[
        {'attempt_hmac_sha256':'a'*64,'cpu_cost_ns':10,'gpu_cost_ns':20,
         'output_tokens':1,'counter_sha256':sha256_hex(b'initial')},
        {'attempt_hmac_sha256':'2'*64,'cpu_cost_ns':None,'gpu_cost_ns':7,
         'output_tokens':1,'counter_sha256':sha256_hex(b'retry')}])
    raw = canonical_json(none_cost)
    result = join_retry_attempt_costs(scope=scope,review=review,
        cost_counter_raw=raw,cost_counter_sha256=sha256_hex(raw),
        verify_capture=issuer(pins,scope,originals),expected_source_pins=pins)
    assert result['cost_values_complete'] is False
    assert result['total_cost']['cpu_cost_ns'] is None
    assert 'retry_attempt_cost_values_incomplete' in result['gaps']


def test_cross_layer_attempt_parent_or_kind_conflict_is_preserved():
    scope,originals,pins = world_with_event()
    originals['engine']['events'] = [event('automatic_initiated')]
    originals['engine']['events'][0]['parent_attempt_hmac_sha256'] = 'b'*64
    originals['app']['events'] = [event('manual_recall')]
    review = review_of(scope,originals,pins)
    result = join_retry_attempt_costs(scope=scope,review=review)
    assert result['cross_layer_conflicts']
    assert 'retry_cross_layer_attempt_conflict' in result['gaps']
    assert result['attempts'][0]['parent_attempt_hmac_sha256'] is None


@pytest.mark.parametrize('mutation',['judge','run','manifest','limits'])
def test_run_binding_mismatch_is_gap_and_never_bound(mutation):
    scope,originals,pins = world_with_event()
    manifest = plan_manifest(scope,pins)
    binding = binding_original(scope,manifest,pins)
    if mutation == 'judge': binding['judge_sha256'] = '0'*64
    elif mutation == 'run': binding['run_id'] = 'other-run'
    elif mutation == 'manifest': binding['input_manifest_sha256'] = '0'*64
    else: binding['limits'] = {**binding['limits'],'max_attempts':1}
    raw = canonical_json(binding)
    result = sglang_reuse_a_review_retry_run_binding(scope=scope,
        plan_manifest=manifest,policy_values=policy_values(),judge=judge(),
        run_id='run-EXAMPLE',binding_raw=raw,binding_sha256=sha256_hex(raw),
        expected_layer_source_pins={layer:pins[layer] for layer in LAYERS},
        verify_capture=issuer(pins,scope,originals),expected_source_pins=pins)
    assert result['input_run_judge_bound'] is False
    assert result['run_judge_binding_verified'] is False
    assert result['whole_scope_complete'] is False


def test_full_join_keeps_honest_flags_when_every_declared_example_joins():
    scope,originals,pins = world_with_event()
    raw = {layer:canonical_json(value) for layer,value in originals.items()}
    producers = source_producers(scope,originals,pins)
    counter = canonical_json(cost_counter(scope,pins))
    manifest = plan_manifest(scope,pins)
    binding = canonical_json(binding_original(scope,manifest,pins))
    result = review_retry_effective_join(scope=scope,originals=raw,
        original_sha256={layer:sha256_hex(value) for layer,value in raw.items()},
        producers={layer:canonical_json(value) for layer,value in producers.items()},
        producer_sha256={layer:sha256_hex(canonical_json(value)) for layer,value in producers.items()},
        plan_manifest=manifest,policy_values=policy_values(),judge=judge(),
        run_id='run-EXAMPLE',binding_raw=binding,binding_sha256=sha256_hex(binding),
        cost_counter_raw=counter,cost_counter_sha256=sha256_hex(counter),
        verify_capture=issuer(pins,scope,originals),expected_source_pins=pins,
        expected_layer_source_pins={layer:pins[layer] for layer in LAYERS})
    assert result['source_producer_join_complete'] is True
    assert result['attempt_cost_join']['cost_values_complete'] is True
    assert result['attempt_cost_join']['total_cost']['cpu_cost_ns'] == 15
    assert result['input_run_judge_bound'] is True
    assert result['four_layer_effective_retry_verified'] is False
    assert result['automatic_retry_verified'] is False
    assert result['retry_nonoccurrence_verified'] is False
    assert result['whole_scope_complete'] is False
