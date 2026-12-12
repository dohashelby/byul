"""Request-owned all-device/lease producer join and per-scope deadline binding."""
from copy import deepcopy
import json

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_a.sglang_reuse_a_termination import (
    SglangReuseATerminationCapture,
    sglang_reuse_a_validate_termination_scope,
)
from guard_sglang.native_a.sglang_reuse_a_termination_join import (
    DEADLINE_INPUTS, DEADLINE_SCOPES,
    sglang_reuse_a_join_request_termination_producers,
    sglang_reuse_a_judge_binding_sha256,
    sglang_reuse_a_review_request_termination_completion,
    sglang_reuse_a_review_termination_scope_deadlines,
)
from test_native_a_termination import example


def scope_and_context(version='0.5.23',mode='normal'):
    scope,_,_,_,_ = example(version,mode)
    return scope


def device_work(scope,index,pins,*,coverage=None,kind='compute'):
    role = 'device_work:' + str(index)
    context = deepcopy(scope['worker_context'])
    return {'schema':'guard-sglang-request-all-device-work-producer/1',
        'scope_sha256':sglang_reuse_a_validate_termination_scope(scope),
        'context':context,'request_hmac_sha256':scope['native_request_hmac_sha256'],
        'attempt_hmac_sha256':scope['attempt_hmac_sha256'],
        'device_uuid_sha256':sha256_hex(('device-' + str(index)).encode()),
        'device_index':index,'device_count':2,'generation_sha256':sha256_hex(('generation-' + str(index)).encode()),
        'coverage':coverage or {'all_request_work':True,'all_transfers':True,'all_output_work':True},
        'streams':[{'kind':kind,'work_generation_sha256':sha256_hex(('work-' + str(index)).encode()),
            'end_interval_ns':{'lower_ns':1_500_000_000 + index*10_000_000,
                'upper_ns':1_600_000_000 + index*10_000_000},
            'source_original_sha256':sha256_hex(('work-original-' + str(index)).encode())}],
        'uncertainty_ns':0,'window_ns':{'start_ns':1_000_000_000,'end_ns':2_000_000_000},
        'data_origin':'EXAMPLE','producer_source_sha256':pins[role],
        'producer_authenticated':False,'whole_scope_complete':False}


def exclusive(scope,pins,*,inventory_complete=True,disposition='returned'):
    leases = [{'kind':kind,'lease_hmac_sha256':sha256_hex(('lease-' + kind).encode()),
        'ownership':'request_exclusive','disposition':disposition,
        'return_interval_ns':{'lower_ns':1_600_000_000,'upper_ns':1_650_000_000},
        'references_remaining':0 if disposition == 'returned' else 1,
        'deferred_flush_pending':False if disposition == 'returned' else True,
        'source_event_sha256':sha256_hex(('lease-event-' + kind).encode())}
        for kind in ('kv','transfer','output')]
    return {'schema':'guard-sglang-request-exclusive-resource-completion/1',
        'scope_sha256':sglang_reuse_a_validate_termination_scope(scope),
        'context':deepcopy(scope['worker_context']),
        'request_hmac_sha256':scope['native_request_hmac_sha256'],
        'attempt_hmac_sha256':scope['attempt_hmac_sha256'],
        'resource_inventory_sha256':sha256_hex(b'inventory'),
        'resource_inventory_complete':inventory_complete,
        'expected_exclusive_counts':{'kv':1,'transfer':1,'output':1},
        'leases':leases,'uncertainty_ns':0,
        'window_ns':{'start_ns':1_000_000_000,'end_ns':2_000_000_000},
        'data_origin':'EXAMPLE','producer_source_sha256':pins['exclusive_resources'],
        'producer_authenticated':False,'whole_scope_complete':False}


def deadline_inputs(scope,pins,*,deadlines=None,policy=None,run_id='run-EXAMPLE',
        timings=None,judge=None):
    deadlines = deadlines or {'request':1000,'output':1000,'process':2000,'reference':3000}
    policy = policy or {'request_deadline_ms':deadlines['request'],
        'output_deadline_ms':deadlines['output'],'process_deadline_ms':deadlines['process'],
        'reference_deadline_ms':deadlines['reference']}
    judge = judge or {'check_id':'LIF-10','plugin':'rule_table',
        'params':{'pass_when_all':[{'obs':'activation_scope_complete','op':'eq','value':True},
            {'obs':'activation_violations','op':'empty'}]}}
    binding = {'schema':'guard-sglang-lif10-deadline-run-binding/1','check_id':'LIF-10',
        'scope_sha256':sglang_reuse_a_validate_termination_scope(scope),
        'run_id':run_id,'cycle_id':scope['cycle_id'],'attempt_id':scope['attempt_id'],
        'judge_sha256':sglang_reuse_a_judge_binding_sha256(judge),
        'policy_values_sha256':sha256_hex(canonical_json(policy)),
        'expected_device_uuid_sha256s':sorted([sha256_hex(b'device-0'),sha256_hex(b'device-1')]),
        'deadlines':deadlines,'deadline_inputs':dict(DEADLINE_INPUTS),
        'data_origin':'EXAMPLE','producer_source_sha256':pins['deadline_binding'],
        'producer_authenticated':False,'whole_scope_complete':False}
    if timings is None:
        timings = {'schema':'guard-sglang-termination-scope-timings/1',
            'scope_sha256':binding['scope_sha256'],'run_id':run_id,
            'context':deepcopy(scope['worker_context']),
            'anchor':{'context':deepcopy(scope['worker_context']),
                'interval_ns':{'lower_ns':1_000_000_000,'upper_ns':1_010_000_000},
                'uncertainty_ns':0},
            'scopes':{
                'request':{'interval_ns':{'lower_ns':1_550_000_000,'upper_ns':1_600_000_000},
                    'uncertainty_ns':0,'basis':'independent_request_device_completion',
                    'source_original_sha256':sha256_hex(b'request-timing')},
                'output':{'interval_ns':{'lower_ns':1_600_000_000,'upper_ns':1_650_000_000},
                    'uncertainty_ns':0,'basis':'independent_output_completion',
                    'source_original_sha256':sha256_hex(b'output-timing')},
                'process':{'interval_ns':{'lower_ns':1_700_000_000,'upper_ns':1_750_000_000},
                    'uncertainty_ns':0,'basis':'independent_process_termination',
                    'source_original_sha256':sha256_hex(b'process-timing')},
                'reference':{'interval_ns':{'lower_ns':1_800_000_000,'upper_ns':1_850_000_000},
                    'uncertainty_ns':0,'basis':'independent_reference_return',
                    'source_original_sha256':sha256_hex(b'reference-timing')}},
            'data_origin':'EXAMPLE','producer_source_sha256':pins['scope_timings'],
            'producer_authenticated':False,'whole_scope_complete':False}
    return {'policy_values':policy,'run_id':run_id,
        'binding_raw':canonical_json(binding),'binding_sha256':sha256_hex(canonical_json(binding)),
        'judge':judge,'timings_raw':canonical_json(timings),'timings_sha256':sha256_hex(canonical_json(timings))}


def issuer(pins,scope):
    def verify(role,scope_sha,digest):
        context = (deepcopy(scope['worker_context'])
            if role.startswith('device_work:') or role == 'exclusive_resources'
            else {'role':role})
        return SglangReuseATerminationCapture(role,scope_sha,digest,
            sha256_hex(canonical_json(context)),pins[role],
            sha256_hex(('receipt-' + role).encode()))
    return verify


def pins_for(*roles):
    return {role:sha256_hex(('source-' + role).encode()) for role in roles}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_join_keeps_device_and_lease_producers_separate_and_source_qualified(version):
    scope = scope_and_context(version)
    pins = pins_for('device_work:0','device_work:1','exclusive_resources')
    device = [canonical_json(device_work(scope,index,pins)) for index in (0,1)]
    lease = canonical_json(exclusive(scope,pins))
    result = sglang_reuse_a_join_request_termination_producers(scope=scope,
        device_work_originals=device,device_work_original_sha256=[sha256_hex(v) for v in device],
        exclusive_resource_original=lease,exclusive_resource_sha256=sha256_hex(lease),
        verify_capture=issuer(pins,scope),expected_source_pins=pins)
    assert result['device_set_complete'] is True
    assert result['device_coverage_complete'] is True
    assert result['producer_join_complete'] is True
    assert result['qualified_conditions'] == {'all_device_work_completed':True,
        'exclusive_resources_returned':True}
    assert set(result['verified_capture_receipts']) == set(pins)
    assert result['device_completion_verified'] is False
    assert result['allocator_return_verified'] is False
    assert result['producer_authenticated'] is False
    assert result['whole_scope_complete'] is False
    assert 'termination_per_scope_deadline_run_judge_binding_unprovided' in result['gaps']


def test_missing_or_incomplete_device_or_lease_inventory_is_not_filled_in():
    scope = scope_and_context()
    pins = pins_for('device_work:0','device_work:1','exclusive_resources')
    only_one = [canonical_json(device_work(scope,0,pins))]
    lease = canonical_json(exclusive(scope,pins))
    result = sglang_reuse_a_join_request_termination_producers(scope=scope,
        device_work_originals=only_one,device_work_original_sha256=[sha256_hex(only_one[0])],
        exclusive_resource_original=lease,exclusive_resource_sha256=sha256_hex(lease),
        verify_capture=issuer(pins,scope),expected_source_pins=pins)
    assert result['device_set_complete'] is False
    assert result['producer_join_complete'] is False
    assert 'termination_device_work_producer_set_incomplete' in result['gaps']
    second = canonical_json(device_work(scope,0,pins,coverage={'all_request_work':True,
        'all_transfers':True,'all_output_work':False}))
    result = sglang_reuse_a_join_request_termination_producers(scope=scope,
        device_work_originals=[second],device_work_original_sha256=[sha256_hex(second)],
        exclusive_resource_original=lease,exclusive_resource_sha256=sha256_hex(lease),
        verify_capture=issuer(pins,scope),expected_source_pins=pins)
    assert result['device_coverage_complete'] is False
    assert result['condition_candidates']['all_device_work_completed'] is None
    retained = canonical_json(exclusive(scope,pins,disposition='retained'))
    result = sglang_reuse_a_join_request_termination_producers(scope=scope,
        device_work_originals=[canonical_json(device_work(scope,0,pins)),
            canonical_json(device_work(scope,1,pins))],
        device_work_original_sha256=[sha256_hex(canonical_json(device_work(scope,0,pins))),
            sha256_hex(canonical_json(device_work(scope,1,pins)))],
        exclusive_resource_original=retained,exclusive_resource_sha256=sha256_hex(retained),
        verify_capture=issuer(pins,scope),expected_source_pins=pins)
    assert result['condition_candidates']['exclusive_resources_returned'] is False
    assert result['violation_candidates'][0]['source_qualified'] is True


def test_producer_join_without_source_issuer_never_claims_completion():
    scope = scope_and_context()
    pins = pins_for('device_work:0','device_work:1','exclusive_resources')
    device = [canonical_json(device_work(scope,index,pins)) for index in (0,1)]
    lease = canonical_json(exclusive(scope,pins))
    result = sglang_reuse_a_join_request_termination_producers(scope=scope,
        device_work_originals=device,device_work_original_sha256=[sha256_hex(v) for v in device],
        exclusive_resource_original=lease,exclusive_resource_sha256=sha256_hex(lease))
    assert result['source_qualified'] is False
    assert result['producer_join_complete'] is False
    assert result['qualified_conditions'] is None
    assert any(gap.startswith('termination_producer_capture_unverified:') for gap in result['gaps'])


@pytest.mark.parametrize('mutation',['request','attempt','context','duplicate'])
def test_join_rejects_cross_request_attempt_context_or_duplicate_device(mutation):
    scope = scope_and_context()
    pins = pins_for('device_work:0','device_work:1','exclusive_resources')
    values = [device_work(scope,0,pins),device_work(scope,1,pins)]
    if mutation == 'request': values[1]['request_hmac_sha256'] = '0'*64
    elif mutation == 'attempt': values[1]['attempt_hmac_sha256'] = '0'*64
    elif mutation == 'context': values[1]['context']['start_ticks'] += 1
    else: values[1]['device_index'] = 0
    raw = [canonical_json(value) for value in values]
    lease = canonical_json(exclusive(scope,pins))
    with pytest.raises(ValueError):
        sglang_reuse_a_join_request_termination_producers(scope=scope,
            device_work_originals=raw,device_work_original_sha256=[sha256_hex(v) for v in raw],
            exclusive_resource_original=lease,exclusive_resource_sha256=sha256_hex(lease),
            verify_capture=issuer(pins,scope),expected_source_pins=pins)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_per_scope_deadlines_bind_policy_run_and_exact_judge(version):
    scope = scope_and_context(version)
    pins = pins_for('deadline_binding','scope_timings')
    inputs = deadline_inputs(scope,pins)
    result = sglang_reuse_a_review_termination_scope_deadlines(scope=scope,
        verify_capture=issuer(pins,scope),expected_source_pins=pins,**inputs)
    assert result['condition_candidates'] == {'request':True,'output':True,
        'process':True,'reference':True}
    assert result['qualified_conditions'] == result['condition_candidates']
    assert result['deadline_values_complete'] is True
    assert result['timings_collected'] is True
    assert result['run_judge_binding_verified'] is True
    assert result['termination_deadline_verified'] is False
    assert result['whole_scope_complete'] is False
    assert set(result['verified_capture_receipts']) == {'deadline_binding','scope_timings'}
    assert result['deadline_inputs'] == DEADLINE_INPUTS


def test_late_scope_is_judged_by_its_own_deadline_not_a_shared_example():
    scope = scope_and_context()
    pins = pins_for('deadline_binding','scope_timings')
    deadlines = {'request':500,'output':1000,'process':2000,'reference':3000}
    inputs = deadline_inputs(scope,pins,deadlines=deadlines)
    result = sglang_reuse_a_review_termination_scope_deadlines(scope=scope,
        verify_capture=issuer(pins,scope),expected_source_pins=pins,**inputs)
    assert result['condition_candidates'] == {'request':False,'output':True,
        'process':True,'reference':True}
    assert [row['condition'] for row in result['violation_candidates']] == [
        'request_terminated_within_deadline']
    assert result['qualified_conditions']['request'] is False


def test_null_deadline_value_is_unprovided_not_zero_or_example_limit():
    scope = scope_and_context()
    pins = pins_for('deadline_binding','scope_timings')
    inputs = deadline_inputs(scope,pins)
    inputs['policy_values'].pop('reference_deadline_ms')
    binding = json.loads(inputs['binding_raw'])
    binding['policy_values_sha256'] = sha256_hex(canonical_json(inputs['policy_values']))
    binding['deadlines']['reference'] = None
    inputs['binding_raw'] = canonical_json(binding)
    inputs['binding_sha256'] = sha256_hex(inputs['binding_raw'])
    result = sglang_reuse_a_review_termination_scope_deadlines(scope=scope,
        verify_capture=issuer(pins,scope),expected_source_pins=pins,**inputs)
    assert result['deadlines_ms']['reference'] is None
    assert result['condition_candidates']['reference'] is None
    assert result['deadline_values_complete'] is False
    assert 'lif10_per_scope_policy_value_unprovided:reference_deadline_ms' in result['gaps']
    assert result['run_judge_binding_verified'] is False
    assert result['termination_deadline_verified'] is False


def test_wrong_run_or_judge_keeps_binding_unverified_and_candidates_unqualified():
    scope = scope_and_context()
    pins = pins_for('deadline_binding','scope_timings')
    inputs = deadline_inputs(scope,pins)
    other_judge = {'check_id':'LIF-10','plugin':'rule_table','params':{'pass_when_all':[]}}
    result = sglang_reuse_a_review_termination_scope_deadlines(scope=scope,
        verify_capture=issuer(pins,scope),expected_source_pins=pins,
        **{**inputs,'judge':other_judge})
    assert result['run_judge_binding_verified'] is False
    assert 'lif10_run_binding_judge_mismatch' in result['gaps']
    assert result['qualified_conditions'] is None
    assert result['violation_candidates'] == []
    mismatch = sglang_reuse_a_review_termination_scope_deadlines(scope=scope,
        verify_capture=issuer(pins,scope),expected_source_pins=pins,
        **{**inputs,'run_id':'other-run'})
    assert mismatch['run_judge_binding_verified'] is False
    assert 'lif10_actual_run_id_mismatch' in mismatch['gaps']


def test_completion_review_joins_device_set_and_flags_deadline_binding_mismatch():
    scope = scope_and_context()
    pins = pins_for('device_work:0','device_work:1','exclusive_resources',
        'deadline_binding','scope_timings')
    device = [canonical_json(device_work(scope,index,pins)) for index in (0,1)]
    lease = canonical_json(exclusive(scope,pins))
    producer_inputs = {'device_work_originals':device,
        'device_work_original_sha256':[sha256_hex(v) for v in device],
        'exclusive_resource_original':lease,'exclusive_resource_sha256':sha256_hex(lease),
        'verify_capture':issuer(pins,scope),'expected_source_pins':pins}
    deadline = deadline_inputs(scope,pins)
    result = sglang_reuse_a_review_request_termination_completion(scope=scope,
        policy_values=deadline['policy_values'],run_id='run-EXAMPLE',
        producer_inputs=producer_inputs,
        deadline_inputs={key:value for key,value in deadline.items()
            if key in {'binding_raw','binding_sha256','judge','timings_raw','timings_sha256'}},
        verify_capture=issuer(pins,scope),expected_source_pins=pins)
    assert result['producer_join_complete'] is True
    assert result['per_scope_deadline_run_judge_bound'] is True
    assert result['all_device_set_matches_deadline_binding'] is True
    assert result['termination_deadline_verified'] is False
    assert result['whole_scope_complete'] is False
    wrong = deadline_inputs(scope,pins)
    binding = json.loads(wrong['binding_raw'])
    binding['expected_device_uuid_sha256s'] = [sha256_hex(b'device-0')]
    wrong['binding_raw'] = canonical_json(binding)
    wrong['binding_sha256'] = sha256_hex(wrong['binding_raw'])
    result = sglang_reuse_a_review_request_termination_completion(scope=scope,
        policy_values=wrong['policy_values'],run_id='run-EXAMPLE',
        producer_inputs=producer_inputs,
        deadline_inputs={key:value for key,value in wrong.items()
            if key in {'binding_raw','binding_sha256','judge','timings_raw','timings_sha256'}},
        verify_capture=issuer(pins,scope),expected_source_pins=pins)
    assert result['all_device_set_matches_deadline_binding'] is False
    assert 'termination_deadline_binding_device_set_mismatch' in result['gaps']


def test_activation_projection_exposes_joined_completion_without_promoting_scope():
    from guard_sglang.native_a.sglang_reuse_a_request_lifetime import _termination_activation_inputs

    qualified = {'source_qualified':True,'existing_request_worker_lineage_matched':True,
        'scope_sha256':'a'*64,'verified_capture_receipts':{'anchor':'b'*64,'provider':'c'*64},
        'qualified_conditions':{'all_device_work_completed_within_delay':None,
            'exclusive_resources_returned_within_delay':None},
        'request_termination_completion':{'producer_join_complete':True,
            'per_scope_deadline_run_judge_bound':True,
            'all_device_set_matches_deadline_binding':True}}
    result = _termination_activation_inputs({'normal':qualified},['normal'])
    step = result['activation_steps'][0]
    assert step['request_termination_completion'] == {'producer_join_complete':True,
        'per_scope_deadline_run_judge_bound':True,
        'all_device_set_matches_deadline_binding':True}
    assert not any(reason.get('reason') ==
        'independent_completion_or_per_scope_deadline_binding_unverified'
        for reason in result['activation_missing'])
    assert result['activation_scope_complete'] is False
    incomplete = deepcopy(qualified)
    incomplete['request_termination_completion']['all_device_set_matches_deadline_binding'] = False
    result = _termination_activation_inputs({'normal':incomplete},['normal'])
    assert any(reason.get('reason') ==
        'independent_completion_or_per_scope_deadline_binding_unverified'
        for reason in result['activation_missing'])
    assert result['activation_scope_complete'] is False
