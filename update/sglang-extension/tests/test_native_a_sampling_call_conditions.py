"""Declared count condition specimens; never engine or receiver qualification."""
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_info_return import FIELDS
from guard_sglang.native_a.sglang_reuse_a_sampling_conditions import review_sampling_required_conditions

DECLARED_WORKER_SHA256=sha256_hex(b'DECLARED-SAME-WORKER')


def add_declared_accounting(review):
    """Explicit missing fields for hypothetical positive reducer specimens.

    No observations are generated, no data are MEASURED, and no predicate or
    assertion is weakened. These literal values target current Main invocation
    ABI C368D764; unmerged minimum-apply fields are deliberately not injected.
    """
    cases=review.setdefault('native',{}).setdefault('cases',{})
    for name,source in review['normal_source_consumption'].items():
        digest=lambda text:sha256_hex(('DECLARED-only-'+name+'-'+text).encode())
        case=cases.setdefault(name,dict(scope_sha256=digest('scope'),native_request_hmac_sha256=digest('native')))
        scope=case['scope_sha256'];rid=case['native_request_hmac_sha256']
        source['sampling_invocation_accounting']=dict(
            schema='guard-sglang-sampling-invocation-review/1',case_id=name,
            protected_capture_sha256=source['protected_capture_sha256'],scope_sha256=scope,native_request_hmac_sha256=rid,
            completed_sampler_observations=1,unreturned_sampler_observations=0,constructor_bound_sampler_observations=1,
            attributed_seed_helper_observations=0,constructor_bound_seed_helper_observations=0,none_seed_helper_observations=0,
            scalar_argument_path_observations={k:1 for k in FIELDS},
            invocations=[dict(sampler_operation_sha256=digest('sampler'),context_sha256=digest('context'),row_index=0,
                entered_ns=1,returned_ns=2,thread_id=1,constructor_operation_sha256=digest('constructor'),
                host_operation_sha256_by_field={k:digest(k) for k in FIELDS},seed_helper_operation_sha256=[])],
            gaps=[],actual_invocation_total=None,generation_coverage_complete=False,sampler_values_verified=False,
            device_effect_verified=False,producer_authenticated=False,whole_scope_complete=False)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['none','missing','scope','request','capture','no-return','unbound','empty','gap','duplicate'])
def test_original_required_gate_needs_same_case_attributed_calls_not_only_a_path_flag(version,damage,tmp_path):
    from test_native_a_sampling_conditions import declared
    plan,expected,review=declared(tmp_path,version)
    name='normal-count-boundary';normal=review['normal_source_consumption'][name]
    accounting=normal['sampling_invocation_accounting']
    if damage=='missing':normal.pop('sampling_invocation_accounting')
    elif damage=='scope':accounting['scope_sha256']='0'*64
    elif damage=='request':accounting['native_request_hmac_sha256']='0'*64
    elif damage=='capture':accounting['protected_capture_sha256']='0'*64
    elif damage=='no-return':accounting['unreturned_sampler_observations']=1
    elif damage=='unbound':
        accounting['invocations'][0]['constructor_operation_sha256']=None
        accounting['invocations'][0]['host_operation_sha256_by_field']={}
        accounting['constructor_bound_sampler_observations']=0
        accounting['scalar_argument_path_observations']={k:0 for k in FIELDS}
    elif damage=='empty':
        accounting['invocations']=[];accounting['completed_sampler_observations']=0;accounting['constructor_bound_sampler_observations']=0
        accounting['scalar_argument_path_observations']={k:0 for k in FIELDS}
    elif damage=='gap':accounting['gaps']=['sampling_recording_bound_or_coverage_unverified']
    elif damage=='duplicate':accounting['invocations']*=2
    result=review_sampling_required_conditions(plan,review,expected=expected)
    assert result['all_required_conditions_satisfied'] is (damage=='none')
    condition=result['conditions']['observed_sampler_invocation_attribution']
    assert condition['state']==('satisfied' if damage=='none' else 'unobserved')
    if damage!='none':
        assert name in condition['missing'] and not result['runner_consumption_verified_collected']
    assert not result['whole_check_verified'] and not result['device_completion_verified']
