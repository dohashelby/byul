"""Independent receipt arithmetic on OWN EXAMPLE data, never GPU evidence."""
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_termination import sglang_reuse_a_review_termination_provider_receipts as review
from test_native_a_termination import example


def run(scope,anchor,provider,pins,issuer):
    a,b=canonical_json(anchor),canonical_json(provider)
    return review(scope=scope,anchor_raw=a,anchor_sha256=sha256_hex(a),provider_raw=b,provider_sha256=sha256_hex(b),
        verify_capture=issuer,expected_source_pins=pins)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('missing',['declared-count','unknown-count','unknown-owner','no-control'])
def test_definite_known_exclusive_lease_deadline_failure_survives_other_inventory_or_control_gaps(version,missing):
    scope,anchor,provider,pins,issuer=example(version,'within')
    provider['leases'][0]['return_interval_ns']={'lower_ns':2_100_000_000,'upper_ns':2_200_000_000}
    if missing=='declared-count':provider['expected_exclusive_counts']['transfer']=2
    elif missing=='unknown-count':provider['expected_exclusive_counts']['output']=None
    elif missing=='unknown-owner':provider['leases'][1]['ownership']='unknown'
    else:provider['uninstrumented_control_sha256']=None;provider['resource_inventory_complete']=False
    original=deepcopy((scope,anchor,provider))
    result=run(scope,anchor,provider,pins,issuer)
    assert (scope,anchor,provider)==original
    assert result['condition_candidates']['exclusive_resources_returned_within_delay'] is False
    assert result['qualified_conditions']['exclusive_resources_returned_within_delay'] is False
    assert result['qualified_conditions']['all_device_work_completed_within_delay'] is True
    assert 'request_exclusive_lease_inventory_incomplete' in result['gaps']
    assert any(v['condition']=='exclusive_resources_returned_within_delay' and v['source_qualified'] is True
        for v in result['violation_candidates'])
    assert not result['device_completion_verified'] and not result['allocator_return_verified']
    assert not result['termination_deadline_verified'] and not result['native_producer_admitted']
    assert not result['whole_scope_complete'] and result['data_origin']=='EXAMPLE'
    assert all(v['termination_verified'] is False for v in result['required_scope_status'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['upper-only','clock','uncertainty','shared','ownership','refs','flush','no-return'])
def test_unknown_timing_shared_or_nonterminal_resource_does_not_become_definite_late_exclusive_return(version,damage):
    scope,anchor,provider,pins,issuer=example(version,'within');lease=provider['leases'][0]
    provider['expected_exclusive_counts']['output']=None
    lease['return_interval_ns']={'lower_ns':2_100_000_000,'upper_ns':2_200_000_000}
    if damage=='upper-only':lease['return_interval_ns']['lower_ns']=None
    elif damage=='clock':anchor['context']['boot_sha256']='0'*64
    elif damage=='uncertainty':provider['uncertainty_ns']=None
    elif damage=='shared':lease['ownership']='shared'
    elif damage=='ownership':lease['ownership']='unknown'
    elif damage=='refs':lease['references_remaining']=1
    elif damage=='flush':lease['deferred_flush_pending']=True
    else:lease['disposition']='unobserved'
    result=run(scope,anchor,provider,pins,issuer)
    assert result['condition_candidates']['exclusive_resources_returned_within_delay'] is None
    assert not any(v['condition']=='exclusive_resources_returned_within_delay' for v in result['violation_candidates'])
    assert not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_issuer_keeps_late_candidate_unqualified_and_incomplete_on_time_inventory_cannot_pass(version):
    scope,anchor,provider,pins,issuer=example(version,'within');provider['resource_inventory_complete']=False
    ontime=run(scope,anchor,provider,pins,issuer)
    assert ontime['condition_candidates']['exclusive_resources_returned_within_delay'] is None
    assert not ontime['violation_candidates']
    provider['leases'][0]['return_interval_ns']={'lower_ns':2_100_000_000,'upper_ns':2_200_000_000}
    late=run(scope,anchor,provider,pins,None)
    assert late['condition_candidates']['exclusive_resources_returned_within_delay'] is False
    assert late['qualified_conditions'] is None and not late['source_qualified']
    assert all(v['source_qualified'] is False for v in late['violation_candidates'])
    assert not late['whole_scope_complete']
