"""Incomplete native inventories never become complete flow support input."""
import pytest
from guard.models import canonical_json
from guard_sglang.native_c.egress_inputs import probe_flow_inventory
from test_native_c_egress_inputs import test_owned_allow_deny_preparer_keeps_policy_and_other_stages_unknown as _owned_preparer

@pytest.mark.parametrize('metadata',[{'continue':'EXAMPLE-next'}, {'continue':['EXAMPLE-next']},
    {'remainingItemCount':1}, {'remainingItemCount':-1}, {'remainingItemCount':False}])
def test_partial_native_inventory_cannot_prepare_a_complete_support_claim(metadata):
    # Native source format is shared; both release preparers are below.
    raw=canonical_json({'kind':'PodList','apiVersion':'v1',
        'metadata':{'resourceVersion':'EXAMPLE-1',**metadata},'items':[]})
    with pytest.raises(ValueError,match='CURRENT_PODLIST_REQUIRED'):
        probe_flow_inventory(raw,engine_node='owned-node')

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_complete_inventory_retains_unknown_channel_and_existing_two_release_preparer(version):
    raw=canonical_json({'kind':'PodList','apiVersion':'v1','metadata':{
        'resourceVersion':'EXAMPLE-1','continue':'','remainingItemCount':0},'items':[]})
    reviewed=probe_flow_inventory(raw,engine_node='owned-node')
    assert reviewed['source_inventory_read_complete'] and reviewed['actual_flow_channel_available'] is None
    assert not reviewed['CNI_absence_proven'] and not reviewed['actual_policy_revision_verified']
    _owned_preparer(version)


@pytest.mark.parametrize('remaining',[1,-1,False])
def test_native_policy_inventory_remaining_items_are_not_complete(remaining):
    from test_native_c_egress_policy import example,review
    pod,policies=example();policies['metadata']['remainingItemCount']=remaining
    with pytest.raises(ValueError,match='COMPLETE_NATIVE_POLICY_LIST_REQUIRED'):
        review(pod,policies)


def test_complete_native_policy_inventory_is_not_realized_CNI_or_flow_proof():
    from test_native_c_egress_policy import example,review
    pod,policies=example();policies['metadata'].update(remainingItemCount=0,**{'continue':''})
    reviewed=review(pod,policies)
    assert reviewed['complete_supplied_api_list_read']
    assert not reviewed['api_revision_is_realized_CNI_revision'] and not reviewed['flow_or_DNS_received']
    assert not reviewed['actual_policy_enforcement_verified']
