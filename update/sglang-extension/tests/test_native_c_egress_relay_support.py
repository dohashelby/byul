"""Native API EXAMPLE snapshots, no Kubernetes/flow/DNS/network operation."""
from copy import deepcopy
import pytest
from guard.models import canonical_json
from guard_sglang.native_c.egress_relay_support import probe_relay_source_support, capture_relay_source_support
from test_native_c_egress_inputs import test_owned_allow_deny_preparer_keeps_policy_and_other_stages_unknown as _preparer


def originals():
    pods={'kind':'PodList','apiVersion':'v1','metadata':{'resourceVersion':'1'},'items':[{
        'metadata':{'uid':'EXAMPLE-relay','namespace':'kube-system'},'spec':{'nodeName':'owned-control'},
        'status':{'phase':'Running','containerStatuses':[{'name':'hubble-relay','ready':True,
            'imageID':'example/hubble@sha256:'+'a'*64,'containerID':'containerd://'+'b'*64}]}}]}
    endpoint={'kind':'Endpoints','apiVersion':'v1','metadata':{'namespace':'kube-system','name':'hubble-relay',
        'uid':'EXAMPLE-endpoint','resourceVersion':'2'},'subsets':[{'ports':[{'port':4245,'protocol':'TCP'}],
        'addresses':[{'ip':'10.0.0.3','targetRef':{'kind':'Pod','namespace':'kube-system','uid':'EXAMPLE-relay'}}]}]}
    return pods,endpoint


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['bound','empty','unbound'])
def test_endpoint_candidates_do_not_become_actual_flow_channel_or_policy_effect(version,state):
    pods,endpoint=originals()
    if state=='empty':endpoint['subsets']=[]
    if state=='unbound':endpoint['subsets'][0]['addresses'][0]['targetRef']['uid']='different'
    review=probe_relay_source_support(canonical_json(pods),canonical_json(endpoint),
        namespace='kube-system',service_name='hubble-relay',engine_node='owned-worker')
    assert bool(review['candidates']) is (state=='bound')
    assert review['actual_flow_channel_available'] is None and not review['actual_flow_or_DNS_received']
    assert not review['realized_CNI_policy_revision_verified'] and not review['whole_check_verified']
    assert b'10.0.0.3' not in canonical_json(review)
    _preparer(version) # Existing exact two-release input planning remains unchanged.


@pytest.mark.parametrize('state',['partial','changed','exception'])
def test_existing_read_failure_or_generation_change_is_not_endpoint_absence(state):
    pods,endpoint=originals();calls=[];failure=PermissionError('EXAMPLE-existing-read-unavailable')
    def read(path):
        calls.append(path)
        if state=='exception':raise failure
        if 'endpoints/' in path:return canonical_json(endpoint)
        current=deepcopy(pods)
        if state=='partial':current['metadata']['continue']='next'
        if state=='changed' and len(calls)==3:current['items'][0]['status']['containerStatuses'][0]['containerID']='containerd://'+'c'*64
        return canonical_json(current)
    with pytest.raises((ValueError,PermissionError)) as caught:
        capture_relay_source_support(read,namespace='kube-system',service_name='hubble-relay',engine_node='owned-worker')
    if state=='exception':assert caught.value is failure
    if state=='partial':assert len(calls)==1


def test_existing_authorized_source_paths_are_namespace_scoped_and_no_flow_API_is_called():
    pods,endpoint=originals();paths=[]
    def read(path):paths.append(path);return canonical_json(endpoint if 'endpoints/' in path else pods)
    result=capture_relay_source_support(read,namespace='kube-system',service_name='hubble-relay',engine_node='owned-worker')
    assert paths==['/api/v1/namespaces/kube-system/pods','/api/v1/namespaces/kube-system/endpoints/hubble-relay','/api/v1/namespaces/kube-system/pods']
    assert result['source_candidates_stable_across_supplied_reads'] and not result['API_reader_authenticated']
