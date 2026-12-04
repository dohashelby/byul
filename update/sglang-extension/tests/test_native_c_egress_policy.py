"""Native Kubernetes API contract examples; no cluster or network calls."""
from copy import deepcopy
import pytest
from guard.models import canonical_json
from guard_sglang.native_c.egress_policy import review_policy_inventory,capture_policy_inventory


def example():
    pod={'kind':'Pod','apiVersion':'v1','metadata':{'name':'owned','namespace':'serving-lab',
        'uid':'EXAMPLE-owned-pod','resourceVersion':'10','labels':{'app':'serving-engine'}},'spec':{'nodeName':'owned'}}
    policy={'kind':'NetworkPolicy','apiVersion':'networking.k8s.io/v1','metadata':{
        'name':'owned-egress','namespace':'serving-lab','uid':'EXAMPLE-policy','resourceVersion':'20','generation':1},
        'spec':{'podSelector':{'matchExpressions':[{'key':'app','operator':'In','values':['serving-engine']}]},
            'policyTypes':['Egress'],'egress':[]}}
    policies={'kind':'NetworkPolicyList','apiVersion':'networking.k8s.io/v1',
        'metadata':{'resourceVersion':'21'},'items':[policy]}
    return pod,policies


def review(pod,policies,after=None):return review_policy_inventory(canonical_json(policies),canonical_json(pod),
    canonical_json(after or pod),namespace='serving-lab',pod_uid='EXAMPLE-owned-pod')


def test_API_selection_and_revision_do_not_become_realized_policy_or_flow():
    p,l=example();r=review(p,l)
    assert r['api_egress_selection_observed'] and r['policies'][0]['api_resource_version']=='20'
    assert not r['api_revision_is_realized_CNI_revision'] and not r['flow_or_DNS_received']
    assert not r['API_source_authenticated'] and not r['actual_policy_enforcement_verified']
    l['items'][0]['spec']['podSelector']['matchExpressions'][0]['values']=['different']
    assert not review(p,l)['api_egress_selection_observed']


def test_absent_policy_is_complete_API_list_only_not_successful_allowed_flow():
    p,l=example();l['items']=[];r=review(p,l)
    assert r['complete_supplied_api_list_read'] and not r['api_egress_selection_observed']
    assert not r['actual_policy_enforcement_verified'] and not r['PID_endpoint_join_verified']


@pytest.mark.parametrize('change',['continue','RV','namespace','duplicate'])
def test_incomplete_or_other_namespace_list_is_not_absence(change):
    p,l=example()
    if change=='continue':l['metadata']['continue']='next'
    elif change=='RV':del l['metadata']['resourceVersion']
    elif change=='namespace':l['items'][0]['metadata']['namespace']='other'
    else:l['items'].append(deepcopy(l['items'][0]))
    with pytest.raises(ValueError):review(p,l)


def test_changing_Pod_labels_or_generation_prevents_policy_join():
    p,l=example();after=deepcopy(p);after['metadata']['labels']['app']='other'
    with pytest.raises(ValueError,match='CHANGED_DURING_READ'):review(p,l,after)
    after=deepcopy(p);after['metadata']['uid']='replacement'
    with pytest.raises(ValueError,match='BINDING_CHANGED'):review(p,l,after)


def test_actual_read_callback_paths_and_original_exception_are_preserved():
    p,l=example();calls=[]
    def read(path):
        calls.append(path);return canonical_json(l if 'networkpolicies' in path else p)
    r=capture_policy_inventory(read,namespace='serving-lab',pod_name='owned',pod_uid='EXAMPLE-owned-pod')
    assert calls==['/api/v1/namespaces/serving-lab/pods/owned',
        '/apis/networking.k8s.io/v1/namespaces/serving-lab/networkpolicies',
        '/api/v1/namespaces/serving-lab/pods/owned']
    assert r['policy_list']==canonical_json(l)
    failure=PermissionError('EXAMPLE-authorized-read-unavailable')
    def denied(path):raise failure
    with pytest.raises(PermissionError) as caught:
        capture_policy_inventory(denied,namespace='serving-lab',pod_name='owned',pod_uid='EXAMPLE-owned-pod')
    assert caught.value is failure
