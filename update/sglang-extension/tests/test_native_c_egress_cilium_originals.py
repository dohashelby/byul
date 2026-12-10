"""Existing native Cilium EXAMPLE snapshots; no cluster, subprocess or traffic."""
from copy import deepcopy
import json
import pytest
from guard.models import canonical_json
from tests.builders import environment
from tests.test_kubernetes_sampling import inputs as sampling_inputs
from tests.test_kubernetes_passive_egress_policy import (Cluster,AGENT_POD,NS_UID,DS_UID,POD_UID,
    STARTED,CILIUM_AGENT_IMAGE,CILIUM_AGENT_IMAGE_ID,ATTACHMENT,PRIVATE)
from guard.executors import kubernetes_passive_egress_policy as helper
from guard_sglang.native_c.egress_cilium_originals import review_cilium_endpoint_originals
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION


def originals():
    target=sampling_inputs();engine=target['kubernetes']['engine']
    target['cilium_agent']={'namespace_uid':NS_UID,'daemonset_uid':DS_UID,'pod':AGENT_POD,
        'pod_uid':POD_UID,'container_id':'containerd://'+'3'*64,'image':CILIUM_AGENT_IMAGE,
        'image_id':CILIUM_AGENT_IMAGE_ID,'restart_count':0,'started_at':STARTED,'node':engine['node']}
    fixture=Cluster(target)
    def saved(args):
        # Original EXAMPLE fixture only, not an OS command or positive field capability.
        return fixture.runner(['kubectl','--context=fixture-context','--request-timeout=1s',*args],
            timeout=1,max_stdout_bytes=1024 if 'exec' in args else 262144)['stdout_bytes']
    docs={
        'namespace':saved(['get','namespace','kube-system','-o','json']),
        'daemonset':saved(['--namespace=kube-system','get','daemonset','cilium','-o','json']),
        'agent_pod':saved(['--namespace=kube-system','get','pod',AGENT_POD,'-o','json']),
        'endpoint':saved(['--namespace='+engine['namespace'],'get','ciliumendpoints.cilium.io',engine['pod'],'-o','json']),
        'policy_status':saved(['--namespace=kube-system','exec',AGENT_POD,'--container=cilium-agent','--',
            'cilium-dbg','--host=unix:///var/run/cilium/cilium.sock','endpoint','get','88','--output',helper._ENDPOINT_OUTPUT])}
    return engine,docs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','audit_mode','revision_changed','owner_changed',
    'agent_image_changed','raw_rules','missing_projection','wrong_node'])
def test_original_upstream_endpoint_and_realized_revision_decoder_keeps_effects_unverified(version,state):
    engine,before=originals();after=deepcopy(before)
    env=environment(engine={'name':'sglang','version':version,'image_digest':'example/sglang@sha256:'+'a'*64},
        model={'id':MODEL_ID,'revision':MODEL_REVISION},runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    def change(which,key,fn):
        doc=json.loads(which[key]);fn(doc);which[key]=canonical_json(doc)
    if state=='audit_mode':
        for which in (before,after):change(which,'policy_status',lambda d:d.update(mode='audit-both'))
    if state=='revision_changed':change(after,'policy_status',lambda d:d.update(revision=28))
    if state=='owner_changed':change(after,'endpoint',lambda d:d['metadata']['ownerReferences'][0].update(uid=NS_UID))
    if state=='agent_image_changed':change(after,'agent_pod',lambda d:d['spec']['containers'][0].update(image='EXAMPLE-unapproved-image'))
    if state=='raw_rules':change(after,'policy_status',lambda d:d.update(rules=PRIVATE))
    if state=='missing_projection':after.pop('policy_status')
    if state=='wrong_node':engine['node']='different-selected-node'
    kwargs=dict(env=env,engine=engine,agent_pod=AGENT_POD,before=before,after=after,scope_sha256='c'*64)
    if state not in {'normal','audit_mode'}:
        with pytest.raises(ValueError,match='C_EGRESS_SAVED_CILIUM_'):review_cilium_endpoint_originals(**kwargs)
    else:
        result=review_cilium_endpoint_originals(**kwargs)
        assert result['reported_state']['reported_policy_revision']==27
        assert result['reported_state']['reported_egress_enforcing'] is (state=='normal')
        assert result['reported_revision_stable_across_supplied_originals']
        assert not result['flow_or_DNS_received'] and not result['PID_endpoint_join_verified']
        assert not result['actual_policy_enforcement_verified'] and not result['whole_check_verified']
        assert not result['actual_original_producer_authenticated']
        raw=canonical_json(result)
        for private in (PRIVATE,engine['pod_ip'],ATTACHMENT,AGENT_POD,POD_UID):assert private.encode() not in raw
