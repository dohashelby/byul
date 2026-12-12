"""Native source input selection only; never flow/traffic/permission evidence."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import canonical_json,sha256_hex,load_pack
from guard.core.select import select
from tests.builders import ROOT,environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.egress_inputs import (
    prepare_egress_inputs_from_inventory,prepare_egress_inputs,probe_flow_inventory)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','empty','other_node','partial_list','changed_original','unsealed_plan'])
def test_selected_native_inventory_reuses_original_probe_with_exact_target_node_and_unchanged_unknowns(version,state):
    pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['PLT-07']
    env=environment(engine={'name':'sglang','version':version,'image_digest':'example/sglang@sha256:'+'a'*64},
        model={'id':MODEL_ID,'revision':MODEL_REVISION},runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    target=json.loads(Path(__file__).with_name('test_native_c_target_example.json').read_bytes())
    target.update(environment_ref=env.ref().model_dump(mode='json'),lab=False)
    pol=policy(pack.ref(),scope={'include':['PLT-07']},values={'PLT-07':{'forbidden_protocol':'tcp','forbidden_operation':'connect'}})
    plan=select(pack,[env],pol);node=target['kubernetes']['engine']['node']
    pod={'metadata':{'uid':'EXAMPLE-owned-cilium','namespace':'kube-system'},'spec':{'nodeName':node},
        'status':{'phase':'Running','containerStatuses':[{'name':'cilium-agent','ready':True,
            'imageID':'example/cilium@sha256:'+'b'*64,'containerID':'containerd://'+'c'*64}]}}
    if state=='other_node':pod['spec']['nodeName']='EXAMPLE-other-owned-node'
    document={'apiVersion':'v1','kind':'PodList','metadata':{'resourceVersion':'EXAMPLE-1'},
        'items':[] if state=='empty' else [pod]}
    if state=='partial_list':document['metadata']['continue']='EXAMPLE-next-page'
    raw=canonical_json(document);pin=sha256_hex(raw)
    if state=='changed_original':raw+=b' '
    if state=='unsealed_plan':plan=plan.model_copy(update={'content_sha256':'0'*64})
    namespace=target['kubernetes']['engine']['namespace']
    comparisons=[{'name':name,'stage':'runtime','destination':'tcp://receiver.'+namespace+'.svc:'+str(port),
        'protocol':'tcp','operation':'connect','expected':expected,'approval_sha256':'d'*64}
        for name,port,expected in [('owned-allow',7777,'allow'),('owned-deny',7778,'deny')]]
    before=deepcopy((target,comparisons))
    args=dict(check=check,env=env,target=target,policy=pol,plan=plan,attempt_id='EXAMPLE-selected-egress',session='a'*32,
        flow_inventory_raw=raw,flow_inventory_sha256=pin,comparisons=comparisons)
    if state in ('partial_list','changed_original','unsealed_plan'):
        with pytest.raises(ValueError):prepare_egress_inputs_from_inventory(**args)
    else:
        result=prepare_egress_inputs_from_inventory(**args)
        probe=probe_flow_inventory(raw,engine_node=node)
        assert result['inventory_probe']==probe
        assert result['preparation']==prepare_egress_inputs(env=env,target=target,policy=pol,
            session='a'*32,flow_probe=probe,comparisons=comparisons)
        assert result['scope']['engine_node_sha256']==sha256_hex(node.encode())
        assert result['scope']['inventory_original_sha256']==pin
        assert result['scope_sha256']==sha256_hex(canonical_json(result['scope']))
        assert all(c['on_engine_node'] is (state=='normal') for c in probe['candidates'])
        assert probe['actual_flow_channel_available'] is None and not probe['CNI_absence_proven']
        assert not result['actual_inventory_producer_authenticated'] and not result['actual_flow_or_DNS_received']
        assert not result['actual_permission_or_enforcement_verified'] and not result['whole_check_verified']
    assert (target,comparisons)==before
