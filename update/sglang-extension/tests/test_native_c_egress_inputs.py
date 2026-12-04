"""Actual inventory shape and owned input planning, no network/CLI execution."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment,policy
from guard_sglang.native_c.egress_inputs import probe_flow_inventory,prepare_egress_inputs
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION


def inventory(items):return canonical_json({'kind':'PodList','apiVersion':'v1','metadata':{'resourceVersion':'EXAMPLE-1'},'items':items})


def test_no_visible_CNI_is_unknown_not_nonapplicable():
    r=probe_flow_inventory(inventory([]),engine_node='owned-node')
    assert r['source_inventory_read_complete'] and not r['candidates']
    assert r['actual_flow_channel_available'] is None and not r['CNI_absence_proven']


def test_ready_Cilium_Pod_does_not_prove_Hubble_or_packet_policy_effects():
    row={'metadata':{'uid':'owned-cilium','namespace':'kube-system'},'spec':{'nodeName':'owned-node'},
        'status':{'phase':'Running','containerStatuses':[{'name':'cilium-agent','ready':True,
            'imageID':'quay.io/cilium@sha256:'+'a'*64,'containerID':'containerd://'+'b'*64}]}}
    r=probe_flow_inventory(inventory([row]),engine_node='owned-node')
    assert len(r['candidates'])==1 and r['candidates'][0]['on_engine_node']
    assert not r['flow_decoder_selected'] and r['actual_flow_channel_available'] is None
    assert not r['actual_policy_revision_verified'] and not r['producer_authenticated']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_owned_allow_deny_preparer_keeps_policy_and_other_stages_unknown(version):
    env=environment(engine={'name':'sglang','version':version,'image_digest':'example/sglang@sha256:'+'a'*64},
        model={'id':MODEL_ID,'revision':MODEL_REVISION},runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    target=json.loads(Path(__file__).with_name('test_native_c_target_example.json').read_bytes())
    target.update(environment_ref=env.ref().model_dump(mode='json'),lab=False)
    pol=policy(values={'PLT-07':{'forbidden_protocol':'tcp','forbidden_operation':'connect'}})
    probe=probe_flow_inventory(inventory([]),engine_node=target['kubernetes']['engine']['node'])
    trials=[{'name':name,'stage':'runtime','destination':'tcp://receiver.serving-lab.svc:'+str(port),'protocol':'tcp',
        'operation':'connect','expected':outcome,'approval_sha256':'c'*64} for name,port,outcome in
        (('owned-allow',7777,'allow'),('owned-deny',7778,'deny'))]
    before=deepcopy(trials);r=prepare_egress_inputs(env=env,target=target,policy=pol,session='a'*32,flow_probe=probe,comparisons=trials)
    assert trials==before and not r['traffic_sent'] and not r['policy_changed'] and not r['stage_coverage_complete']
    assert set(r['stage_inputs'])=={'acquisition','runtime','observation'}


def test_missing_raw_PodList_resource_version_is_not_supported_inventory():
    raw=canonical_json({'kind':'PodList','apiVersion':'v1','metadata':{},'items':[]})
    with pytest.raises(ValueError):probe_flow_inventory(raw,engine_node='owned-node')
