"""Per-check overlays preserve exact ordinary workload identity; no kubectl."""
from copy import deepcopy
from pathlib import Path

import pytest

from guard.configuration import requested_input_paths
from guard.core.execution_recipe import configuration_sha256
from guard.models import canonical_json,sha256_hex
from guard.runtime.campaign_target_bindings import CampaignTargetBindings
from tests.test_sglang_startup_target import inputs


def setup(tmp_path,mode='prebound'):
    envs=[];sides={};documents={}
    for side,version in (('baseline','0.5.22'),('candidate','0.5.23')):
        env,base=inputs(version);envs.append(env)
        common,clone=(tmp_path/(side+'-'+n+'.json') for n in ('ordinary','stored'))
        target=deepcopy(base);target.update(lab=True,gateway={'url':'http://127.0.0.4:8080'},
            direct_targets=[{'origin':'external','url':base['engine']['trusted_url']}],gateway_known_routes=[],kubernetes_routes={})
        target['origins']['external']={'network':'kubernetes-external-probe'}
        sides[side]={'executors':{'stored_responses':'kubernetes'},'stored_responses':{'target':str(common)},
            'check_config':{'REQ-06':{'target':str(clone)}}}
        documents[side]=(base,target,common,clone)
        if mode=='prebound' or side=='baseline':
            common.write_bytes(canonical_json(base));clone.write_bytes(canonical_json(target))
    return envs,sides,documents


@pytest.mark.parametrize('side',['baseline','candidate'])
def test_lab_route_overlay_pins_same_workload_from_exact_recipe_snapshots(tmp_path,side):
    envs,sides,docs=setup(tmp_path);binding=CampaignTargetBindings(envs,sides,{'REQ-06':'stored_responses'},candidate_binding='prebound')
    base,target,common,clone=docs[side];snapshots={p:p.read_bytes() for p in binding.paths(side)}
    expected=sha256_hex(canonical_json(target))
    assert binding.bind(side,snapshots=snapshots)=={'REQ-06':expected}
    changed=deepcopy(target);changed['engine']['command']=['unreviewed-command'];clone.write_bytes(canonical_json(changed))
    assert binding.bind(side,snapshots=snapshots)=={'REQ-06':expected}
    with pytest.raises(ValueError,match='CAMPAIGN_TARGET_WORKLOAD_CHANGED'):binding.bind(side)


@pytest.mark.parametrize('fault',['environment','image','argv','pod','origins','extra','lab','common-pin'])
def test_foreign_or_changed_overlay_is_rejected(tmp_path,fault):
    envs,sides,docs=setup(tmp_path);base,target,common,clone=docs['baseline']
    if fault=='environment':target['environment_ref']['sha256']='0'*64
    elif fault=='image':target['engine']['image_digest']='foreign'
    elif fault=='argv':target['comparison_config']['launch']['argv'].append('--unreviewed')
    elif fault=='pod':target['kubernetes']['engine']['container_id']='containerd://'+'e'*64
    elif fault=='origins':target['origins']['trusted']['network']='foreign'
    elif fault=='extra':target['unreviewed_extension']=True
    elif fault=='lab':target['lab']=1
    clone.write_bytes(canonical_json(target))
    binding=CampaignTargetBindings(envs,sides,{'REQ-06':'stored_responses'},candidate_binding='prebound')
    with pytest.raises(ValueError):binding.bind('baseline',expected_common_sha256='0'*64 if fault=='common-pin' else None)


def test_staged_overlay_is_fresh_deferred_but_rebound_after_creation(tmp_path):
    envs,sides,docs=setup(tmp_path,'after_baseline')
    cfg={'executors':{'stored_responses':'kubernetes'},'adapter':{'name':'sglang'},'sides':sides,
        'update':{'mode':'external','allowed_checks':['REQ-06'],'kubernetes_candidate_binding':'after_baseline',
            'reviewed_normal_campaign':True,'review_all_selected_checks':True}}
    binding=CampaignTargetBindings(envs,sides,{'REQ-06':'stored_responses'},candidate_binding='after_baseline')
    files={location:(path,deferred) for location,path,deferred in requested_input_paths(cfg)}
    assert files[('sides','candidate','check_config','REQ-06','target')][1] is True
    assert files[('sides','baseline','check_config','REQ-06','target')][1] is False
    before=configuration_sha256(cfg,envs)
    base,target,common,clone=docs['candidate'];common.write_bytes(canonical_json(base));clone.write_bytes(canonical_json(target))
    assert configuration_sha256(cfg,envs)==before
    assert binding.bind('candidate',expected_common_sha256=sha256_hex(canonical_json(base)))=={'REQ-06':sha256_hex(canonical_json(target))}
    with pytest.raises(ValueError,match='KUBERNETES_CANDIDATE_BINDING_MUST_BE_FRESH'):
        CampaignTargetBindings(envs,sides,{'REQ-06':'stored_responses'},candidate_binding='after_baseline')


def test_unselected_overlay_and_non_kubernetes_modes_do_not_defer_or_bind(tmp_path):
    envs,sides,docs=setup(tmp_path)
    binding=CampaignTargetBindings(envs,sides,{},candidate_binding='prebound')
    assert binding.paths('baseline')==set() and binding.bind('baseline')=={}
    for raw in sides.values():raw['executors']['stored_responses']='manual'
    binding=CampaignTargetBindings(envs,sides,{'REQ-06':'stored_responses'},candidate_binding='prebound')
    assert binding.paths('candidate')==set()


def test_plain_http_executor_receives_per_check_pin_without_a_mode_option(tmp_path,monkeypatch):
    from guard.core import run
    from guard.core.select import select
    from guard.executors import run_binding
    from guard.models import Mode,Side,new_id
    from tests.builders import policy
    from tests.test_a1_stored_responses_product import inputs as executable_inputs
    from guard.store import Store
    env,_=inputs('0.5.23');_,_,_,pack,_=executable_inputs(tmp_path);pol=policy(pack.ref(),scope={'include':['REQ-06']})
    plan=select(pack,[env,env],pol,mode=Mode.update);item=next(i for i in plan.items if i.check_id=='REQ-06')
    observed=[]
    def factory(raw):
        observed.append(raw['_kubernetes_target_sha256'])
        raise ValueError('EXAMPLE_STOP_BEFORE_EXECUTOR_IO')
    monkeypatch.setattr(run,'_executor_for_item',lambda *a,**kw:(factory,None))
    monkeypatch.setattr(run_binding,'effective_values',lambda *a,**kw:(None,{}))
    raw={'stored_responses':{'target':'EXAMPLE-own-target'},'_kubernetes_target_sha256_by_check':{'REQ-06':'a'*64},
        '_kubernetes_target_sha256_by_executor':{'stored_responses':'b'*64}}
    config=run.RunConfig(executors={'stored_responses':'kubernetes'},raw=raw,attempt_id=new_id('ATTEMPT'))
    common={'id':new_id('EVD'),'plan':plan.ref(),'check_id':'REQ-06','side':Side.baseline,'environment':env.ref(),'refs':[plan.ref(),env.ref()]}
    evd=run._run_one(Store(tmp_path/'store'),pack.checks['REQ-06'],item,env,{},config,None,None,plan,common)
    assert observed==['a'*64]
    assert evd.execution.status.value=='ABORTED' and evd.execution.abort_reason=='EXECUTOR_FAILURE'
    assert not evd.normal_control.attempted


@pytest.mark.parametrize('scope',['ordinary','asymmetric'])
def test_overlay_hash_is_not_deferred_without_both_reviewed_binding_owners(tmp_path,scope):
    envs,sides,docs=setup(tmp_path,'after_baseline')
    cfg={'executors':{'stored_responses':'kubernetes'},'sides':sides,
        'update':{'mode':'external','allowed_checks':['REQ-06'],'kubernetes_candidate_binding':'after_baseline'}}
    if scope=='asymmetric':
        cfg['update'].update(reviewed_normal_campaign=True,review_all_selected_checks=True)
        sides['baseline']['update']={'reviewed_normal_campaign':False}
    selected=[deferred for location,path,deferred in requested_input_paths(cfg)
        if location==('sides','candidate','check_config','REQ-06','target')]
    assert selected==[False]
