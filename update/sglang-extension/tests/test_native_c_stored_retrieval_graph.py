"""Exact pinned source support on original Guard graph; no actor or HTTP trial."""
from copy import deepcopy
from pathlib import Path
import json,shutil
import pytest
from guard.models import Evidence,canonical_json,load_pack
from guard.executors.base import EvidenceDraft
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT,T0,environment,policy
from test_native_c_owned_support import FIX
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.owned_support import probe_owned_api
from guard_sglang.native_c.stored_retrieval_support import attach_stored_retrieval_source,review_stored_retrieval_source_report,ARTIFACT


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing_artifact','different_attempt','changed_source','upgraded_claim'])
def test_support_source_is_replayed_on_same_original_Guard_EVD_RES_RPT_without_changing_verdict(tmp_path,version,state):
    source=tmp_path/'fixed-source';original=probe_owned_api(version,FIX/version)
    for relative in original['source_pins']:
        path=source/relative;path.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(FIX/version/relative,path)
    pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['REQ-06']
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(pack.ref(),scope={'include':['REQ-06']},values={'REQ-06':{'stored_origins':['direct'],
        'stored_operations':['read'],'stored_retention':'retain-owned-lab-objects'}})
    plan=select(pack,[env],pol);attempt='EXAMPLE-stored-source-graph'
    draft=EvidenceDraft(status='COMPLETED',data_origin='EXAMPLE',normal_control={'attempted':False,'succeeded':None},
        challenges=[{'step':step,'attempted':False} for step in check.challenge_steps],
        observations={o.key:{'value':None,'collected':False} for o in check.required_observations})
    before=deepcopy(draft.observations)
    args=dict(check=check,env=env,policy=pol,plan=plan,attempt_id=attempt,target_sha256='a'*64,source_root=source,workdir=tmp_path/'capture')
    assert attach_stored_retrieval_source(draft,**args) is draft and draft.observations==before
    with pytest.raises(ValueError,match='ALREADY_ATTACHED'):attach_stored_retrieval_source(draft,**args)
    artifact=draft.artifacts[0];packet=json.loads(artifact.path.read_bytes())
    if state=='different_attempt':packet['scope']['attempt_id']='EXAMPLE-different-attempt'
    if state=='upgraded_claim':packet['actual_actor_owner_effect_verified']=True
    artifact.path.write_bytes(canonical_json(packet))
    if state=='changed_source':
        path=source/'sglang/srt/entrypoints/openai/serving_responses.py';path.write_bytes(path.read_bytes()+b'\n# EXAMPLE unreviewed source\n')
    store=Store(tmp_path/'store');put_pack(store,pack.path)
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    if state!='missing_artifact':
        blob=store.put_artifact(artifact.path.read_bytes());artifacts.append({'name':ARTIFACT,'path':blob.path,
            'sha256':blob.sha256,'bytes':blob.bytes,'collected_at':T0,'collector':artifact.collector})
    evd=Evidence(id='EVD-EXAMPLE-stored-source-support',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),
        check_id='REQ-06',side='single',environment=env.ref(),execution={'status':'COMPLETED','attempt_id':attempt},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=attempt)
    report=build_report(store,pack,plan,as_of=T0,attempt_id=attempt);store.put(report)
    if state!='normal':
        with pytest.raises(ValueError):review_stored_retrieval_source_report(store,report.ref(),evd.ref(),source_root=source)
    else:
        reviewed=review_stored_retrieval_source_report(store,report.ref(),evd.ref(),source_root=source)
        assert reviewed['same_selected_source_support_graph_verified'] and reviewed['original_observations_and_verdict_preserved']
        assert reviewed['original_security_verdict']==result.verdicts.security.value!='PASS'
        assert not reviewed['actual_actor_owner_effect_verified'] and not reviewed['actual_target_source_binding_verified']
        assert not reviewed['whole_check_verified'] and not reviewed['official_report']
