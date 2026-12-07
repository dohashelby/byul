"""Existing actual OWN plugin source calls -> unchanged Guard; EXAMPLE only."""
from copy import deepcopy
from pathlib import Path
import json,tempfile,os
import pytest
from guard.models import canonical_json,sha256_hex,load_pack,Evidence,ExecStatus
from guard.executors.base import DraftArtifact
from guard.core.select import select
from guard.core.run import _normalize
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import environment,policy,T0
from guard_sglang.native_b import plugin_originals as subject,startup_inputs,original_bundle
from test_native_b_parser_support import world,envelope

ROOT=Path(__file__).resolve().parents[2]


def test_generic_template_factory_cannot_implicitly_select_the_new_original_kind():
    from guard_sglang.native_b.original_inputs import original_executor_inputs
    with pytest.raises(ValueError,match='DEDICATED_ORIGINAL_FACTORY_REQUIRED'):
        original_executor_inputs(kind='plugin_actor',manifest_sha256='1'*64,environment_ref={},target_sha256='2'*64,
            binding_sha256='3'*64,capture_attempt_sha256='4'*64,payloads={})


def setup(tmp_path,monkeypatch,version):
    pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['SUP-10']
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,
        'revision':startup_inputs.REVISION,'inventory_sha256':'a'*64})
    pol=policy(pack.ref(),scope={'include':['SUP-10'],'exclude':[]})
    original=startup_inputs.prepare_startup_trial_inputs
    def selected(version,args,**bindings):
        bindings.update(environment_sha256=env.ref().sha256,policy_sha256=pol.ref().sha256)
        return original(version,args,**bindings)
    monkeypatch.setattr(startup_inputs,'prepare_startup_trial_inputs',selected)
    p,r,probe,_,_,actor,*_=world(tmp_path,monkeypatch,version,case='normal_start')
    e=envelope(r,probe,actor,p);records=e.pop('records_raw')
    data={'preparation_raw':canonical_json(p),'envelope_raw':canonical_json(e),'records_raw':records}
    for name in subject.PAIRS:data[name+'_sha256']=sha256_hex(data[name+'_raw'])
    data.update(environment_ref=env.ref().model_dump(mode='json'),target_sha256=p['target_sha256'],
        binding_sha256=p['binding_sha256'],capture_attempt_sha256=p['attempt_sha256'],
        selected_policy_sha256=pol.ref().sha256,normal_launch_plan_sha256=p['normal_launch_plan_sha256'])
    return pack,check,env,pol,subject.PluginActorOriginalExecutor(**data)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_actor_plugin_return_without_cli_call_reaches_closed_original_factory(version,tmp_path,monkeypatch):
    _,check,env,_,executor=setup(tmp_path,monkeypatch,version)
    result=executor.prepare(check,env,{})
    assert result['analysis_available'] and result['analysis']['collection_kind']=='source_actor'
    assert result['analysis']['group_returns'][0]['eligible_source_group_return_observed']
    assert not result['analysis']['group_returns'][0]['actual_plugin_hook_invocation_verified']
    assert not result['whole_check_verified']
    public,private=executor._payloads(result);payloads={**public,**private}
    selected={k:executor.inputs[k] for k in ('environment_ref',*subject.SELECTED)}
    factory=subject.plugin_actor_original_factory(manifest_sha256=sha256_hex(public[executor.artifact_name]),
        payloads=payloads,**selected)
    assert factory.prepare(check,env,{})==result
    manifest=json.loads(public[executor.artifact_name]);assert set(manifest['originals'])=={'preparation_raw','envelope_raw','records_raw','review'}
    restored=original_bundle.restore_replay_original_payloads(payloads,kind='plugin_actor',
        manifest_sha256=sha256_hex(public[executor.artifact_name]))
    assert not restored['saved_review_used_for_qualification']


@pytest.mark.parametrize('damage',['source','policy','attempt','plan','raw','extra'])
def test_foreign_current_selection_or_changed_wire_is_not_accepted_as_approval(damage,tmp_path,monkeypatch):
    _,check,env,_,executor=setup(tmp_path,monkeypatch,'0.5.23')
    if damage=='source':
        v=json.loads(executor.inputs['envelope_raw']);v['source_after_sha256']='0'*64
        executor.inputs['envelope_raw']=canonical_json(v);executor.inputs['envelope_sha256']=sha256_hex(executor.inputs['envelope_raw'])
    elif damage=='policy':executor.inputs['selected_policy_sha256']='0'*64
    elif damage=='attempt':executor.inputs['capture_attempt_sha256']='0'*64
    elif damage=='plan':executor.inputs['normal_launch_plan_sha256']='0'*64
    elif damage=='raw':executor.inputs['records_raw']+=b' '
    else:
        v=json.loads(executor.inputs['envelope_raw']);v['records_raw']='not an original byte transport'
        executor.inputs['envelope_raw']=canonical_json(v);executor.inputs['envelope_sha256']=sha256_hex(executor.inputs['envelope_raw'])
    with pytest.raises(ValueError):executor.prepare(check,env,{})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_transport_gap_retains_known_return_but_never_qualifies_it(version,tmp_path,monkeypatch):
    _,check,env,_,executor=setup(tmp_path,monkeypatch,version)
    value=json.loads(executor.inputs['envelope_raw']);value['transport_report']['capture_complete']=False
    executor.inputs.update(envelope_raw=canonical_json(value),envelope_sha256=sha256_hex(canonical_json(value)))
    result=executor.prepare(check,env,{})
    assert not result['analysis_available']
    assert result['analysis']['group_returns'] and not result['analysis']['group_returns'][0]['eligible_source_group_return_observed']
    assert not result['observations']['supply_boot_complete']['value']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actor_originals_private_writer_platform_and_original_Guard_evd_res_rpt(version,tmp_path,monkeypatch):
    pack,check,env,pol,executor=setup(tmp_path,monkeypatch,version)
    with tempfile.TemporaryDirectory(prefix='owned-b125-plugin-') as folder:
        actual=executor.run(check,env,{},None,Path(folder)/'private')
        assert actual.status==ExecStatus.ABORTED and not actual.normal_control.attempted
        if os.name=='posix':assert actual.artifacts and actual.config['originals_persisted']
        else:assert not actual.artifacts and actual.abort_reason=='SGLANG_PLUGIN_ACTOR_PRIVATE_OUTPUT_UNAVAILABLE'
    def calibration(result,workdir):
        public,private=executor._payloads(result);Path(workdir).mkdir(parents=True,exist_ok=True);items=[]
        for name,raw in {**public,**private}.items():
            p=Path(workdir)/name;p.write_bytes(raw);items.append(DraftArtifact(name=name,path=p,collector='EXAMPLE-private-IO-calibration'))
        return items
    monkeypatch.setattr(executor,'_persist',calibration)
    draft=executor.run(check,env,{},None,tmp_path/'draft')
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan);artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B125-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,
        plan=plan.ref(),check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},
        artifacts=artifacts,**_normalize(check,draft)).seal();store.put(ev)
    results=judge_plan(store,pack,plan,T0,evidence=[ev]);report=build_report(store,pack,plan,T0,evidence=[ev],judged=results);store.put(report)
    assert ev.hash_ok() and report.hash_ok() and results[0].verdicts.security.value!='PASS'
    assert not ev.observations['supply_boot_complete'].value and not ev.observations['supply_boot_record_authenticated'].value
    assert ev.observations['supply_boot_native_consumption'].collected
    assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
