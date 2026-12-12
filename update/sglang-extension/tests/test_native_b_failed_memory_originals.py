"""Existing helper exception samples, never GPU measurement/cleanup proof."""
from copy import deepcopy
import json
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import initialization_analysis as analysis,startup_budget,startup_inputs
from test_native_b_live import world,ENV
from test_native_b_startup_budget import VALUES


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('fail',[False,True])
def test_original_existing_queries_survive_stage_and_failed_budget_without_new_samples(version,fail,tmp_path,monkeypatch):
    recipe,envelope=world(tmp_path,monkeypatch,version,fail=fail);before=canonical_json(envelope);capture=recipe['project'](envelope)
    record,=capture['projection']['recordings'];call,=record['summary']['calls']
    expected=analysis.sglang_reuse_b_memory_query_inventory(record,call['operation'])
    value=startup_budget.startup_evidence_inputs(capture,VALUES,environment_ref=ENV,target_sha256='b'*64)
    if fail:
        stage=value['analysis']['observed_startup_stages']['startup_failure_inventory']['observations'][0]['stages'][0]
        row,=value['policy_bound_failed_load_costs']
        assert stage['original_memory_queries']==row['original_memory_queries']==expected
        assert expected['source_bound_helper_returns']==0 and expected['queries'][0]['phase']=='RAISE'
        assert 'initialization_memory_query_raised' in expected['gaps']
        assert not row['stage_completed_normally'] and not value['policy_bound_load_costs']
    else:
        row,=value['policy_bound_load_costs'];assert row['original_memory_queries']==expected
        assert expected['source_bound_helper_returns']==3 and expected['available_memory_sample_delta_gib']==1.0
    assert not expected['delta_is_owned_allocation'] and not expected['stage_peak_verified']
    assert not expected['gpu_completion_verified'] and not expected['budget_enforcement_verified'] and not expected['cleanup_verified']
    assert not value['observations']['supply_boot_complete']['value']
    assert canonical_json(envelope)==before


@pytest.mark.parametrize('damage',['physical','source','open','installation','gap'])
def test_missing_original_source_or_physical_recording_never_gets_qualified_failed_query_data(damage,tmp_path,monkeypatch):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23',fail=True);capture=recipe['project'](envelope)
    summary=capture['projection']['recordings'][0]['summary'];call,=summary['calls']
    if damage=='physical':summary['physical_process_binding_verified']=False
    elif damage=='source':call['source_pair_verified']=False
    elif damage=='open':summary['recording_closed']=False
    elif damage=='installation':summary['observer_installations']['EXAMPLE-installation']=False
    else:summary['gaps'].append('initialization_call_end_unobserved')
    inventory=analysis.sglang_reuse_b_startup_failure_inventory(capture['projection']['recordings'])
    assert all('original_memory_queries' not in s for g in inventory['observations'] for s in g['stages'])
    value=startup_budget.startup_evidence_inputs(capture,VALUES,environment_ref=ENV,target_sha256='b'*64)
    assert not value['policy_bound_failed_load_costs'] and not value['whole_scope_complete']


def test_old_summary_without_memory_records_is_not_filled_from_host_cost_or_new_sensor(tmp_path,monkeypatch):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23',fail=True);capture=recipe['project'](envelope)
    summary=capture['projection']['recordings'][0]['summary'];summary.pop('memory_query_observations')
    before=deepcopy(summary)
    value=startup_budget.startup_evidence_inputs(capture,VALUES,environment_ref=ENV,target_sha256='b'*64)
    row,=value['policy_bound_failed_load_costs'];assert 'original_memory_queries' not in row
    assert row['host_resources'] and summary==before


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check_id',['OBS-02','LIF-01'])
def test_failed_query_originals_reach_existing_guard_evd_res_report_with_no_gpu_or_enforcement_promotion(version,check_id,tmp_path,monkeypatch):
    from guard.models import Evidence,ExecStatus,load_pack
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from guard_sglang.observer_replay import SavedObserverExecutor
    from tests.builders import environment,policy,T0
    import test_native_b_live as fixture
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    monkeypatch.setattr(fixture,'ENV',env.ref().model_dump(mode='json'))
    recipe,envelope=world(tmp_path,monkeypatch,version,fail=True);settings={}
    for name,value in [('receipt',recipe['frame']['project'].keywords['receipt']),('envelope',envelope)]:
        raw=canonical_json(value);p=tmp_path/(name+'.json');p.write_bytes(raw);settings[name]=str(p);settings[name+'_sha256']=sha256_hex(raw)
    settings.update(target_sha256='b'*64,binding_sha256='c'*64)
    executor=SavedObserverExecutor('observation_state' if check_id=='OBS-02' else 'supply_boot',settings)
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE');check=pack.checks[check_id]
    values=VALUES if check_id=='LIF-01' else {'observation_state_required_components':['worker'],'profiler_backend_kind':'torch','profiler_required_ranks':['0']}
    pol=policy(pack.ref(),scope={'include':[check_id],'exclude':[]},values={check_id:values})
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan)
    draft=executor.run(check,env,values,None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B106-'+version.replace('.','')+check_id.replace('-',''),created_at=T0,data_origin=draft.data_origin,
        plan=plan.ref(),check_id=check_id,side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},
        artifacts=artifacts,**_normalize(check,draft)).seal();store.put(ev)
    results=judge_plan(store,pack,plan,T0,evidence=[ev]);report=build_report(store,pack,plan,T0,evidence=[ev],judged=results)
    row=(ev.observations['supply_boot_sessions'].value[0] if check_id=='LIF-01' else
        ev.observations['activation_steps'].value[0]['startup_failure_inventory']['observations'][0]['stages'][0])
    memory=row['original_memory_queries']
    assert memory['queries'][0]['phase']=='RAISE' and memory['source_bound_helper_returns']==0
    assert not memory['gpu_completion_verified'] and not memory['delta_is_owned_allocation']
    assert results[0].verdicts.security.value!='PASS' and 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
    assert report.hash_ok() and ev.hash_ok()
    persisted=json.loads(draft.artifacts[0].path.read_bytes())
    assert not persisted.get('new_live_execution',False)
