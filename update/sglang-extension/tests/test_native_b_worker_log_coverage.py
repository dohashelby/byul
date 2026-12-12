"""Actual OWN logging producer -> missing-detail consumer; no engine result."""
from copy import deepcopy
import pytest
from guard_sglang.native_b import worker_error_log as consumer
from test_native_b_worker_error_log import example,envelope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',['normal','missing-last','missing-first','export-count','generation','missing-status','empty','omitted'])
def test_original_records_survive_independent_final_counter_coverage(version,case,tmp_path,monkeypatch):
    module,observer,config,records,sink,_=example(tmp_path,monkeypatch,version)
    count=0 if case=='empty' else 17 if case=='omitted' else 2
    try:
        for _ in range(count):assert module.run_scheduler_process() is module.sentinel
    finally:observer.close()
    status=observer.status();retained=deepcopy(records)
    assert len(sink.records)==count and len(retained)==min(count,16)
    # Only owned copied wire is omitted/changed; the actual observer, engine
    # source, runtime callbacks and original record list remain untouched.
    if case=='missing-last':retained.pop()
    if case=='missing-first':retained.pop(0)
    if case=='export-count':status['export_callback_return_count']=1
    if case=='generation':status['current_install_process']=False
    if case=='missing-status':status=None
    review=consumer.project_worker_error_log(envelope(config,retained,status),config=config)
    coverage=review['recording_coverage']
    assert len(review['records'])==len(retained)
    assert all(row['eligible_source_logrecord_filter_fact'] for row in review['records'])
    assert coverage['retained_detail_count']==len(retained)
    assert coverage['final_status_covers_retained_detail_set']==(case in ('normal','empty'))
    assert coverage['details_complete']==(case in ('normal','empty'))
    if case in ('missing-last','missing-first','export-count'):
        assert 'worker_error_log_retained_record_coverage_unverified' in review['missing']
    if case=='missing-last':assert coverage['missing_detail_sequences']==[2]
    if case=='missing-first':assert coverage['missing_detail_sequences']==[1]
    if case=='generation':assert 'worker_error_log_install_generation_unverified' in review['missing']
    if case=='missing-status':assert 'worker_error_log_final_status_unavailable' in review['missing']
    if case=='empty':assert 'worker_error_log_record_unobserved' in review['missing']
    if case=='omitted':
        assert coverage['matching_source_record_count']==17 and coverage['detail_omitted_count']==1
        assert 'worker_error_log_detail_or_observation_gap' in review['missing']
    assert not review['whole_scope_complete'] and not review['original_primary_log_sink_write_verified']
    assert coverage['counter_is_not_an_error_or_cleanup_original']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_original_coverage_reaches_existing_guard_without_fabricating_violation(version,tmp_path,monkeypatch):
    from pathlib import Path
    from guard.models import Evidence,ExecStatus,sha256_hex
    from guard.executors.base import DraftArtifact
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from tests.builders import T0
    from guard_sglang.native_b import normal_episode as archive
    from guard_sglang.native_b.normal_episode_executor import NormalStartupEpisodeExecutor
    from test_native_b_normal_episode import setup,VALUES
    from test_native_b_error_exit_correspondence import world
    selected=tmp_path/'selected';selected.mkdir()
    pack,check,env,policy,previous,_=setup(selected,monkeypatch,version)
    original=tmp_path/'original';original.mkdir()
    cli,kwargs=world(original,monkeypatch,version)
    log=kwargs['worker_error_log_bundles'][0]['envelope']
    assert log['records_raw'] and log['observer_status']['export_callback_return_count']==1
    # This missing-owned-wire comparison is not a runtime error injection.
    log['records_raw']=b''
    bundle=archive.normal_startup_evidence_files(cli,**kwargs)
    payloads={archive.RECEIPT:bundle['receipt_raw'],**bundle['private_files']}
    runtime=NormalStartupEpisodeExecutor(payloads,receipt_sha256=sha256_hex(bundle['receipt_raw']),
        expected_scope=previous.expected_scope,policy_values_sha256=previous.policy_values_sha256)
    def own_io(workdir):
        Path(workdir).mkdir(parents=True,exist_ok=True);items=[]
        for name,data in payloads.items():
            p=Path(workdir)/name;p.write_bytes(data);items.append(DraftArtifact(name=name,path=p,collector='EXAMPLE-B90-private-IO'))
        return items
    monkeypatch.setattr(runtime,'_persist',own_io)
    draft=runtime.run(check,env,VALUES,None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    db=Store(tmp_path/'store');db.put(env);db.put(policy);plan=select(pack,[env],policy);db.put(plan);artifacts=[]
    for item in draft.artifacts:
        saved=db.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B90-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal()
    db.put(ev);results=judge_plan(db,pack,plan,T0,evidence=[ev]);report=build_report(db,pack,plan,T0,evidence=[ev],judged=results)
    assert ev.hash_ok() and report.hash_ok() and results[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
    assert 'worker_error_log_retained_record_coverage_unverified' in ev.observations['activation_missing'].value
    step=next(s for s in ev.observations['activation_steps'].value if s['component']=='source_worker_hash_only_error_log_records')
    coverage=step['observations'][0]['log']['recording_coverage']
    assert coverage['retained_detail_count']==0 and coverage['missing_detail_sequences']==[1]
    assert not coverage['details_complete']
