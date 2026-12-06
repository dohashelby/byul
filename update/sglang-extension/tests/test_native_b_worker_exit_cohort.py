"""Existing producer IO examples -> cohort gate -> unchanged normal archive.

No SGLang run, Linux kernel effect, stop implementation or cleanup claim.
"""
import base64
from copy import deepcopy
import json,stat,threading
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import worker_exit_cohort as host,armed_exit,armed_exit_observation as reader
from guard_sglang.native_b import termination,termination_recording,normal_episode
from test_native_b_process_tree import tree_example


def cohort_world(monkeypatch,version='0.5.23',*,count=1,parent_context=None,scope=None,child_context=None):
    config,envelope=tree_example(monkeypatch,version,parent_context=parent_context,scope=scope,child_context=child_context)
    for i in range(1,count):
        row=deepcopy(envelope['packet']['descendants'][0]);ctx=row['identity']['context']
        ctx.update(pid=ctx['pid']+i,start_ticks=ctx['start_ticks']+i)
        row['identity']['source_process_context']=deepcopy(ctx);row['identity']['namespace_pid_chain']=[ctx['pid']]
        envelope['packet']['descendants'].append(row)
    envelope['packet']['visited_pid_entries']+=count-1
    bundle={'config':config,'envelope':envelope}
    selected=[r['identity']['source_process_context'] for r in envelope['packet']['descendants']]
    _,_,receipt=termination.prepare_termination_session(version)
    cohort=host.prepare_worker_exit_cohort(bundle,selected,receipt,timeout_ms=1000,arm_validity_ms=80)
    preconditions=[];finals=[]
    for row in cohort['rows']:
        watch=row['config'];identity=next(r['identity'] for r in envelope['packet']['descendants']
            if r['identity']['source_process_context']==row['context'])
        offset=envelope['packet']['finished_ns']+100
        actor=deepcopy(identity);actor.update(observed_started_ns=offset+40,observed_finished_ns=offset+50)
        observer=deepcopy(envelope['packet']['observer_after']);observer.update(observed_started_ns=offset+10,observed_finished_ns=offset+20)
        prefix=termination_recording.canonical({'seq':0,'event':'START','payload':watch['expected_start'],
            'monotonic_ns':offset+25,'previous_sha256':'0'*64})
        uid=identity['context']['uid'];directory=[1,2,uid,stat.S_IFDIR|0o700,2,0,1,1]
        file=[1,3,uid,stat.S_IFREG|0o600,1,len(prefix),1,1]
        arm={'schema':reader.ARM_SCHEMA,'input_sha256':row['stdin_sha256'],'receipt_sha256':watch['receipt_sha256'],
            'nonce':watch['nonce'],**{k:watch['watch'][k] for k in ('version',*host.SCOPE)},
            'actor_after_pidfd':actor,'observer':observer,'pidfd_generation_bound':True,'first_check_not_exited':True,
            'first_check_started_ns':offset+60,'first_check_finished_ns':offset+70,'expires_ns':offset+60+80000000,
            'directory_identity':directory,'file_identity':file,'prefix_sha256':sha256_hex(prefix),'prefix_bytes':len(prefix),
            'prefix_read_finished_ns':offset+30,'execution_authorized':False,'producer_authenticated':False,'whole_scope_complete':False}
        arm_raw=reader.canonical(arm)+b'\n'
        now=deepcopy(actor);now.update(observed_started_ns=offset+80,observed_finished_ns=offset+90)
        observer_now=deepcopy(observer);observer_now.update(observed_started_ns=offset+80,observed_finished_ns=offset+90)
        pre={'arm_raw':arm_raw,'source_before_sha256':row['source_sha256'],'source_after_sha256':row['source_sha256'],
            'stdin_sha256':row['stdin_sha256'],'binding_now_sha256':cohort['binding_sha256'],
            'actor_now':now,'observer_now':observer_now,'checked_at_ns':offset+100,
            'stream_open':True,'arm_original_preserved':True,'transport_errors':[]}
        packet={'schema':reader.RESULT_SCHEMA,'input_sha256':row['stdin_sha256'],'receipt_sha256':watch['receipt_sha256'],
            'started_ns':offset+1,'finished_ns':offset+300,'arm_sha256':sha256_hex(arm_raw),
            'exit_between_monotonic_ns':[offset+60,offset+200],'read_started_ns':offset+210,'read_finished_ns':offset+250,
            'directory_identity_after':directory,'file_identity_after':file,'recording_sha256':sha256_hex(prefix),
            'recording_bytes':len(prefix),'recording_base64':base64.b64encode(prefix).decode(),
            'gaps':[],'current_actor_binding_after_exit_verified':False,'writer_of_all_bytes_authenticated':False,
            'exit_cause_verified':False,'cleanup_verified':False,'whole_scope_complete':False}
        final={k:pre[k] for k in ('source_before_sha256','source_after_sha256','stdin_sha256','arm_raw')}
        final.update(binding_before_sha256=cohort['binding_sha256'],binding_after_sha256=cohort['binding_sha256'],
            packet=packet,transport_report={'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},data_origin='EXAMPLE')
        preconditions.append(pre);finals.append(final)
    common={'arms':preconditions,'checked_at_ns':preconditions[-1]['checked_at_ns']+10,'binding_now_sha256':cohort['binding_sha256']}
    return cohort,bundle,receipt,common,finals


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_all_selected_current_streams_before_one_existing_approved_control(version,monkeypatch):
    cohort,tree,receipt,fresh,finals=cohort_world(monkeypatch,version,count=2);events=[]
    gate=host.WorkerExitCohortGate(cohort,tree,receipt)
    result=gate.invoke(lambda:events.append('fresh-all') or fresh,lambda:events.append('existing-approved'))
    assert events==['fresh-all','existing-approved'] and len(result['selected_streams_checked'])==2
    assert not result['execution_authorized'] and not result['entire_worker_inventory_verified']
    with pytest.raises(ValueError,match='ALREADY_CONSUMED'):gate.invoke(lambda:fresh,lambda:events.append('wrong'))
    review=host.review_worker_exit_cohort(cohort,tree,receipt,finals)
    assert review['selected_exits_all_observed'] and len(review['termination_bundles'])==2
    # Real START-only parser gap remains, independent kernel witness is distinct.
    assert review['missing'] and not review['resource_reclamation_verified']
    assert not review['source_role_or_error_cause_verified'] and not review['whole_scope_complete']


@pytest.mark.parametrize('damage',['missing','order','source','target','observer','first-exited','common-expired','common-past','snapshot','shape'])
def test_no_control_when_any_selected_stream_or_common_time_is_unverified(monkeypatch,damage):
    cohort,tree,receipt,fresh,_=cohort_world(monkeypatch,count=2);events=[]
    if damage=='missing':fresh['arms'].pop()
    if damage=='order':fresh['arms'].reverse()
    if damage=='source':fresh['arms'][1]['source_after_sha256']='0'*64
    if damage=='target':fresh['binding_now_sha256']='0'*64
    if damage=='observer':fresh['arms'][1]['observer_now']['process_state']='Z'
    if damage=='first-exited':
        value=json.loads(fresh['arms'][1]['arm_raw']);value['first_check_not_exited']=False
        fresh['arms'][1]['arm_raw']=reader.canonical(value)+b'\n'
    if damage=='common-expired':fresh['checked_at_ns']=json.loads(fresh['arms'][0]['arm_raw'])['expires_ns']
    if damage=='common-past':fresh['checked_at_ns']=fresh['arms'][0]['checked_at_ns']-1
    if damage=='snapshot':cohort['rows'][0]['snapshot_finished_ns']+=1
    if damage=='shape':fresh['arms']=[[]]
    with pytest.raises(ValueError):host.WorkerExitCohortGate(cohort,tree,receipt).invoke(lambda:fresh,lambda:events.append('wrong'))
    assert not events


@pytest.mark.parametrize('damage',['empty','unknown','duplicate','different-start','foreign-uid','target','transport','shape'])
def test_snapshot_selection_never_invents_worker_or_exempts_missing_originals(monkeypatch,damage):
    cohort,tree,receipt,_,_=cohort_world(monkeypatch);selected=[deepcopy(cohort['rows'][0]['context'])]
    if damage=='empty':selected=[]
    if damage=='unknown':selected[0]['pid']+=100
    if damage=='duplicate':selected*=2
    if damage=='different-start':selected[0]['start_ticks']+=1
    if damage=='foreign-uid':selected[0]['uid']+=1
    if damage=='target':tree['envelope']['binding_after_sha256']='0'*64
    if damage=='transport':tree['envelope']['transport_report']['capture_complete']=False
    if damage=='shape':selected=[[]]
    with pytest.raises(ValueError):host.prepare_worker_exit_cohort(tree,selected,receipt,timeout_ms=1000,arm_validity_ms=80)


@pytest.mark.parametrize('damage',['missing','source','target','origin','transport'])
def test_one_unavailable_or_invalid_peer_keeps_the_independent_exit_of_the_other(monkeypatch,damage):
    cohort,tree,receipt,_,finals=cohort_world(monkeypatch,count=2)
    if damage=='missing':finals[1]=None
    if damage=='source':finals[1]['source_after_sha256']='0'*64
    if damage=='target':finals[1]['binding_after_sha256']='0'*64
    if damage=='origin':finals[1]['data_origin']='FIELD_CANDIDATE'
    if damage=='transport':finals[1]['transport_report']['cleanup_errors']=['EXAMPLE-incomplete-retention']
    result=host.review_worker_exit_cohort(cohort,tree,receipt,finals)
    assert result['facts'][0]['same_snapshot_then_independent_kernel_exit_observed']
    assert not result['facts'][1]['same_snapshot_then_independent_kernel_exit_observed']
    assert not result['selected_exits_all_observed'] and result['missing']
    assert not result['resource_reclamation_verified'] and result['all_input_originals_must_be_retained_by_transport']


def test_existing_control_exception_identity_is_preserved_and_no_auto_retry(monkeypatch):
    cohort,tree,receipt,fresh,_=cohort_world(monkeypatch);failure=RuntimeError('EXAMPLE-private-control-failure')
    gate=host.WorkerExitCohortGate(cohort,tree,receipt)
    def approved():raise failure
    with pytest.raises(RuntimeError) as caught:gate.invoke(lambda:fresh,approved)
    assert caught.value is failure
    with pytest.raises(ValueError,match='ALREADY_CONSUMED'):gate.invoke(lambda:fresh,approved)


def test_same_gate_does_not_invoke_control_twice_concurrently(monkeypatch):
    cohort,tree,receipt,fresh,_=cohort_world(monkeypatch);gate=host.WorkerExitCohortGate(cohort,tree,receipt);events=[]
    def run():
        try:gate.invoke(lambda:fresh,lambda:events.append('approved'))
        except ValueError:events.append('consumed')
    threads=[threading.Thread(target=run) for _ in range(2)]
    for t in threads:t.start()
    for t in threads:t.join()
    assert events.count('approved')==1 and events.count('consumed')==1


def test_scan_detail_omission_remains_explicit_without_discarding_selected_exit_fact(monkeypatch):
    cohort,tree,receipt,_,finals=cohort_world(monkeypatch)
    tree['envelope']['packet']['gaps']=['process_descendant_detail_bound_reached']
    prepared=host.prepare_worker_exit_cohort(tree,[r['context'] for r in cohort['rows']],receipt,timeout_ms=1000,arm_validity_ms=80)
    # Reuse the already tested OWN nonce so original source/input binding stays
    # exact; no reader or receipt is changed to fill the omitted inventory.
    prepared['rows']=deepcopy(cohort['rows'])
    result=host.review_worker_exit_cohort(prepared,tree,receipt,finals)
    assert result['selected_exits_all_observed'] and 'selected_snapshot_has_gaps' in result['missing']
    assert result['original_snapshot_missing']==['process_descendant_detail_bound_reached']
    assert not result['entire_worker_inventory_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_normal_archive_replays_cohort_originals_and_retains_partial_qualification(version,tmp_path,monkeypatch):
    from test_native_b_normal_episode import example
    cli,args,old,_=example(tmp_path,monkeypatch,version)
    parent=json.loads(cli['records_raw'].splitlines()[0])['payload']['context']
    worker=old['review']['facts']['worker_states'][0]['context']
    cohort,tree,receipt,_,finals=cohort_world(monkeypatch,version,parent_context=parent,scope=args['preparation'],child_context=worker)
    result=host.review_worker_exit_cohort(cohort,tree,receipt,finals)
    args['termination_bundles']=result['termination_bundles'];args['process_tree_bundle']=tree
    archive=normal_episode.normal_startup_evidence_files(cli,**args)
    payloads={normal_episode.RECEIPT:archive['receipt_raw'],**archive['private_files']}
    replay=normal_episode.replay_normal_startup_files(payloads,receipt_sha256=sha256_hex(archive['receipt_raw']))
    witness=replay['review']['facts']['independent_process_tree']['source_worker_correspondences'][0]
    assert witness['same_generation_snapshot_then_kernel_exit_observed']
    assert not witness['control_cause_or_resource_reclamation_verified']
    assert replay['review']==archive['review'] and replay['review']['missing'] and not replay['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_cohort_originals_reach_existing_Guard_EVD_RES_RPT_without_scope_upgrade(version,tmp_path,monkeypatch):
    from pathlib import Path
    from guard.models import Evidence,DataOrigin,ExecStatus
    from guard.executors.base import DraftArtifact
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from tests.builders import T0
    from test_native_b_normal_episode import setup,VALUES
    from guard_sglang.native_b import parser_evidence
    from guard_sglang.native_b.normal_episode_executor import NormalStartupEpisodeExecutor
    pack,check,env,policy,previous,files=setup(tmp_path,monkeypatch,version)
    selected=json.loads(files['normal-episode-input.json']);cli=json.loads(files['normal-cli-envelope.json'])
    cli['records_raw']=files['normal-cli-original.jsonl'];used=set()
    args={'preparation':selected['preparation'],'worker_bundles':[
        parser_evidence._unpack_bundle(files,f'worker-{i:03d}',used) for i in range(selected['worker_count'])]}
    old_review=normal_episode.replay_normal_startup_files(files,receipt_sha256=previous.receipt_sha256)['review']
    parent=json.loads(cli['records_raw'].splitlines()[0])['payload']['context']
    worker=old_review['facts']['worker_states'][0]['context']
    cohort,tree,receipt,_,finals=cohort_world(monkeypatch,version,parent_context=parent,scope=args['preparation'],child_context=worker)
    reviewed=host.review_worker_exit_cohort(cohort,tree,receipt,finals)
    args.update(termination_bundles=reviewed['termination_bundles'],process_tree_bundle=tree)
    archive=normal_episode.normal_startup_evidence_files(cli,**args)
    payloads={normal_episode.RECEIPT:archive['receipt_raw'],**archive['private_files']}
    executor=NormalStartupEpisodeExecutor(payloads,receipt_sha256=sha256_hex(archive['receipt_raw']),
        expected_scope=previous.expected_scope,policy_values_sha256=previous.policy_values_sha256)
    def own_io(workdir):
        Path(workdir).mkdir(parents=True,exist_ok=True);artifacts=[]
        for name,raw in payloads.items():
            p=Path(workdir)/name;p.write_bytes(raw);artifacts.append(DraftArtifact(name=name,path=p,collector='EXAMPLE-cohort-private-IO-double'))
        return artifacts
    monkeypatch.setattr(executor,'_persist',own_io)
    draft=executor.run(check,env,VALUES,None,tmp_path/'draft')
    assert draft.status==ExecStatus.ABORTED and draft.data_origin==DataOrigin.EXAMPLE and not draft.normal_control.attempted
    store=Store(tmp_path/'store');store.put(env);store.put(policy);plan=select(pack,[env],policy);store.put(plan);artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    evidence=Evidence(id='EVD-B64-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal()
    store.put(evidence);results=judge_plan(store,pack,plan,T0,evidence=[evidence])
    report=build_report(store,pack,plan,T0,evidence=[evidence],judged=results)
    assert evidence.hash_ok() and report.hash_ok() and results[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
    steps=evidence.observations['activation_steps'].value
    snapshot=next(s for s in steps if s['component']=='independent_selected_parent_process_snapshot')
    assert snapshot['observations']['source_worker_correspondences'][0]['same_generation_snapshot_then_kernel_exit_observed']
    assert any(a['name']=='termination-000-journal.jsonl' for a in artifacts)
    assert payloads['termination-000-journal.jsonl']==base64.b64decode(finals[0]['packet']['recording_base64'])
