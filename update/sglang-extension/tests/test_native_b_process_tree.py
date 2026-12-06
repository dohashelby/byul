"""Own process-tree producer/consumer examples; no Linux/SGLang claim."""
from copy import deepcopy
import json
import time
import types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import process_tree as consumer,process_tree_observation as producer
from guard_sglang.native_b import normal_episode,parser_evidence,parser_effects
from test_native_b_process import world_process


def tree_example(monkeypatch,version='0.5.23',parent_context=None,scope=None,empty=False,gaps=(),child_context=None):
    _,old,_=world_process();parent=deepcopy(old['packet']['observed_identity'])
    if parent_context is not None:
        parent.update(context=deepcopy(parent_context),source_process_context=deepcopy(parent_context),namespace_pid_chain=[parent_context['pid']])
    context=parent['context'];pid=context['pid'];actor=deepcopy(parent);child=deepcopy(parent)
    for item,offset in ((actor,100),(child,1)):
        item['context']={**context,'pid':pid+offset,'start_ticks':context['start_ticks']+offset}
        item['source_process_context']=deepcopy(item['context']);item['namespace_pid_chain']=[pid+offset]
    if child_context is not None:
        child.update(context=deepcopy(child_context),source_process_context=deepcopy(child_context),namespace_pid_chain=[child_context['pid']])
    bindings={k:old['packet'][k] for k in producer.SCOPE if k!='version'}
    if scope is not None:bindings.update({k:scope[k] for k in bindings})
    config=consumer.prepare_process_tree_input(parent,version=version,**bindings,timeout_ms=1000)
    recipe=consumer.process_tree_recipe(config);process=producer.dependency(config)
    def inspect(selected):
        value=deepcopy(actor if selected==actor['context']['pid'] else parent)
        value.update(observed_started_ns=time.monotonic_ns(),observed_finished_ns=time.monotonic_ns())
        return value
    def scan(helper,selected,deadline):
        value=deepcopy(child);value.update(observed_started_ns=time.monotonic_ns(),observed_finished_ns=time.monotonic_ns())
        return ([] if empty else [{'parent_observer_pid':pid,'identity':value}],3,0,list(gaps))
    monkeypatch.setattr(process,'inspect_process',inspect)
    monkeypatch.setattr(producer,'dependency',lambda cfg:process)
    monkeypatch.setattr(producer,'_scan',scan)
    monkeypatch.setattr(producer,'sys',types.SimpleNamespace(platform='linux'))
    monkeypatch.setattr(producer,'os',types.SimpleNamespace(name='posix',getpid=lambda:actor['context']['pid']))
    packet=producer.observe(config)
    envelope={'source_before_sha256':recipe['source_sha256'],'source_after_sha256':recipe['source_sha256'],
        'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':bindings['binding_sha256'],
        'binding_after_sha256':bindings['binding_sha256'],'observer_before':actor['context'],'observer_after':actor['context'],
        'same_observer_executable_before_after':True,'packet':packet,'data_origin':'EXAMPLE',
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return config,envelope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('empty',[True,False])
def test_actual_producer_packet_contract_preserves_snapshot_vs_role_absence_and_cleanup(monkeypatch,version,empty):
    config,envelope=tree_example(monkeypatch,version,empty=empty)
    review=consumer.project_process_tree(envelope,config=config)
    assert review['selected_parent_generation_observed'] and review['bounded_scan_without_reported_gaps']
    assert review['no_descendant_seen_in_bounded_snapshot'] is empty
    assert not review['lifetime_worker_absence_verified'] and not review['actual_worker_inventory_complete']
    assert not review['cleanup_or_device_release_verified'] and not review['whole_scope_complete']
    if not empty:
        row=review['observed_descendants'][0]
        assert row['eligible_same_parent_snapshot_fact'] and not row['actual_source_worker_role_verified']
        assert row['identity']['host_resources']['peak_scope']=='process_lifetime'


@pytest.mark.parametrize('damage',['source','input','shape','private','count','duplicate','effect','time','bad-gap','foreign-uid'])
def test_changed_source_invalid_wire_or_fabricated_effect_is_rejected(monkeypatch,damage):
    config,envelope=tree_example(monkeypatch);p=envelope['packet']
    if damage=='source':envelope['source_after_sha256']='0'*64
    if damage=='input':envelope['stdin_sha256']='0'*64
    if damage=='shape':p['descendants']={}
    if damage=='private':p['descendants'][0]['identity']['cmdline']='EXAMPLE-never-collected'
    if damage=='count':p['visited_pid_entries']=True
    if damage=='duplicate':p['descendants']*=2
    if damage=='effect':p['cleanup_or_device_release_verified']=True
    if damage=='time':p['finished_ns']=p['started_ns']-1
    if damage=='bad-gap':p['gaps']=[{}]
    if damage=='foreign-uid':p['descendants'][0]['identity']['context']['uid']+=1
    with pytest.raises(ValueError):consumer.project_process_tree(envelope,config=config)


@pytest.mark.parametrize('damage',['parent','actor','binding','transport','cleanup','parent-link','clock','bound'])
def test_partial_original_remains_visible_without_qualified_snapshot_or_absence(monkeypatch,damage):
    config,envelope=tree_example(monkeypatch);p=envelope['packet']
    if damage=='parent':
        p['parent_after']['context']['start_ticks']+=1;p['parent_after']['source_process_context']['start_ticks']+=1
    if damage=='actor':envelope['observer_after']['start_ticks']+=1
    if damage=='binding':envelope['binding_after_sha256']='0'*64
    if damage=='transport':envelope['transport_report']['collection_gap']=True
    if damage=='cleanup':envelope['transport_report']['cleanup_errors']=['EXAMPLE-transport-cleanup-error']
    if damage=='parent-link':p['descendants'][0]['parent_observer_pid']=9999
    if damage=='clock':
        p['descendants'][0]['identity']['context']['time_offsets_sha256']='0'*64
        p['descendants'][0]['identity']['source_process_context']['time_offsets_sha256']='0'*64
    if damage=='bound':p['gaps']=['process_descendant_detail_bound_reached']
    review=consumer.project_process_tree(envelope,config=config)
    assert not review['no_descendant_seen_in_bounded_snapshot']
    assert review['packet_sha256'] and not review['lifetime_worker_absence_verified']
    if damage!='bound':assert not review['observed_descendants'][0]['eligible_same_parent_snapshot_fact']


def test_real_platform_unsupported_is_explicit_without_inspection(monkeypatch):
    _,e,_=world_process();identity=e['packet']['observed_identity']
    config=consumer.prepare_process_tree_input(identity,version='0.5.23',
        **{k:e['packet'][k] for k in producer.SCOPE if k!='version'})
    monkeypatch.setattr(producer,'sys',types.SimpleNamespace(platform='unsupported-example'))
    result=producer.observe(config)
    assert result['gaps']==['linux_process_tree_support_unavailable'] and not result['descendants']
    assert result['parent_before'] is None and not result['lifetime_worker_absence_verified']


def test_observed_parent_links_ignore_unrelated_cycles_and_older_reparented_generation():
    edges=[{'pid':2,'parent_pid':1,'start_ticks':11},{'pid':3,'parent_pid':2,'start_ticks':12},
        {'pid':4,'parent_pid':1,'start_ticks':1},{'pid':5,'parent_pid':6,'start_ticks':12},
        {'pid':6,'parent_pid':5,'start_ticks':12}]
    assert producer.descendants(edges,1,10)=={2:11,3:12}


@pytest.mark.parametrize('case',['normal','pid-bound','time-bound','entry-changed','foreign-uid','detail-bound'])
def test_real_scan_logic_bounds_partial_results_and_closes_its_proc_directory(monkeypatch,case):
    import contextlib,stat
    _,example,_=world_process();parent=example['packet']['observed_identity'];root_pid=parent['context']['pid'];closed=[]
    pids=[root_pid,root_pid+1,root_pid+2];edges={pid:{'pid':pid,'parent_pid':root_pid if pid!=root_pid else 1,
        'start_ticks':parent['context']['start_ticks']+(pid-root_pid)} for pid in pids}
    def link(helper,root,pid):
        if case=='entry-changed' and pid==pids[1]:raise ProcessLookupError
        return edges[pid]
    def identity(pid):
        row=deepcopy(parent);row['context']={**parent['context'],'pid':pid,'start_ticks':edges[pid]['start_ticks']};return row
    @contextlib.contextmanager
    def entries(root):yield iter(types.SimpleNamespace(name=str(pid)) for pid in pids)
    fake=types.SimpleNamespace(open=lambda *a,**k:42,close=closed.append,scandir=entries,O_RDONLY=0,O_DIRECTORY=0,O_NOFOLLOW=0,
        stat=lambda name,**k:types.SimpleNamespace(st_mode=stat.S_IFDIR,st_uid=parent['context']['uid']+(case=='foreign-uid' and int(name)==pids[1])),
        geteuid=lambda:parent['context']['uid'])
    monkeypatch.setattr(producer,'os',fake);monkeypatch.setattr(producer,'_read_link',link)
    monkeypatch.setattr(producer,'time',types.SimpleNamespace(monotonic_ns=lambda:2))
    if case=='pid-bound':monkeypatch.setattr(producer,'MAX_PIDS',2)
    if case=='detail-bound':monkeypatch.setattr(producer,'MAX_DESCENDANTS',1)
    rows,count,skipped,gaps=producer._scan(types.SimpleNamespace(inspect_process=identity),parent,1 if case=='time-bound' else 3)
    assert closed==[42]
    expected={'pid-bound':'process_namespace_scan_bound_reached','time-bound':'process_namespace_scan_time_bound_reached',
        'entry-changed':'process_namespace_entry_unreadable_or_changed','detail-bound':'process_descendant_detail_bound_reached'}
    if case in expected:assert expected[case] in gaps
    if case=='normal':assert len(rows)==2 and count==3 and not gaps
    if case=='foreign-uid':assert skipped==1 and len(rows)==1


@pytest.mark.parametrize('damage',['dependency','too-long','wrong-watch'])
def test_recipe_does_not_accept_foreign_helpers_or_unbounded_inputs(damage):
    _,e,_=world_process();identity=e['packet']['observed_identity']
    config=consumer.prepare_process_tree_input(identity,version='0.5.23',**{k:e['packet'][k] for k in producer.SCOPE if k!='version'})
    if damage=='dependency':config['process_source_zlib_base64']='AA=='
    if damage=='too-long':config['watch']['timeout_ms']=3001
    if damage=='wrong-watch':config['watch']['unexpected']=True
    with pytest.raises(ValueError):consumer.process_tree_recipe(config)


@pytest.mark.parametrize('damage',['truncated','extra-stream','expanded-too-large'])
def test_compressed_immutable_helper_is_bounded_and_requires_the_exact_original_bytes(damage):
    import base64,zlib
    _,e,_=world_process();config=consumer.prepare_process_tree_input(e['packet']['observed_identity'],version='0.5.23',
        **{k:e['packet'][k] for k in producer.SCOPE if k!='version'})
    encoded=config['process_source_zlib_base64'];raw=base64.b64decode(encoded)
    if damage=='truncated':raw=raw[:-1]
    if damage=='extra-stream':raw+=zlib.compress(b'EXAMPLE-extra')
    if damage=='expanded-too-large':raw=zlib.compress(b'A'*(producer.PROCESS_BYTES+1000))
    config['process_source_zlib_base64']=base64.b64encode(raw).decode()
    with pytest.raises(ValueError,match='DEPENDENCY_UNVERIFIED'):producer.dependency(config)


@pytest.mark.parametrize('case',['normal','exec-error','target-after','source','cleanup','noncanonical','packet-invalid','unsupported'])
def test_existing_ordered_collector_contract_preserves_final_checks_cleanup_and_original_stdout(monkeypatch,case):
    config,envelope=tree_example(monkeypatch);packet=envelope['packet'];events=[]
    if case=='unsupported':
        packet.update(observer_before=None,observer_after=None,parent_before=None,parent_after=None,descendants=[],visited_pid_entries=0,
            gaps=['linux_process_tree_support_unavailable'])
    if case=='packet-invalid':packet['cleanup_or_device_release_verified']=True
    raw=canonical_json(packet)
    if case=='noncanonical':raw+=b'\n'
    def inspect(phase):
        events.append(phase)
        return '0'*64 if case=='target-after' and phase=='target_after' else config['watch']['binding_sha256']
    def execute(request):
        events.append('execute')
        assert request['stage']=='process_tree_snapshot' and request['read_only'] is True
        assert len(request['stdin'])<=16384 and json.loads(request['stdin'])==config
        assert request['source']==consumer.process_tree_recipe(config)['source']
        if case=='exec-error':raise OSError('EXAMPLE-private-transport-text-must-not-be-exported')
        return {'source_sha256':'0'*64 if case=='source' else sha256_hex(request['source']),
            'stdin_sha256':sha256_hex(request['stdin']),'binding_before_sha256':config['watch']['binding_sha256'],
            'binding_after_sha256':config['watch']['binding_sha256'],'exit_code':0,'stdout_complete':True,'stdout':raw,'cleanup_complete':True}
    def finish():
        events.append('finish');return {'capture_complete':True,'collection_gap':False,'cleanup_errors':['EXAMPLE_CLEANUP_FAILURE'] if case=='cleanup' else []}
    result=consumer.collect_process_tree(config,inspect_binding=inspect,execute_readonly=execute,finish=finish,
        limits={'reader_timeout_ms':5000,'metadata_bytes':1048576,'recording_bytes':1048576},data_origin='EXAMPLE')
    assert events[-2:]==['target_after','finish'] and events.count('finish')==1
    assert 'EXAMPLE-private-transport-text' not in repr(result)
    if case in ('normal','target-after','cleanup','unsupported'):
        assert result['private_packet_raw']==raw and result['envelope']['packet']==packet
        review=result['candidate'];assert review is not None
        if case=='normal':assert review['observed_descendants'][0]['eligible_same_parent_snapshot_fact']
        else:
            assert not review['bounded_scan_without_reported_gaps']
            assert not any(r['eligible_same_parent_snapshot_fact'] for r in review['observed_descendants'])
    else:
        assert result['candidate'] is None and result['audit']['collection_gaps']
    assert not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_snapshot_originals_join_selected_normal_archive_without_replacing_worker_roles(tmp_path,monkeypatch,version):
    from test_native_b_normal_episode import example
    cli,kwargs,_,_=example(tmp_path,monkeypatch,version,components=False)
    context=json.loads(cli['records_raw'].splitlines()[0])['payload']['context']
    config,envelope=tree_example(monkeypatch,version,parent_context=context,scope=kwargs['preparation'])
    kwargs['process_tree_bundle']={'config':config,'envelope':envelope}
    archived=normal_episode.normal_startup_evidence_files(cli,**kwargs)
    payloads={normal_episode.RECEIPT:archived['receipt_raw'],**archived['private_files']}
    replay=normal_episode.replay_normal_startup_files(payloads,receipt_sha256=sha256_hex(archived['receipt_raw']))
    tree=replay['review']['facts']['independent_process_tree']
    assert tree['review']['observed_descendants'][0]['eligible_same_parent_snapshot_fact']
    assert not tree['source_worker_correspondences'][0]['same_source_worker_role_and_parent_snapshot_observed']
    assert 'actual_source_worker_inventory_or_independent_absence_probe' in replay['review']['missing']
    assert replay['review']==archived['review'] and not replay['whole_check_verified']
    bad=deepcopy(kwargs);bad['process_tree_bundle']['config']['watch']['attempt_sha256']='0'*64
    with pytest.raises(ValueError):parser_effects.review_normal_startup_episode(cli,**bad)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_existing_source_worker_context_matches_snapshot_but_later_snapshot_is_not_prior_cleanup(tmp_path,monkeypatch,version):
    from test_native_b_normal_episode import example
    cli,kwargs,old,_=example(tmp_path,monkeypatch,version)
    parent=json.loads(cli['records_raw'].splitlines()[0])['payload']['context']
    worker=old['review']['facts']['worker_states'][0]['context']
    config,envelope=tree_example(monkeypatch,version,parent_context=parent,scope=kwargs['preparation'],child_context=worker)
    result=parser_effects.review_normal_startup_episode(cli,process_tree_bundle={'config':config,'envelope':envelope},**kwargs)
    fact=result['facts']['independent_process_tree']['source_worker_correspondences'][0]
    assert fact['same_source_worker_role_and_parent_snapshot_observed']
    # The actual own source fixture ran before this metadata double. Do not
    # reverse that order to manufacture a before-stop or cleanup observation.
    assert not fact['same_generation_snapshot_then_source_release_and_kernel_exit_observed']
    assert not fact['control_cause_or_resource_reclamation_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_EXAMPLE_before_stop_timing_links_original_source_return_and_pidfd_without_claiming_cause(tmp_path,monkeypatch,version):
    from test_native_b_normal_episode import example
    cli,kwargs,old,_=example(tmp_path,monkeypatch,version)
    parent=json.loads(cli['records_raw'].splitlines()[0])['payload']['context'];worker=old['review']['facts']['worker_states'][0]['context']
    config,envelope=tree_example(monkeypatch,version,parent_context=parent,scope=kwargs['preparation'],child_context=worker)
    # Only the OWN synthetic process metadata clock is calibrated. This is
    # not a real Linux before-stop/cleanup observation or a modified raw log.
    termination=old['review']['facts']['termination_states'][0]
    release=termination['source_release_returns'][0]
    exit_lower=termination['retained_collection']['facts']['exit_between_monotonic_ns'][0]
    packet=envelope['packet'];shift=min(release['started_ns'],exit_lower)-packet['finished_ns']-1000
    for key in ('started_ns','finished_ns'):packet[key]+=shift
    for value in [packet[k] for k in ('parent_before','parent_after','observer_before','observer_after')]+[r['identity'] for r in packet['descendants']]:
        for key in ('observed_started_ns','observed_finished_ns'):value[key]+=shift
    result=parser_effects.review_normal_startup_episode(cli,process_tree_bundle={'config':config,'envelope':envelope},**kwargs)
    fact=result['facts']['independent_process_tree']['source_worker_correspondences'][0]
    assert fact['same_generation_snapshot_then_source_release_and_kernel_exit_observed']
    assert fact['source_release_operations_after_snapshot'] and not fact['control_cause_or_resource_reclamation_verified']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['parent','attempt','origin'])
def test_valid_other_trial_parent_or_origin_cannot_be_attached_to_this_normal_archive(tmp_path,monkeypatch,version,damage):
    from test_native_b_normal_episode import example
    cli,kwargs,_,_=example(tmp_path,monkeypatch,version,components=False)
    parent=json.loads(cli['records_raw'].splitlines()[0])['payload']['context'];scope=dict(kwargs['preparation'])
    if damage=='parent':parent={**parent,'pid':parent['pid']+999}
    if damage=='attempt':scope['attempt_sha256']='0'*64
    config,envelope=tree_example(monkeypatch,version,parent_context=parent,scope=scope)
    if damage=='origin':envelope['data_origin']='FIELD_CANDIDATE'
    with pytest.raises(ValueError,match='SCOPE_UNVERIFIED'):
        parser_effects.review_normal_startup_episode(cli,process_tree_bundle={'config':config,'envelope':envelope},**kwargs)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_snapshot_raw_hashes_and_state_steps_reach_existing_Guard_EVD_RES_report(tmp_path,monkeypatch,version):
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
    from guard_sglang.native_b.normal_episode_executor import NormalStartupEpisodeExecutor
    pack,check,env,pol,old,files=setup(tmp_path,monkeypatch,version)
    selected=json.loads(files['normal-episode-input.json']);cli=json.loads(files['normal-cli-envelope.json'])
    cli['records_raw']=files['normal-cli-original.jsonl'];used=set()
    kwargs={'preparation':selected['preparation'],
        'worker_bundles':[parser_evidence._unpack_bundle(files,f'worker-{i:03d}',used) for i in range(selected['worker_count'])],
        'termination_bundles':[parser_evidence._unpack_bundle(files,f'termination-{i:03d}',used) for i in range(selected['termination_count'])]}
    context=json.loads(cli['records_raw'].splitlines()[0])['payload']['context']
    config,envelope=tree_example(monkeypatch,version,parent_context=context,scope=kwargs['preparation'])
    kwargs['process_tree_bundle']={'config':config,'envelope':envelope}
    archive=normal_episode.normal_startup_evidence_files(cli,**kwargs)
    payloads={normal_episode.RECEIPT:archive['receipt_raw'],**archive['private_files']}
    executor=NormalStartupEpisodeExecutor(payloads,receipt_sha256=sha256_hex(archive['receipt_raw']),
        expected_scope=old.expected_scope,policy_values_sha256=old.policy_values_sha256)
    def own_io(workdir):
        Path(workdir).mkdir(parents=True,exist_ok=True);result=[]
        for name,raw in payloads.items():
            path=Path(workdir)/name;path.write_bytes(raw);result.append(DraftArtifact(name=name,path=path,collector='EXAMPLE-process-tree-private-IO-double'))
        return result
    monkeypatch.setattr(executor,'_persist',own_io)
    draft=executor.run(check,env,VALUES,None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    assert draft.normal_control.attempted is False and draft.data_origin==DataOrigin.EXAMPLE
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan);artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    evidence=Evidence(id='EVD-B60-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal()
    store.put(evidence);results=judge_plan(store,pack,plan,T0,evidence=[evidence])
    report=build_report(store,pack,plan,T0,evidence=[evidence],judged=results)
    assert evidence.hash_ok() and report.hash_ok() and results[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
    assert any(step['component']=='independent_selected_parent_process_snapshot' for step in evidence.observations['activation_steps'].value)
    assert {'process-tree-config.json','process-tree-envelope.json'}<={a['name'] for a in artifacts}
