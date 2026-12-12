"""Selected/missing/unsupported peer originals -> normal Guard archive."""
from copy import deepcopy
import json,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import normal_episode,parser_effects,worker_exit_cohort,worker_exit_cohort_evidence as codec
from guard_sglang.native_b import armed_exit_observation as reader
from test_native_b_worker_exit_cohort import cohort_world


def episode(tmp_path,monkeypatch,version='0.5.23',damage=None):
    from test_native_b_normal_episode import example
    cli,args,old,_=example(tmp_path,monkeypatch,version)
    parent=json.loads(cli['records_raw'].splitlines()[0])['payload']['context']
    worker=old['review']['facts']['worker_states'][0]['context']
    cohort,tree,receipt,_,envelopes=cohort_world(monkeypatch,version,count=2,parent_context=parent,scope=args['preparation'],child_context=worker)
    if damage=='missing':envelopes[1]=None
    if damage=='source':envelopes[1]['source_after_sha256']='0'*64
    if damage=='transport':envelopes[1]['transport_report']['collection_gap']=True
    if damage=='unsupported':
        monkeypatch.setattr(reader,'sys',types.SimpleNamespace(platform='OWN-unsupported'))
        packet=reader.observe(cohort['rows'][1]['config'],lambda arm:(_ for _ in ()).throw(AssertionError('no fake ARM')))
        envelopes[1].update(arm_raw=None,packet=packet)
    result=worker_exit_cohort.review_worker_exit_cohort(cohort,tree,receipt,envelopes)
    args.update(process_tree_bundle=tree,termination_bundles=result['termination_bundles'],
        worker_exit_cohort_bundle={'cohort':cohort,'receipt':receipt,'envelopes':envelopes})
    return cli,args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',[None,'missing','source','transport','unsupported'])
def test_lossless_original_and_missing_slots_replay_without_hiding_peer_or_promoting_whole_scope(version,damage,tmp_path,monkeypatch):
    cli,args=episode(tmp_path,monkeypatch,version,damage)
    archive=normal_episode.normal_startup_evidence_files(cli,**args)
    files={normal_episode.RECEIPT:archive['receipt_raw'],**archive['private_files']}
    replay=normal_episode.replay_normal_startup_files(files,receipt_sha256=sha256_hex(archive['receipt_raw']))
    stored=codec.decode_cohort_bundle(files['worker-exit-cohort-originals.json'])
    assert stored==args['worker_exit_cohort_bundle'] and replay['review']==archive['review']
    result=replay['review']['facts']['worker_exit_cohort']
    assert result['facts'][0]['same_snapshot_then_independent_kernel_exit_observed']
    assert 'termination_bundles' not in result and not result['resource_reclamation_verified']
    assert not replay['whole_check_verified'] and replay['review']['missing']
    if damage is not None:
        assert result['missing'] and not result['facts'][1]['same_snapshot_then_independent_kernel_exit_observed']
    if damage=='unsupported':
        assert stored['envelopes'][1]['arm_raw'] is None
        assert stored['envelopes'][1]['packet']['gaps']==['linux_pidfd_support_unavailable']
        assert len(args['termination_bundles'])==1
    steps=replay['observations']['activation_steps']['value']
    assert any(s['component']=='independent_selected_worker_exit_cohort' for s in steps)


def test_qualified_cohort_original_omitted_from_ordinary_term_input_stays_explicit(tmp_path,monkeypatch):
    cli,args=episode(tmp_path,monkeypatch);args['termination_bundles']=[]
    result=parser_effects.review_normal_startup_episode(cli,**args)
    assert 'worker_exit_0_original_not_in_episode_termination' in result['missing']
    assert result['facts']['worker_exit_cohort']['selected_exits_all_observed']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('damage',['no-tree','scope','extra-envelope-field','container-shape','container-hash','original-byte'])
def test_unknown_raw_fields_or_changed_origins_are_rejected_without_repair(damage,tmp_path,monkeypatch):
    cli,args=episode(tmp_path,monkeypatch)
    if damage=='no-tree':args['process_tree_bundle']=None
    if damage=='scope':args['worker_exit_cohort_bundle']['cohort']['target_sha256']='0'*64
    if damage=='extra-envelope-field':args['worker_exit_cohort_bundle']['envelopes'][0]['raw_personal_log']='OWN-not-allowed'
    if damage in ('no-tree','scope','extra-envelope-field'):
        with pytest.raises(ValueError):normal_episode.normal_startup_evidence_files(cli,**args)
        return
    raw=codec.encode_cohort_bundle(args['worker_exit_cohort_bundle']);value=json.loads(raw)
    box=value['envelopes'][0]['arm_raw']
    if damage=='container-shape':box['extra']=True
    if damage=='container-hash':box['sha256']='0'*64
    if damage=='original-byte':box['base64']='AA=='
    with pytest.raises(ValueError):codec.decode_cohort_bundle(canonical_json(value))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_missing_peer_reaches_existing_EVD_RES_RPT_as_evidence_gap(version,tmp_path,monkeypatch):
    from pathlib import Path
    from guard.models import Evidence,ExecStatus
    from guard.executors.base import DraftArtifact
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from tests.builders import T0
    from test_native_b_normal_episode import setup,VALUES
    from guard_sglang.native_b.normal_episode_executor import NormalStartupEpisodeExecutor
    setup_path=tmp_path/'selection';setup_path.mkdir()
    pack,check,env,policy,previous,_=setup(setup_path,monkeypatch,version)
    source_path=tmp_path/'owned-source';source_path.mkdir()
    cli,args=episode(source_path,monkeypatch,version,'missing')
    archive=normal_episode.normal_startup_evidence_files(cli,**args)
    payloads={normal_episode.RECEIPT:archive['receipt_raw'],**archive['private_files']}
    executor=NormalStartupEpisodeExecutor(payloads,receipt_sha256=sha256_hex(archive['receipt_raw']),
        expected_scope=previous.expected_scope,policy_values_sha256=previous.policy_values_sha256)
    def own_io(workdir):
        Path(workdir).mkdir(parents=True,exist_ok=True);saved=[]
        for name,raw in payloads.items():
            p=Path(workdir)/name;p.write_bytes(raw);saved.append(DraftArtifact(name=name,path=p,collector='OWN-cohort-private-IO-double'))
        return saved
    monkeypatch.setattr(executor,'_persist',own_io)
    draft=executor.run(check,env,VALUES,None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    store=Store(tmp_path/'store');store.put(env);store.put(policy);plan=select(pack,[env],policy);store.put(plan);artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    evidence=Evidence(id='EVD-B65-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal()
    store.put(evidence);results=judge_plan(store,pack,plan,T0,evidence=[evidence])
    report=build_report(store,pack,plan,T0,evidence=[evidence],judged=results)
    assert evidence.hash_ok() and report.hash_ok() and results[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
    assert 'worker_exit_1_original_unavailable' in evidence.observations['activation_missing'].value
    step=next(s for s in evidence.observations['activation_steps'].value if s['component']=='independent_selected_worker_exit_cohort')
    assert step['observations']['facts'][0]['same_snapshot_then_independent_kernel_exit_observed']
    assert any(a['name']=='worker-exit-cohort-originals.json' for a in artifacts)
