"""OWN private-readout originals -> existing archive -> stock Guard EXAMPLE.

Linux executes only the frozen stdlib reader on OWN files, never SGLang.
The nonempty log record is the explicit B157 schema calibration fixture.
"""
from copy import deepcopy
from pathlib import Path
import base64,json,os,tempfile
import pytest
from guard.models import canonical_json,sha256_hex,Evidence,ExecStatus
from guard.executors.base import DraftArtifact
from guard.core.select import select
from guard.core.run import _normalize
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import T0
from guard_sglang.native_b import normal_episode as archive,worker_log_collection as collection
from guard_sglang.native_b import normal_episode_executor as runtime,episode_files
from test_native_b_normal_episode import setup,VALUES
from test_native_b_worker_log_collection import config,produce,read,scope


def make(preparation,version,directory,mode):
    c=config(version)
    for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256'):c[k]=preparation[k]
    if mode!='reader-exit' and os.name=='posix':produce(c,directory,mode=='detail-calibration')
    if mode!='reader-exit':return read(c,directory)[0]
    raw=canonical_json(c);recipe=collection.worker_log_collection_contract(config_raw=raw,config_sha256=sha256_hex(raw),directory=directory)
    return {'config_raw':raw,'config_sha256':sha256_hex(raw),'directory':directory,'capture_raw':b'',
        'capture_sha256':sha256_hex(b''),'reader_source_sha256':recipe['reader_source_sha256'],
        'returncode':2,'envelope_inputs':scope(recipe,c)}


def cli_input(files):
    cli=json.loads(files['normal-cli-envelope.json']);cli['records_raw']=files['normal-cli-original.jsonl']
    return cli,json.loads(files['normal-episode-input.json'])['preparation']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['empty-store','detail-calibration','reader-exit'])
def test_readout_originals_replay_through_private_reader_and_stock_Guard_without_false_cleanup(version,mode,tmp_path,monkeypatch):
    selected=tmp_path/'selected';selected.mkdir();pack,check,env,pol,previous,files=setup(selected,monkeypatch,version)
    cli,prep=cli_input(files)
    with tempfile.TemporaryDirectory(prefix='owned-b158-readout-') as directory:
        path=directory if os.name=='posix' else '/OWN-private-readout'
        bundle=make(prep,version,path,mode)
        result=archive.normal_startup_evidence_files(cli,preparation=prep,worker_log_collection_bundles=[bundle])
        payloads={archive.RECEIPT:result['receipt_raw'],**result['private_files']};pin=sha256_hex(result['receipt_raw'])
        assert result['receipt']['schema']==archive.READOUT_SCHEMA
        assert payloads['worker-log-readout-000-config.json']==bundle['config_raw']
        original=json.loads(payloads['worker-log-readout-000-stdout-bytes.json'])
        assert base64.b64decode(original['base64'],validate=True)==bundle['capture_raw']
        replay=archive.replay_normal_startup_files(payloads,receipt_sha256=pin)
        assert replay['review']==result['review'] and not replay['whole_check_verified']
        projected=collection.project_worker_log_collection(**bundle)
        session=projected['worker_log_session_bundle']
        if session is not None:
            dedup=archive.normal_startup_evidence_files(cli,preparation=prep,worker_log_collection_bundles=[bundle],worker_log_session_bundles=[session])
            steps=[s for s in dedup['review']['observations']['activation_steps']['value'] if s['component']=='source_worker_hash_only_error_log_records']
            assert len(steps)==1 and len(steps[0]['observations'])==1
            conflict=deepcopy(session);conflict['envelope']['transport_report']['cleanup_errors']=['OWN-collection-only-gap']
            with pytest.raises(ValueError,match='SESSION_CONFLICT'):
                archive.normal_startup_evidence_files(cli,preparation=prep,worker_log_collection_bundles=[bundle],worker_log_session_bundles=[conflict])
        with pytest.raises(ValueError,match='DUPLICATE_ORIGINAL'):
            archive.normal_startup_evidence_files(cli,preparation=prep,worker_log_collection_bundles=[bundle,bundle])
        executor=runtime.NormalStartupEpisodeExecutor(payloads,receipt_sha256=pin,expected_scope=previous.expected_scope,
            policy_values_sha256=previous.policy_values_sha256)
        def own_io(workdir):
            Path(workdir).mkdir(parents=True,exist_ok=True);artifacts=[]
            for n,b in payloads.items():
                p=Path(workdir)/n;p.write_bytes(b);artifacts.append(DraftArtifact(name=n,path=p,collector='OWN-B158-Windows-IO-calibration'))
            return artifacts
        with tempfile.TemporaryDirectory(prefix='owned-b158-archive-') as output:
            if os.name!='posix':monkeypatch.setattr(executor,'_persist',own_io)
            draft=executor.run(check,env,VALUES,None,Path(output)/'draft')
            assert draft.status==ExecStatus.ABORTED and not draft.normal_control.attempted
            if os.name=='posix':
                loaded=runtime.normal_startup_episode_factory({'observation_state':{'normal_startup_episode':{
                    'directory':str(Path(output)/'draft'/executor.artifact_directory),'receipt_sha256':pin,
                    'expected_scope':previous.expected_scope,'policy_values_sha256':previous.policy_values_sha256}}})
                assert loaded.prepare(check,env,VALUES)['review']==replay['review']
            store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan);artifacts=[]
            for item in draft.artifacts:
                saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,
                    'sha256':saved.sha256,'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
            evidence=Evidence(id='EVD-B158-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,
                plan=plan.ref(),check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,
                'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal()
            store.put(evidence);results=judge_plan(store,pack,plan,T0,evidence=[evidence])
            report=build_report(store,pack,plan,T0,evidence=[evidence],judged=results);store.put(report)
            assert evidence.hash_ok() and report.hash_ok() and results[0].verdicts.security.value!='PASS'
            assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
            step=next(s for s in evidence.observations['activation_steps'].value if s['component']=='independent_worker_log_readout_originals')
            assert step['observations'][0]['capture_sha256']==bundle['capture_sha256']
            assert not step['observations'][0]['resource_reclamation_verified']
            assert not step['observations'][0]['producer_authenticated']
            if mode=='reader-exit':
                assert 'worker_log_collection_reader_exit_unconfirmed' in evidence.observations['activation_missing'].value


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_wrong_attempt_or_version_and_rehashed_archive_corruption_are_not_accepted(version,tmp_path,monkeypatch):
    selected=tmp_path/'selected';selected.mkdir();_,_,_,_,_,files=setup(selected,monkeypatch,version);cli,prep=cli_input(files)
    bundle=make(prep,version,'/OWN-never-read-on-nonzero','reader-exit')
    result=archive.normal_startup_evidence_files(cli,preparation=prep,worker_log_collection_bundles=[bundle])
    original={archive.RECEIPT:result['receipt_raw'],**result['private_files']}
    for field in ('version','attempt_sha256'):
        foreign=deepcopy(prep);foreign[field]='0.5.22' if field=='version' and version=='0.5.23' else '0.5.23' if field=='version' else '0'*64
        with pytest.raises(ValueError,match='SCOPE_UNVERIFIED'):
            archive.normal_startup_evidence_files(cli,preparation=foreign,worker_log_collection_bundles=[bundle])
    for damage in ('missing','stdout','returncode','count','source','extra'):
        changed=deepcopy(original)
        if damage=='missing':changed.pop('worker-log-readout-000-config.json')
        elif damage=='extra':changed['unexpected.json']=b'{}'
        else:
            if damage=='stdout':
                name='worker-log-readout-000-stdout-bytes.json';wire=json.loads(changed[name]);wire['base64']='eA==';changed[name]=canonical_json(wire)
            elif damage in ('returncode','source'):
                name='worker-log-readout-000-selection.json';wire=json.loads(changed[name]);wire['returncode' if damage=='returncode' else 'reader_source_sha256']=True if damage=='returncode' else '0'*64;changed[name]=canonical_json(wire)
            else:
                name='normal-episode-input.json';wire=json.loads(changed[name]);wire['worker_log_collection_count']=0;changed[name]=canonical_json(wire)
            receipt=json.loads(changed[archive.RECEIPT]);receipt['files'][name]={'sha256':sha256_hex(changed[name]),'bytes':len(changed[name])};changed[archive.RECEIPT]=canonical_json(receipt)
        with pytest.raises(ValueError,match='ARCHIVE_UNVERIFIED'):
            archive.replay_normal_startup_files(changed,receipt_sha256=sha256_hex(changed[archive.RECEIPT]))


@pytest.mark.parametrize('bad',[None,{},[{}],[{}]*17])
def test_invalid_unbounded_collection_bundle_is_rejected_before_episode_review(bad):
    with pytest.raises(ValueError,match='WORKER_LOG_COLLECTION_ARCHIVE_(BOUND|INPUT_UNVERIFIED)'):
        archive.normal_startup_evidence_files({},preparation={},worker_log_collection_bundles=bad)
