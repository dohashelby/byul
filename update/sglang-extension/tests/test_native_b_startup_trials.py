"""Four necessary source-fixture branches; no installed/CPU/GPU engine."""
import base64
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import pytest
from guard_sglang.native_b import startup_trial_analysis as analysis,startup_trials as trial


@pytest.fixture(scope='module')
def examples():
    result={};profile=sys.getprofile()
    for version in ('0.5.22','0.5.23'):
        for case in trial.CASES:
            config=analysis.prepare_startup_fixture(version,session='1'*32,case=case,environment_sha256='a'*64,
                target_sha256='b'*64,binding_sha256='c'*64,attempt_sha256='d'*64)
            recipe=analysis.startup_fixture_contract(config);capture=recipe['run']()
            result[version,case]=(config,capture,recipe['project'](capture))
            evidence_root=os.environ.get('BYUL_B37_EVIDENCE_OUTPUT')
            if evidence_root:
                bundle=analysis.startup_fixture_evidence_files(capture,config=config)
                directory=Path(evidence_root)/(version+'-'+case);directory.mkdir(exist_ok=False)
                for name,raw in {'startup-trial-receipt.json':bundle['receipt_raw'],**bundle['private_files']}.items():
                    (directory/name).write_bytes(raw)
    assert sys.getprofile() is profile
    return result


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',trial.CASES)
def test_source_to_real_owned_child_log_exit_and_original_evd_list(examples,version,case):
    config,capture,review=examples[version,case];facts=review['facts']
    assert review['fixture_contract_consistent'] and facts['owned_child_natural_exit_observed']
    assert facts['same_fixture_formatter_and_log_correspondence']==(case=='controlled_start_failure')
    assert [c['command'] for c in facts['controls']]==['RUN','STOP']
    assert capture['child_pid']!=capture['controller_pid'] and capture['child_returncode']==0
    assert facts['source_return_after_caught_error_is_not_success']==(case=='controlled_start_failure')
    assert not review['runtime_qualified'] and not review['native_producer_registered'] and not review['whole_scope_complete']
    assert isinstance(review['observations']['activation_steps']['value'],list)
    assert review['observations']['activation_violations']=={'value':None,'collected':False}
    assert review['observations']['activation_scope_complete']=={'value':False,'collected':True}
    raw=base64.b64decode(capture['stdout_base64'])
    assert config['cause_key_hex'].encode() not in raw
    assert b'OWNED_CONTROLLED_START_FAILURE' not in raw and b'Traceback' not in raw
    assert json.loads(json.dumps(capture))==capture and review['data_origin']=='EXAMPLE'


@pytest.mark.parametrize('damage',['version','case-list','case-dict','session','target','source','key','catalog','field','extra'])
def test_bad_inputs_do_not_start_an_arbitrary_process(examples,monkeypatch,damage):
    config=deepcopy(examples['0.5.23','normal'][0])
    if damage=='version':config['version']='0.5.24'
    elif damage=='case-list':config['case']=[]
    elif damage=='case-dict':config['case']={}
    elif damage=='session':config['session']='bad'
    elif damage=='target':config['target_sha256']=True
    elif damage=='source':config['fixture_source_sha256']='0'*64
    elif damage=='key':config['cause_key_hex']='BAD'
    elif damage=='catalog':config['catalog_base64']=base64.b64encode(b'EXAMPLE unapproved source').decode()
    elif damage=='field':config['input_kind']='FIELD'
    else:config['argv']=['EXAMPLE forbidden arbitrary command']
    monkeypatch.setattr(trial.subprocess,'Popen',lambda *args,**kwargs:pytest.fail('invalid input started a child'))
    with pytest.raises(ValueError):analysis.startup_fixture_contract(config)['run']()


@pytest.mark.parametrize('damage',['source','public-input','actor','controller','stdout','gap-list','private','control','field','whole','source-context'])
def test_unqualified_source_actor_wire_or_promoted_effect_is_rejected(examples,damage):
    config,capture,_=examples['0.5.23','controlled_start_failure'];capture=deepcopy(capture)
    if damage=='source':capture['source_before_sha256']='0'*64
    elif damage=='public-input':capture['public_input']['attempt_sha256']='0'*64
    elif damage=='actor':capture['child_pid']=capture['controller_pid']
    elif damage=='controller':capture['controller_pid']=True
    elif damage=='stdout':capture['stdout_sha256']='0'*64
    elif damage=='gap-list':capture['gaps']=[{}]
    elif damage=='private':capture['prompt']='EXAMPLE forbidden payload'
    elif damage=='control':capture['controls'][1]['not_exited_before_send']=False
    elif damage=='field':capture['data_origin']='FIELD'
    elif damage=='whole':capture['whole_scope_complete']=True
    else:capture['actual_engine_failure_or_termination_verified']=True
    with pytest.raises(ValueError):analysis.review_startup_fixture(capture,config=config)


def changed_rows(capture,change):
    result=deepcopy(capture);rows=[json.loads(line) for line in base64.b64decode(result['stdout_base64']).splitlines()]
    change(rows);previous='0'*64;raw=b''
    for seq,row in enumerate(rows):
        row['seq']=seq;row['previous_sha256']=previous;line=trial.canonical(row)+b'\n';previous=trial.sha(line);raw+=line
    result['stdout_sha256']=trial.sha(raw);result['stdout_base64']=base64.b64encode(raw).decode()
    return result


@pytest.mark.parametrize('damage',['message','missing-log','missing-end','late-control'])
def test_original_gaps_and_same_cause_mismatch_never_become_consistent_or_pass(examples,damage):
    config,capture,_=examples['0.5.23','controlled_start_failure']
    if damage=='message':
        capture=changed_rows(capture,lambda rows:next(r for r in rows if r['event']=='ERROR_LOG_RECORD')['payload'].update(message_hmac_sha256='0'*64))
    elif damage=='missing-log':capture=changed_rows(capture,lambda rows:rows.pop(next(i for i,r in enumerate(rows) if r['event']=='ERROR_LOG_RECORD')))
    elif damage=='missing-end':capture=changed_rows(capture,lambda rows:rows.pop())
    else:
        capture=deepcopy(capture);capture['controls'][0]['started_ns']=capture['started_ns']
    value=analysis.review_startup_fixture(capture,config=config)
    assert not value['fixture_contract_consistent'] and value['fixture_gaps']
    assert not value['facts']['owned_child_natural_exit_observed']
    assert value['observations']['activation_violations']['value'] is None and not value['whole_scope_complete']


@pytest.mark.parametrize('damage',['privilege','malformed-payload','row-type','unknown-event','hashchain'])
def test_fixture_event_parser_preserves_exact_source_and_effect_boundary(examples,damage):
    config,capture,_=examples['0.5.23','normal']
    def mutate(rows):
        if damage=='privilege':rows[-1]['payload']['native_recording_sealed']=True
        elif damage=='malformed-payload':rows[1]['payload']=[]
        elif damage=='row-type':rows[1]['event']=[]
        elif damage=='unknown-event':rows[1]['event']='EXAMPLE_UNKNOWN'
    if damage=='hashchain':
        capture=deepcopy(capture);raw=base64.b64decode(capture['stdout_base64']).replace(b'CONTROL_READY',b'CONTROL_OTHER')
        capture['stdout_sha256']=trial.sha(raw);capture['stdout_base64']=base64.b64encode(raw).decode()
    else:capture=changed_rows(capture,mutate)
    with pytest.raises(ValueError):analysis.review_startup_fixture(capture,config=config)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',trial.CASES)
def test_original_bundle_replays_without_private_key_and_without_qualifying_native_worker(examples,version,case):
    config,capture,review=examples[version,case]
    bundle=analysis.startup_fixture_evidence_files(capture,config=config)
    files={'startup-trial-receipt.json':bundle['receipt_raw'],**bundle['private_files']}
    replay=analysis.replay_startup_fixture_files(files,receipt_sha256=trial.sha(bundle['receipt_raw']))
    assert replay['review']==review and replay['original_files_verified']
    assert not replay['protected_disk_mode_verified'] and not replay['whole_scope_complete']
    assert all(config['cause_key_hex'].encode() not in raw for raw in files.values())
    assert base64.b64decode(capture['stdout_base64'])==files['startup-trial-original.jsonl']


@pytest.mark.parametrize('damage',['receipt-pin','original','capture','review','missing-file','private-field','field','scope','file-pin','public-source'])
def test_bad_original_bundle_cannot_be_replayed_as_a_new_receipt(examples,damage):
    config,capture,_=examples['0.5.23','controlled_start_failure']
    bundle=analysis.startup_fixture_evidence_files(capture,config=config)
    files={'startup-trial-receipt.json':bundle['receipt_raw'],**bundle['private_files']};expected=trial.sha(bundle['receipt_raw'])
    if damage=='receipt-pin':expected='0'*64
    elif damage=='original':files['startup-trial-original.jsonl']+=b'EXAMPLE extra'
    elif damage=='capture':files['startup-trial-capture.json']+=b' '
    elif damage=='review':files['startup-trial-review.json']+=b' '
    elif damage=='missing-file':files.pop('startup-trial-original.jsonl')
    else:
        receipt=json.loads(files['startup-trial-receipt.json'])
        if damage=='private-field':receipt['cause_key_hex']='EXAMPLE forbidden'
        elif damage=='field':receipt['data_origin']='FIELD'
        elif damage=='scope':receipt['whole_scope_complete']=True
        elif damage=='file-pin':receipt['files']['startup-trial-original.jsonl']['sha256']='0'*64
        else:receipt['public_input']['source_commit']='0'*40
        files['startup-trial-receipt.json']=trial.canonical(receipt);expected=trial.sha(files['startup-trial-receipt.json'])
    with pytest.raises(ValueError):analysis.replay_startup_fixture_files(files,receipt_sha256=expected)


@pytest.mark.parametrize('damage',['none','scope','key','schema','session','case','private'])
def test_public_replay_requires_exact_fixture_scope_not_a_private_key_or_field_claim(examples,damage):
    config,capture,_=examples['0.5.23','normal'];public=deepcopy(trial.public_input(config))
    if damage=='none':public=None
    elif damage=='scope':public['installed_engine_source_qualification']=True
    elif damage=='key':public['cause_key_sha256']=[]
    elif damage=='schema':public['schema']='FIELD'
    elif damage=='session':public['session']=True
    elif damage=='case':public['case']=[]
    else:public['cause_key_hex']='EXAMPLE not accepted'
    with pytest.raises(ValueError):analysis.review_public_startup_fixture(capture,public=public)


def test_private_disk_api_reuses_existing_boundary_without_windows_permission_fallback(examples,tmp_path):
    config,capture,_=examples['0.5.23','normal'];destination=tmp_path/'exclusive-private-evidence'
    if os.name!='posix':
        with pytest.raises(ValueError,match='REQUIRES_POSIX'):
            analysis.write_startup_fixture_evidence(capture,config=config,directory=destination)
        assert not destination.exists()
    else:
        import stat
        receipt=analysis.write_startup_fixture_evidence(capture,config=config,directory=destination)
        assert stat.S_IMODE(destination.stat().st_mode)==0o700
        assert all(stat.S_IMODE(p.stat().st_mode)==0o600 for p in destination.iterdir() if p.name!='startup-trial-receipt.json')
        with pytest.raises(FileExistsError):analysis.write_startup_fixture_evidence(capture,config=config,directory=destination)
