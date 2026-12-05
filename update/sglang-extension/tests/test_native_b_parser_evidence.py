"""B46 bounded archive replay, own producer examples, not installed engine proof."""
from copy import deepcopy
import json
import os
import pytest
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import parser_evidence as subject, supply
from test_native_b_parser_effects import episode, worker_bundle, termination_bundle


def make(tmp_path,monkeypatch,version='0.5.23',with_components=True):
    preparation,env,error=episode(tmp_path,monkeypatch,version)
    kwargs={'preparation':preparation,'error_original':error}
    if with_components:
        kwargs.update(worker_bundles=[worker_bundle(tmp_path/'worker',monkeypatch,preparation)],
            termination_bundles=[termination_bundle(tmp_path/'termination',monkeypatch,preparation)])
    bundle=subject.configuration_episode_evidence_files(env,**kwargs)
    payloads={'episode-receipt.json':bundle['receipt_raw'],**bundle['private_files']}
    return env,kwargs,bundle,payloads


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('components',[True,False])
def test_actual_fixture_originals_replay_to_same_partial_evd_without_new_receipts(tmp_path,monkeypatch,version,components):
    env,kwargs,bundle,payloads=make(tmp_path,monkeypatch,version,components)
    result=subject.replay_configuration_episode_files(payloads,receipt_sha256=sha256_hex(bundle['receipt_raw']))
    assert result['review']==bundle['review'] and result['observations']==bundle['observations']
    assert result['original_files_verified'] and result['exact_implementation_files_match']
    assert not result['installed_wheel_or_actor_authenticated'] and not result['protected_disk_mode_verified']
    assert not result['whole_check_verified'] and result['data_origin']=='EXAMPLE'
    assert payloads['cli-support-original.jsonl']==env['records_raw']
    assert payloads['protected-stderr-original.bin']==kwargs['error_original']['raw']
    assert 'raw' not in json.loads(payloads['protected-stderr-envelope.json'])
    assert kwargs['error_original']['raw'].decode() not in bundle['receipt_raw'].decode()
    if components:
        state,=result['review']['facts']['worker_states']
        assert 'recording_end_unobserved' in state['retained_collection']['missing']
        assert result['review']['facts']['termination_states'][0]['source_release_returns']
        metadata=json.loads(payloads['termination-000.json'])
        assert metadata['bundle']['envelope']['packet']['recording_base64'] is None
        assert metadata['bundle']['envelope']['arm_raw'] is None
        assert metadata['originals']['arm_raw']=='termination-000-arm.jsonl'
        assert result['review']['facts']['termination_states'][0]['resource_reclamation_verified'] is False


@pytest.mark.parametrize('damage',['receipt-pin','raw','review','missing','foreign','implementation','count','origin','duplicate-json','record-reference','arm-reference','scope','receipt-claim'])
def test_archive_tamper_or_current_implementation_substitution_rejected(tmp_path,monkeypatch,damage):
    _,_,bundle,payloads=make(tmp_path,monkeypatch)
    original_pin=sha256_hex(bundle['receipt_raw']);receipt=json.loads(bundle['receipt_raw'])
    if damage=='receipt-pin':original_pin='0'*64
    elif damage=='raw':payloads['protected-stderr-original.bin']+=b'EXAMPLE-change'
    elif damage=='missing':payloads.pop('worker-000-journal.jsonl')
    elif damage=='review':payloads['episode-review.json']=canonical_json({'whole_check_verified':True})
    elif damage=='foreign':payloads['unselected-extra.json']=b'{}'
    elif damage=='implementation':receipt['implementation_pins']['parser_effects.py']='0'*64
    elif damage=='receipt-claim':receipt['whole_check_verified']=True
    elif damage=='count':
        value=json.loads(payloads['episode-input.json']);value['worker_count']=True;payloads['episode-input.json']=canonical_json(value)
    elif damage=='origin':receipt['data_origin']='FIELD_CANDIDATE'
    elif damage=='duplicate-json':payloads['episode-input.json']=b'{"schema":1,"schema":2}'
    elif damage in ('record-reference','arm-reference'):
        value=json.loads(payloads['termination-000.json'])
        value['originals']['recording_base64' if damage=='record-reference' else 'arm_raw']='worker-000-journal.jsonl'
        payloads['termination-000.json']=canonical_json(value)
    else:
        value=json.loads(payloads['worker-000.json']);value['bundle']['config']['watch']['attempt_sha256']='0'*64
        payloads['worker-000.json']=canonical_json(value)
    # Even a newly self-pinned set must recompute semantic/receipt and original
    # implementation gates. Ordinary raw/review tampering retains old pins.
    if damage in ('implementation','count','origin','duplicate-json','record-reference','arm-reference','scope','receipt-claim'):
        for name,raw in payloads.items():
            if name!='episode-receipt.json':receipt['files'][name]={'sha256':sha256_hex(raw),'bytes':len(raw)}
        payloads['episode-receipt.json']=canonical_json(receipt);original_pin=sha256_hex(payloads['episode-receipt.json'])
    with pytest.raises(ValueError,match='ARCHIVE_UNVERIFIED'):
        subject.replay_configuration_episode_files(payloads,receipt_sha256=original_pin)


def test_missing_error_and_component_originals_replay_as_missing_not_clean_success(tmp_path,monkeypatch):
    preparation,env,_=episode(tmp_path,monkeypatch)
    bundle=subject.configuration_episode_evidence_files(env,preparation=preparation)
    payloads={'episode-receipt.json':bundle['receipt_raw'],**bundle['private_files']}
    result=subject.replay_configuration_episode_files(payloads,receipt_sha256=sha256_hex(bundle['receipt_raw']))
    assert result['review']['facts']['error_correspondence'] is None
    assert 'independent_protected_same_cause_error_original' in result['review']['missing']
    assert 'actual_source_worker_inventory_or_independent_absence_probe' in result['review']['missing']
    assert not result['observations']['activation_violations']['collected']


def test_evidence_writer_reuses_existing_private_boundary_and_does_not_replace_source(tmp_path,monkeypatch):
    env,kwargs,bundle,_=make(tmp_path,monkeypatch,with_components=False);calls=[]
    def capture(assets,private,directory):calls.append((assets,private,directory))
    monkeypatch.setattr(supply,'write_assets_bundle',capture)
    receipt=subject.write_configuration_episode_evidence(env,directory=tmp_path/'private-evidence',**kwargs)
    assert len(calls)==1 and set(calls[0][0])=={'episode-receipt.json'}
    assert calls[0][1]['protected-stderr-original.bin']==kwargs['error_original']['raw']
    assert receipt==bundle['receipt'] and receipt['raw_error_is_private']


def test_real_platform_writer_boundary_is_preserved(tmp_path,monkeypatch):
    env,kwargs,_,_=make(tmp_path,monkeypatch,with_components=False);destination=tmp_path/'actual-private'
    if os.name!='posix':
        with pytest.raises(ValueError,match='PRIVATE_OUTPUT_REQUIRES_POSIX'):
            subject.write_configuration_episode_evidence(env,directory=destination,**kwargs)
        assert not destination.exists()
    else:
        receipt=subject.write_configuration_episode_evidence(env,directory=destination,**kwargs)
        assert destination.stat().st_mode&0o777==0o700
        for name in receipt['files']:assert (destination/name).stat().st_mode&0o777==0o600
        data={p.name:p.read_bytes() for p in destination.iterdir()}
        result=subject.replay_configuration_episode_files(data,receipt_sha256=sha256_hex(data['episode-receipt.json']))
        assert result['original_files_verified'] and not result['protected_disk_mode_verified']


@pytest.mark.parametrize('damage',['file','count','total'])
def test_existing_writer_bounds_reject_before_any_write_or_original_truncation(tmp_path,monkeypatch,damage):
    payloads={'one':b'x'}
    if damage=='file':payloads['one']=b'x'*(subject.MAX_FILE_BYTES+1)
    elif damage=='count':payloads={str(i):b'x' for i in range(subject.MAX_FILES+1)}
    else:payloads={str(i):b'x'*subject.MAX_FILE_BYTES for i in range(17)}
    before={key:sha256_hex(value) for key,value in payloads.items()}
    with pytest.raises(ValueError,match='ARCHIVE_BOUND'):subject._limits(payloads)
    assert before=={key:sha256_hex(value) for key,value in payloads.items()}
