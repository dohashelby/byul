"""Existing selected episode/collector codec -> private archive -> Guard.

These are owned EXAMPLE inputs, never actual SGLang/GPU or policy authority.
The genuine local callback/reader is covered by the existing B132 impact case.
"""
from copy import deepcopy
import json
import pytest
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import normal_episode as subject
from test_native_b_ancestry_journal_collection import portable
import test_native_b_termination_ancestry_episode as prior


def episode(tmp_path,monkeypatch,version='0.5.23'):
    collection,_,cli,kwargs=portable(tmp_path,monkeypatch,version)
    kwargs.pop('ancestry_journal_bundles')
    kwargs['ancestry_collection_bundles']=[collection]
    bundle=subject.normal_startup_evidence_files(cli,**kwargs)
    return cli,kwargs,bundle,{subject.RECEIPT:bundle['receipt_raw'],**bundle['private_files']}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_collector_stdout_and_input_are_retained_and_replayed(version,tmp_path,monkeypatch):
    _,kwargs,bundle,payloads=episode(tmp_path,monkeypatch,version)
    c=kwargs['ancestry_collection_bundles'][0]
    assert bundle['receipt']['schema']==subject.COLLECTION_SCHEMA
    assert bundle['receipt']['structured_originals_only']
    assert payloads['ancestry-collection-000-stdout.json']==c['capture_raw']
    assert payloads['ancestry-collection-000-config.json']==c['config_raw']
    replay=subject.replay_normal_startup_files(payloads,receipt_sha256=sha256_hex(payloads[subject.RECEIPT]))
    assert replay['review']==bundle['review'] and replay['original_files_verified']
    assert replay['review']['facts']['termination_ancestry_collection'][0]['capture_sha256']==c['capture_sha256']
    assert not replay['whole_check_verified'] and not replay['installed_wheel_or_actor_authenticated']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_collection_archive_uses_existing_Guard_evd_res_report_without_whole_promotion(version,tmp_path,monkeypatch):
    monkeypatch.setattr(prior.normal,'example',episode)
    prior.normal.test_normal_originals_reach_unmodified_guard_EVD_RES_report_as_partial_not_normal_control_success(tmp_path,monkeypatch,version)
    raw=(tmp_path/'draft/ancestry-collection-000-stdout.json').read_bytes()
    view=json.loads((tmp_path/'draft/normal-episode-review.json').read_bytes())
    assert view['facts']['termination_ancestry_collection'][0]['capture_sha256']==sha256_hex(raw)
    assert not view['whole_check_verified']


@pytest.mark.parametrize('damage',['missing','capture','source','namespace','scope','count','downgrade','review'])
def test_resealed_outer_manifest_does_not_replace_collector_or_episode_gates(damage,tmp_path,monkeypatch):
    _,_,bundle,payloads=episode(tmp_path,monkeypatch)
    payloads=deepcopy(payloads)
    name='ancestry-collection-000-selection.json'
    if damage=='missing':payloads.pop('ancestry-collection-000-stdout.json')
    elif damage in ('capture','source','scope'):
        value=json.loads(payloads[name])
        if damage=='capture':value['capture_sha256']='0'*64
        elif damage=='source':value['reader_source_sha256']='0'*64
        else:value['projection_inputs']['ancestry_config']['attempt_sha256']='0'*64
        payloads[name]=canonical_json(value)
    elif damage=='namespace':
        source=json.loads(payloads['ancestry-collection-000-stdout.json'])
        source['collector_packet']['collector_before']['time_namespace']+=1
        payloads['ancestry-collection-000-stdout.json']=canonical_json(source)
        value=json.loads(payloads[name]);value['capture_sha256']=sha256_hex(payloads['ancestry-collection-000-stdout.json']);payloads[name]=canonical_json(value)
    elif damage=='count':
        value=json.loads(payloads['normal-episode-input.json']);value['ancestry_collection_count']=True
        payloads['normal-episode-input.json']=canonical_json(value)
    elif damage=='review':payloads['normal-episode-review.json']=canonical_json({'whole_check_verified':True})
    receipt=deepcopy(bundle['receipt'])
    if damage=='downgrade':
        receipt['schema']=subject.SCHEMA;receipt['implementation_pins']=subject.implementation_pins()
    receipt['files']={n:{'bytes':len(b),'sha256':sha256_hex(b)} for n,b in payloads.items() if n!=subject.RECEIPT}
    payloads[subject.RECEIPT]=canonical_json(receipt)
    with pytest.raises(ValueError,match='SGLANG_NORMAL_EPISODE_ARCHIVE_UNVERIFIED'):
        subject.replay_normal_startup_files(payloads,receipt_sha256=sha256_hex(payloads[subject.RECEIPT]))


def test_same_original_cannot_be_counted_twice_as_two_collection_journals(tmp_path,monkeypatch):
    collection,_,cli,kwargs=portable(tmp_path,monkeypatch)
    kwargs.pop('ancestry_journal_bundles')
    with pytest.raises(ValueError,match='DUPLICATE_JOURNAL'):
        subject.normal_startup_evidence_files(cli,**kwargs,ancestry_collection_bundles=[collection,collection])
