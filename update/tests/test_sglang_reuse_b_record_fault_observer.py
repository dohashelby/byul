"""Owned metadata-only checks; no real store permission/fault operation."""
from pathlib import Path

import pytest

from tools.sglang_reuse_b_record_fault_observer import RecordStoreWitness,compare_samples


def sample(mode=0o600,size=10):
    return {'schema':'byul-b-record-store-inode-snapshot/1','path_sha256':'a'*64,
        'directory':{'device':1,'inode':2,'uid':10000,'gid':10000,'mode':0o700},
        'file':{'device':1,'inode':3,'uid':10000,'gid':10000,'links':1,'regular':True,'mode':mode,'size':size},
        'same_original_inode_at_sample':True,'record_contents_read':False,'store_write_attempted':False}


def test_owned_metadata_restore_allows_append_size_change_but_does_not_infer_runtime_error():
    before=sample();during=sample(mode=0o400);after=sample(size=20)
    result=compare_samples(before,during,after)
    assert result['sampled_original_file_identity_preserved'] and result['original_mode_restored']
    assert result['different_mode_observed_during_window'] and result['size_not_smaller_at_final_sample']
    assert result['Runtime_error_or_recovery_verified'] is result['fault_authorized_by_this_hook'] is False


@pytest.mark.parametrize('boundary',['file_inode','uid','directory','directory_mode','mode','path'])
def test_owned_metadata_does_not_call_replacement_or_wrong_mode_a_restore(boundary):
    before=sample();during=sample(mode=0o400);after=sample()
    if boundary=='file_inode':after['file']['inode']+=1
    elif boundary=='uid':after['file']['uid']+=1
    elif boundary=='directory':after['directory']['inode']+=1
    elif boundary=='directory_mode':after['directory']['mode']=0o500
    elif boundary=='mode':after['file']['mode']=0o400
    else:after['path_sha256']='b'*64
    assert compare_samples(before,during,after)['original_mode_restored'] is False


def test_no_change_is_not_a_fault_and_size_does_not_prove_content_integrity():
    result=compare_samples(sample(),sample(),sample())
    assert result['original_mode_restored'] and not result['different_mode_observed_during_window']
    assert result['continuous_path_or_content_integrity_verified'] is False


@pytest.mark.parametrize('path',['relative/gateway_records.jsonl','/tmp/not-a-store','/tmp/../gateway_records.jsonl'])
def test_observer_has_closed_file_scope_before_any_descriptor(path):
    with pytest.raises(ValueError,match='B_RECORD_STORE_SCOPE_INVALID'):
        RecordStoreWitness(path,expected_writer_uid=10000)


def test_observer_source_has_no_store_mutation_or_payload_read():
    import ast
    filename=Path(__file__).resolve().parents[1]/'tools/sglang_reuse_b_record_fault_observer.py'
    tree=ast.parse(filename.read_bytes())
    forbidden={'chmod','fchmod','rename','replace','unlink','truncate','ftruncate','write','append','read','read_bytes','read_text','pwrite'}
    calls=[n.func.attr for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)]
    assert not forbidden.intersection(calls)
