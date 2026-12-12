"""Explicit multi-package approvals -> existing actual-file packet consumers."""
from copy import deepcopy
import base64
import json
import pytest
from guard_sglang.native_b import record_set as records,record_selection as selection,native_scope,artifacts
from test_native_b_record_selection import world,rows_raw
from test_native_b_artifacts import world as wire
from test_native_b_native_scope import batch_collection


def package(version='0.5.23',name='one',relative='native.so',size=5,digest='f'*64):
    raw=rows_raw([[relative,'sha256='+base64.urlsafe_b64encode(bytes.fromhex(digest)).decode().rstrip('='),str(size)]])
    config={'schema':'guard-sglang-record-selection-input/1','version':version,'image_proof_sha256':'e'*64,
        'root_id':'selected','root_path':'/EXAMPLE/approved','installation_relative':'lib',
        'record_relative':'lib/'+name+'.dist-info/RECORD','approved_record_sha256':selection.reader.sha(raw),
        'selected_relatives':[relative],'role_overrides':{}}
    return {'package_ref_sha256':selection.reader.sha(name.encode()),'config':config,'record_raw':raw}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_identical_shared_file_declarations_remain_two_origins_and_one_read(version):
    selection_set=[package(version,'one'),package(version,'two')]
    prepared=records.prepare_record_set(selection_set)
    assert prepared['record_declared_selection_ready']
    assert prepared['package_count']==2 and prepared['selected_declarations']==2 and prepared['distinct_selected_files']==1
    assert len(next(iter(prepared['path_declarations'].values())))==2
    probe,_,packet,envelope=wire(version)
    probe['artifacts'][0]['relative']='lib/native.so';packet['artifacts'][0]['relative_sha256']=selection.reader.sha(b'lib/native.so')
    envelope['stdin_sha256']=selection.reader.sha(artifacts.canonical(probe))
    result=records.review_record_set(selection_set,probe_envelope=envelope,probe_config=probe,batch_total_file_bytes=100,collections=[])
    assert result['declared_selected_file_comparison_complete'] and result['selected_actual_bytes_and_sizes_match_record']
    assert result['distinct_selected_file_observation_count']==1 and len(result['file_observations'])==1
    assert len(result['file_observations'][0]['independent_record_declarations'])==2
    assert not result['active_dependency_use_verified'] and not result['actual_deployment_approval_verified'] and not result['whole_scope_complete']
    assert json.loads(json.dumps(result))==result


def test_two_independent_packages_feed_existing_bounded_batch_plan_and_consumer():
    selection_set=[package(),package(name='two',relative='other.so',digest='a'*64)]
    prepared=records.prepare_record_set(selection_set)
    probe,_,packet,envelope=wire()
    probe['artifacts'][0]['relative']='lib/native.so';packet['artifacts'][0]['relative_sha256']=selection.reader.sha(b'lib/native.so')
    packet['unselected_executable_files'][0]['path_sha256']=selection.reader.sha(b'/EXAMPLE/approved/lib/other.so')
    envelope['stdin_sha256']=selection.reader.sha(artifacts.canonical(probe))
    plan=native_scope.prepare_native_scope(envelope,probe_config=probe,approved_raw=prepared['approved_selection_utf8'].encode(),
        approved_sha256=prepared['approved_selection_sha256'],batch_total_file_bytes=100,collection_scope='approved_selection')
    assert len(plan['planned_configs'])==1
    additional=batch_collection(plan['planned_configs'][0])
    # Preserve the actual mapped native identity set seen in this own probe.
    additional['envelope']['packet']['unselected_executable_files'][0]['path_sha256']=selection.reader.sha(b'/EXAMPLE/approved/lib/native.so')
    result=records.review_record_set(selection_set,probe_envelope=envelope,probe_config=probe,batch_total_file_bytes=100,collections=[additional])
    assert result['declared_selected_file_comparison_complete'] and result['distinct_selected_file_observation_count']==2
    assert result['selected_actual_bytes_and_sizes_match_record'] and not result['whole_scope_complete']


@pytest.mark.parametrize('difference',['digest','size','role'])
def test_conflicting_approvals_are_excluded_not_automatically_overwritten(difference):
    first,second=package(),package(name='two')
    if difference=='digest':second=package(name='two',digest='a'*64)
    elif difference=='size':second=package(name='two',size=6)
    else:second['config']['role_overrides']={'native.so':'source'}
    result=records.prepare_record_set([first,second])
    assert not result['record_declared_selection_ready'] and result['approved_selection_utf8'] is None
    assert result['distinct_selected_files']==0 and len(result['conflicting_paths'])==1
    assert result['missing'][0]['reason']=='approved_record_declarations_conflict'
    assert len(next(iter(result['path_declarations'].values())))==2


@pytest.mark.parametrize('difference',['package-id','version','image','root','raw','shape','empty','wire-dict'])
def test_malformed_cross_scope_or_unpinned_approvals_rejected(difference):
    first,second=package(),package(name='two');value=[first,second]
    if difference=='package-id':second['package_ref_sha256']=first['package_ref_sha256']
    elif difference=='version':second['config']['version']='0.5.22'
    elif difference=='image':second['config']['image_proof_sha256']='d'*64
    elif difference=='root':second['config']['root_path']='/EXAMPLE/other'
    elif difference=='raw':second['record_raw']+=b'EXAMPLE-unapproved'
    elif difference=='shape':second['unexpected']='EXAMPLE'
    elif difference=='empty':value=[]
    else:value={}
    with pytest.raises(ValueError):records.prepare_record_set(value)


def test_partial_approved_set_keeps_good_files_and_missing_without_baseline_from_observation():
    one=package();two=package(name='two',relative='missing.py')
    two['config']['selected_relatives']=['not-declared.py']
    result=records.prepare_record_set([one,two])
    assert result['distinct_selected_files']==1 and not result['record_declared_selection_ready']
    assert result['approved_selection_utf8'] and result['missing']
    assert not result['actual_file_bytes_verified'] and not result['policy_enforcement_verified']


def test_size_deviation_is_distinct_from_missing_approval_and_unproven_policy_violation():
    selection_set=[package(size=6),package(name='two',size=6)]
    probe,_,packet,envelope=wire()
    probe['artifacts'][0]['relative']='lib/native.so';packet['artifacts'][0]['relative_sha256']=selection.reader.sha(b'lib/native.so')
    envelope['stdin_sha256']=selection.reader.sha(artifacts.canonical(probe))
    result=records.review_record_set(selection_set,probe_envelope=envelope,probe_config=probe,batch_total_file_bytes=100,collections=[])
    assert result['declared_selected_file_comparison_complete'] and not result['selected_actual_bytes_and_sizes_match_record']
    assert result['distinct_deviating_file_count']==1 and not result['missing']
    assert len(result['byte_or_size_deviations'][0]['independent_record_declarations'])==2
    assert not result['policy_enforcement_verified'] and not result['whole_scope_complete']


def test_record_count_bound_rejects_before_package_parsing():
    with pytest.raises(ValueError,match='INPUT_UNVERIFIED'):records.prepare_record_set([{}]*257)
