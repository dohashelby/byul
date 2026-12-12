"""Exact own source wrapper/recording -> independent RECORD comparison."""
from copy import deepcopy
import json
import pytest
from guard_sglang.native_b import worker_dependency_batch as host,loaded_dependencies_observation as raw
from test_native_b_worker_dependency_batch import joined_world
from test_native_b_record_set import package


def records(version):
    values=[package(version,'one'),package(version,'two')]
    for value in values:
        value['config'].update(root_path='/EXAMPLE',installation_relative='approved',
            record_relative=value['config']['record_relative'].replace('lib/','approved/',1))
    return values


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_one_load_and_two_module_aliases_keep_two_declarations_and_one_distinct_path(tmp_path,monkeypatch,version):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch,version)
    selected=records(version);original=deepcopy(selected)
    result=host.review_record_dependency_batch(selected,configs,collections,**kwargs)
    assert result['all_configured_worker_module_files_match_pinned_records']
    assert result['requested_module_count']==result['module_comparison_count']==2
    assert result['distinct_selected_file_path_count']==1 and result['batch']['distinct_matched_worker_load_returns']==1
    assert result['record_preparation']['package_count']==2 and selected==original
    assert not result['entire_active_dependency_inventory_verified'] and not result['actual_deployment_or_import_policy_enforced']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('damage',['missing','foreign-source','different-load','record-digest','image'])
def test_missing_source_mismatch_and_actual_byte_deviation_are_separate(tmp_path,monkeypatch,damage):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch);selected=records('0.5.23')
    if damage=='missing':collections.pop()
    elif damage=='foreign-source':collections[1]['envelope']['sources_after_sha256']={}
    elif damage=='different-load':
        value=json.loads(collections[1]['export_raw']);value['trigger']['operation']+=1
        collections[1]['export_raw']=raw.canonical(value)+b'\n';collections[1]['export_sha256']=raw.sha(collections[1]['export_raw'])
    elif damage=='record-digest':
        selected=[package('0.5.23','one',digest='0'*64)]
        selected[0]['config'].update(root_path='/EXAMPLE',installation_relative='approved',record_relative='approved/one.dist-info/RECORD')
    else:
        for item in selected:item['config']['image_proof_sha256']='0'*64
        with pytest.raises(ValueError,match='RECORD_SCOPE_UNVERIFIED'):
            host.review_record_dependency_batch(selected,configs,collections,**kwargs)
        return
    result=host.review_record_dependency_batch(selected,configs,collections,**kwargs)
    assert not result['all_configured_worker_module_files_match_pinned_records'] and not result['whole_check_verified']
    if damage=='record-digest':
        assert len(result['byte_or_size_deviations'])==2
        assert all(d['same_sealed_worker_operation_verified'] and not d['deployment_policy_violation_verified'] for d in result['byte_or_size_deviations'])
    else:
        assert result['missing'] and result['groups'][0]['record_correspondence']['selected_module_files_match_records']


def test_identical_collection_retries_do_not_create_more_record_comparisons_or_loads(tmp_path,monkeypatch):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch);collections+=deepcopy(collections)
    result=host.review_record_dependency_batch(records('0.5.23'),configs,collections,**kwargs)
    assert result['all_configured_worker_module_files_match_pinned_records'] and result['module_comparison_count']==2
    assert result['batch']['repeated_identical_collection_rows']==2 and result['batch']['distinct_matched_worker_load_returns']==1
