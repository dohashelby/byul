"""Owned approval/source fixtures; no real installation or policy authority."""
from copy import deepcopy
import pytest
from guard_sglang.native_b import worker_dependency_batch as host,artifacts
from guard.models import sha256_hex
from test_native_b_worker_dependency_batch import joined_world
from test_native_b_worker_dependency_record_batch import records
from test_native_b_artifacts import world as artifact_world


def inputs(tmp_path,monkeypatch,version='0.5.23'):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch,version)
    config=deepcopy(configs[0]['artifact_config'])
    _,_,_,envelope=artifact_world(version)
    envelope['packet']=deepcopy(collections[0]['envelope']['packet']['artifact_packet'])
    envelope['stdin_sha256']=sha256_hex(artifacts.canonical(config))
    approved={'schema':'guard-sglang-approved-artifact-selection/1','version':version,
        'image_proof_sha256':config['image_proof_sha256'],'roots':deepcopy(config['roots']),
        'artifacts':deepcopy(config['artifacts'])}
    modules={'schema':'guard-sglang-approved-module-selection/1','version':version,
        'image_proof_sha256':config['image_proof_sha256'],'artifact_selection_sha256':None,
        'modules':[{'module':c['module_bindings'][0]['module'],'root':'selected','relative':'native.so'} for c in configs]}
    approval={'probe_envelope':envelope,'probe_config':config,'approved_raw':None,'approved_sha256':None,
        'modules_raw':None,'modules_sha256':None,'batch_total_file_bytes':config['total_file_bytes'],
        'total_file_bytes':kwargs['total_file_bytes']}
    seal(approval,approved,modules)
    return records(version),configs,collections,kwargs,approval,approved,modules


def seal(approval,approved,modules):
    approval['approved_raw']=artifacts.canonical(approved)
    approval['approved_sha256']=sha256_hex(approval['approved_raw'])
    modules['artifact_selection_sha256']=approval['approved_sha256']
    approval['modules_raw']=artifacts.canonical(modules)
    approval['modules_sha256']=sha256_hex(approval['modules_raw'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_source_worker_bytes_match_separately_pinned_selection_without_approval_promotion(tmp_path,monkeypatch,version):
    selected,configs,collections,kwargs,approval,_,_=inputs(tmp_path,monkeypatch,version)
    before=deepcopy((selected,configs,collections,kwargs,approval))
    result=host.review_approved_record_dependency_batch(selected,configs,collections,approval_inputs=approval,**kwargs)
    assert (selected,configs,collections,kwargs,approval)==before
    assert result['configured_worker_module_bytes_match_records_and_independent_selection']
    assert result['independent_selection']['configured_module_count']==2
    assert result['batch']['distinct_matched_worker_load_returns']==1
    assert result['distinct_selected_file_path_count']==1
    assert not result['independent_selection']['approval_origin_authenticated']
    assert not result['actual_deployment_or_import_policy_enforced'] and not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('difference',['digest','path','budget','mapping','module'])
def test_record_match_does_not_hide_independent_selection_difference(tmp_path,monkeypatch,version,difference):
    selected,configs,collections,kwargs,approval,approved,modules=inputs(tmp_path,monkeypatch,version)
    file=approved['artifacts'][0]
    if difference=='digest':file['sha256']='0'*64
    elif difference=='path':
        file['relative']='independently-selected.so'
        for row in modules['modules']:row['relative']=file['relative']
    elif difference=='budget':file['max_bytes']-=1
    elif difference=='mapping':file['require_executable_mapping']=False
    else:modules['modules'][1]['module']='EXAMPLE.independently_selected'
    seal(approval,approved,modules)
    result=host.review_approved_record_dependency_batch(selected,configs,collections,approval_inputs=approval,**kwargs)
    assert result['all_configured_worker_module_files_match_pinned_records']
    assert not result['configured_worker_module_bytes_match_records_and_independent_selection']
    compared=result['independent_selection']
    assert compared['selection_differences'] or compared['modules_outside_independent_selection']
    assert not result['actual_deployment_or_import_policy_enforced'] and not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['original','status'])
def test_approval_match_does_not_fill_missing_worker_original_or_delivery(tmp_path,monkeypatch,version,damage):
    selected,configs,collections,kwargs,approval,_,_=inputs(tmp_path,monkeypatch,version)
    if damage=='original':collections.pop()
    else:kwargs['status']=None
    result=host.review_approved_record_dependency_batch(selected,configs,collections,approval_inputs=approval,**kwargs)
    assert result['independent_selection']['configured_module_selection_matches_independent_selection']
    assert not result['configured_worker_module_bytes_match_records_and_independent_selection']
    assert result['missing'] and result['groups'][0]['record_correspondence']['selected_module_files_match_records']


@pytest.mark.parametrize('damage',['bytes','field','actor','mount','budget'])
def test_foreign_or_unsealed_approval_inputs_fail_cleanly(tmp_path,monkeypatch,damage):
    selected,configs,collections,kwargs,approval,_,_=inputs(tmp_path,monkeypatch)
    if damage=='bytes':approval['approved_raw']+=b' '
    elif damage=='field':approval['unverified_effect']=True
    elif damage=='actor':approval['probe_config']['expected_context']['pid']+=1
    elif damage=='mount':approval['probe_config']['expected_mount_namespace']+=1
    else:approval['total_file_bytes']+=1
    if damage in ('actor','mount'):
        # Keep the probe internally coherent, while retaining its different
        # physical worker generation/mount from the actual source collection.
        p=approval['probe_envelope']['packet'];c=approval['probe_config']
        p['actor_before']=deepcopy(c['expected_context']);p['actor_after']=deepcopy(c['expected_context'])
        p['mount_namespace']=c['expected_mount_namespace']
        approval['probe_envelope']['stdin_sha256']=sha256_hex(artifacts.canonical(c))
    with pytest.raises(ValueError):
        host.review_approved_record_dependency_batch(selected,configs,collections,approval_inputs=approval,**kwargs)
