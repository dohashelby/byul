"""Bounded selected bytes/mapping consumer, no real engine in fixtures."""
from copy import deepcopy
import pytest
from guard_sglang.native_b import artifacts as host,artifact_observation as reader,installation_observation
from test_native_b_initialization import CONTEXT


def config(version='0.5.23'):
    return {'schema':'guard-sglang-selected-artifact-input/1','version':version,'environment_sha256':'a'*64,
        'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'image_proof_sha256':'e'*64,
        'input_kind':'EXAMPLE','expected_context':dict(CONTEXT),'expected_mount_namespace':123,
        'roots':{'selected':'/EXAMPLE/approved'},'total_file_bytes':100,
        'artifacts':[{'root':'selected','relative':'native.so','role':'native_dependency','sha256':'f'*64,
            'max_bytes':10,'require_executable_mapping':True}]}


def world(version='0.5.23'):
    c=config(version);recipe=host.artifact_contract(c)
    p={k:c[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','image_proof_sha256','input_kind')}
    p.update(schema='guard-sglang-selected-artifact-observation/1',started_ns=1,finished_ns=2,
        actor_before=dict(CONTEXT),actor_after=dict(CONTEXT),mount_namespace=123,maps_before_sha256='0'*64,maps_after_sha256='1'*64,last_observation_stage='actor_after',
        artifacts=[{'root':'selected','relative_sha256':reader.sha(b'native.so'),'role':'native_dependency',
            'file':{'identity':[1,2,0o100644,1000,1000,5,1,1,1],'bytes_hashed':5,'sha256':'f'*64,
                'complete_file_hashed':True,'elf_magic_observed':True,'group_or_other_writable':False},
            'declared_digest_matches':True,'executable_segments_before':1,'executable_segments_after':1,
            'mapped_through_collection':True,'gap':None}],gaps=[],selected_files_complete=True,all_selected_declared_digests_match=True,
        unselected_executable_file_count=1,unselected_executable_files=[{'device_major':1,'device_minor':1,'inode':3,
            'segments':1,'path_sha256':'2'*64,'deleted_path_observed':False}],unselected_executable_details_omitted=0,
        actual_entrypoint_execution_verified=False,actual_native_calls_or_content_consumption_verified=False,
        whole_dependency_scope_verified=False,image_proof_authenticated=False,producer_authenticated=False,whole_scope_complete=False)
    e={'source_before_sha256':recipe['source_sha256'],'source_after_sha256':recipe['source_sha256'],
        'installation_source_before_sha256':reader.INSTALLATION_SHA256,'installation_source_after_sha256':reader.INSTALLATION_SHA256,
        'process_source_before_sha256':installation_observation.PROCESS_SHA256,'process_source_after_sha256':installation_observation.PROCESS_SHA256,
        'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,'packet':p,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return c,recipe,p,e


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_complete_bytes_and_mapping_never_become_native_consumption_or_whole_dependencies(version):
    c,recipe,p,e=world(version);value=recipe['project'](e)
    assert value['collection_usable'] and value['package_entries'] and value['data_scope']=='EXAMPLE'
    assert value['packet']['artifacts'][0]['mapped_through_collection']
    assert not value['whole_dependency_scope_verified'] and not value['actual_native_calls_or_content_consumption_verified']
    assert not value['image_proof_authenticated'] and not value['whole_scope_complete']
    # Actual match was declared separately; mismatches are facts, not automatic use/bypass claims.
    p['artifacts'][0]['file']['sha256']='3'*64;p['artifacts'][0]['declared_digest_matches']=False;p['all_selected_declared_digests_match']=False
    mismatch=recipe['project'](e);assert mismatch['collection_usable'] and not mismatch['all_selected_declared_digests_match']


@pytest.mark.parametrize('damage',['source','helper','process','stdin','private','file-prefix','missing-file','effect','accounting','mapping','outcome','actor'])
def test_partial_or_malformed_wire_cannot_become_complete_selected_byte_evidence(damage):
    c,recipe,p,e=world()
    if damage=='source':e['source_after_sha256']='0'*64
    elif damage=='helper':e['installation_source_after_sha256']='0'*64
    elif damage=='process':e['process_source_after_sha256']='0'*64
    elif damage=='stdin':e['stdin_sha256']='0'*64
    elif damage=='private':p['artifacts'][0]['private']='EXAMPLE-secret'
    elif damage=='file-prefix':p['artifacts'][0]['file']['complete_file_hashed']=False
    elif damage=='missing-file':p['artifacts'][0]['file']=None
    elif damage=='effect':p['actual_native_calls_or_content_consumption_verified']=True
    elif damage=='accounting':p['unselected_executable_file_count']=2
    elif damage=='mapping':p['artifacts'][0]['executable_segments_after']=0
    elif damage=='outcome':p['all_selected_declared_digests_match']=False
    else:p['actor_after']={}
    with pytest.raises(ValueError):recipe['project'](e)


@pytest.mark.parametrize('damage',['binding','cleanup','file-budget','mapping-absent'])
def test_unusable_collection_retains_original_facts_and_explicit_missing(damage):
    c,recipe,p,e=world()
    if damage=='binding':e['binding_after_sha256']='0'*64
    elif damage=='cleanup':e['transport_report']['cleanup_errors']=['EXAMPLE-secret']
    elif damage=='file-budget':
        p['artifacts'][0].update(file=None,declared_digest_matches=False,executable_segments_before=0,
            executable_segments_after=0,mapped_through_collection=False,gap='SELECTED_ARTIFACT_FILE_BUDGET_EXCEEDED')
        p.update(gaps=['SELECTED_ARTIFACT_FILE_BUDGET_EXCEEDED'],selected_files_complete=False,all_selected_declared_digests_match=False)
    else:
        p['artifacts'][0].update(executable_segments_after=0,mapped_through_collection=False)
        p.update(gaps=['SELECTED_NATIVE_EXECUTABLE_MAPPING_UNOBSERVED'],selected_files_complete=False,all_selected_declared_digests_match=False)
    value=recipe['project'](e)
    assert value['packet']['artifacts'] and value['collection_gaps'] and not value['collection_usable'] and value['package_entries'] is None
    assert 'EXAMPLE-secret' not in repr(value)


@pytest.mark.parametrize('damage',['budget-none','path','role','mapping-role','duplicate','version'])
def test_unapproved_or_missing_scope_is_not_expanded(damage):
    c=config()
    if damage=='budget-none':c['total_file_bytes']=None
    elif damage=='path':c['artifacts'][0]['relative']='../private'
    elif damage=='role':c['artifacts'][0]['role']={}
    elif damage=='mapping-role':c['artifacts'][0]['role']='entrypoint'
    elif damage=='duplicate':c['artifacts']*=2
    else:c['version']=[]
    with pytest.raises(ValueError):host.artifact_contract(c)


def test_proc_mapping_parser_retains_only_hashed_path_and_exact_device_inode_counts():
    maps=reader.mappings(b'1000-2000 r-xp 0000 08:01 44 /EXAMPLE/private-native.so\n2000-3000 rw-p 0000 08:01 44 /EXAMPLE/private-native.so\n')
    assert maps[(8,1,44)]['segments']==1 and 'private-native' not in repr(maps)
    for raw in (b'',b'not a map\n',b'1000-2000 r-xp 0000 08:01 44 /EXAMPLE'):
        with pytest.raises((ValueError,IndexError)):reader.mappings(raw)
