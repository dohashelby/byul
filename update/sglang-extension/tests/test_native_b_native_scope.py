"""Explicit independent approval selection; all typed wire fixtures EXAMPLE."""
from copy import deepcopy
import pytest
from guard_sglang.native_b import native_scope as scope,artifacts,artifact_observation as reader
from test_native_b_artifacts import world


def setup(version='0.5.23'):
    config,recipe,packet,envelope=world(version)
    packet['unselected_executable_files'][0]['path_sha256']=reader.sha(b'/EXAMPLE/approved/other.so')
    approval={'schema':'guard-sglang-approved-artifact-selection/1','version':version,'image_proof_sha256':'e'*64,
        'roots':deepcopy(config['roots']),'artifacts':[deepcopy(config['artifacts'][0]),
            {**deepcopy(config['artifacts'][0]),'relative':'other.so','sha256':'a'*64}]}
    raw=artifacts.canonical(approval)
    return config,packet,envelope,approval,raw


def prepare(config,envelope,raw,budget=100):
    return scope.prepare_native_scope(envelope,probe_config=config,approved_raw=raw,approved_sha256=reader.sha(raw),batch_total_file_bytes=budget)


def batch_collection(planned):
    _,_,packet,envelope=world(planned['version'])
    selected=planned['artifacts'][0];record=packet['artifacts'][0]
    record['relative_sha256']=reader.sha(selected['relative'].encode());record['file']['sha256']=selected['sha256'];record['file']['identity'][0]=257;record['file']['identity'][1]=3
    packet['unselected_executable_files']=[{'device_major':0,'device_minor':1,'inode':2,'segments':1,
        'path_sha256':reader.sha(b'/EXAMPLE/approved/native.so'),'deleted_path_observed':False}]
    envelope['stdin_sha256']=reader.sha(artifacts.canonical(planned))
    return {'config':deepcopy(planned),'envelope':envelope}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_reuse_actual_probe_hash_and_prepare_only_remaining_approved_native_file(version):
    config,packet,envelope,approval,raw=setup(version);plan=prepare(config,envelope,raw)
    assert plan['selection_ready'] and len(plan['reused_probe_files'])==1 and len(plan['planned_configs'])==1
    assert plan['planned_configs'][0]['artifacts'][0]['relative']=='other.so'
    assert not plan['all_selected_file_bytes_verified'] and not plan['whole_scope_complete']
    item=batch_collection(plan['planned_configs'][0])
    result=scope.review_native_scope(envelope,probe_config=config,approved_raw=raw,approved_sha256=reader.sha(raw),batch_total_file_bytes=100,collections=[item])
    assert result['sampled_active_native_file_bytes_match_independent_selection']
    assert not result['all_runtime_dependency_loads_verified'] and not result['policy_enforcement_verified'] and not result['whole_scope_complete']


@pytest.mark.parametrize('damage',['unapproved','deleted','omitted','budget','duplicate-path','hash','origin-proof'])
def test_unknown_mapping_missing_detail_or_wrong_approval_never_becomes_selection(damage):
    config,packet,envelope,approval,raw=setup()
    if damage=='unapproved':approval['artifacts'].pop()
    elif damage=='deleted':packet['unselected_executable_files'][0]['deleted_path_observed']=True
    elif damage=='omitted':packet['unselected_executable_file_count']=2;packet['unselected_executable_details_omitted']=1
    elif damage=='budget':approval['artifacts'][1]['max_bytes']=101
    elif damage=='duplicate-path':approval['artifacts'].append(deepcopy(approval['artifacts'][0]))
    elif damage=='origin-proof':approval['image_proof_sha256']='0'*64
    else:
        with pytest.raises(ValueError,match='APPROVAL_BYTES_UNVERIFIED'):
            scope.prepare_native_scope(envelope,probe_config=config,approved_raw=raw,approved_sha256='0'*64,batch_total_file_bytes=100)
        return
    raw=artifacts.canonical(approval)
    if damage in ('duplicate-path','origin-proof'):
        with pytest.raises(ValueError):prepare(config,envelope,raw)
    else:
        result=prepare(config,envelope,raw);assert not result['selection_ready'] and (result['unresolved'] or result['sampled_executable_file_details_omitted'])


@pytest.mark.parametrize('damage',['missing','duplicate','changed-map','mismatch','wrong-attempt'])
def test_cohort_missing_changed_native_generation_or_wrong_attempt_blocks_coverage(damage):
    config,packet,envelope,approval,raw=setup();plan=prepare(config,envelope,raw);item=batch_collection(plan['planned_configs'][0]);items=[item]
    if damage=='missing':items=[]
    elif damage=='duplicate':items*=2
    elif damage=='changed-map':item['envelope']['packet']['unselected_executable_files'][0]['inode']=88
    elif damage=='mismatch':
        p=item['envelope']['packet'];p['artifacts'][0]['file']['sha256']='0'*64;p['artifacts'][0]['declared_digest_matches']=False;p['all_selected_declared_digests_match']=False
    else:item['config']['attempt_sha256']='0'*64
    if damage in ('duplicate','wrong-attempt'):
        with pytest.raises(ValueError):scope.review_native_scope(envelope,probe_config=config,approved_raw=raw,approved_sha256=reader.sha(raw),batch_total_file_bytes=100,collections=items)
    else:
        result=scope.review_native_scope(envelope,probe_config=config,approved_raw=raw,approved_sha256=reader.sha(raw),batch_total_file_bytes=100,collections=items)
        assert not result['sampled_active_native_file_bytes_match_independent_selection']
        if damage=='mismatch':
            assert result['sampled_scope_comparison_complete'] and result['byte_mismatches'] and not result['missing']
            assert not result['byte_mismatches'][0]['actual_unauthorized_use_verified']
        else:assert result['missing'] and not result['sampled_scope_comparison_complete']


def test_deleted_or_replaced_physical_generations_with_same_path_are_not_combined():
    config,packet,envelope,approval,raw=setup();other=deepcopy(packet['unselected_executable_files'][0]);other['inode']+=1
    packet['unselected_executable_files'].append(other);packet['unselected_executable_file_count']=2
    plan=prepare(config,envelope,raw)
    assert not plan['selection_ready'] and all(row['reason']=='multiple_native_file_generations_for_path' for row in plan['unresolved'])


def test_large_explicit_selection_is_batched_without_losing_files_or_expanding_budgets():
    config,packet,envelope,approval,raw=setup();packet['unselected_executable_files']=[];approval['artifacts']=approval['artifacts'][:1]
    for index in range(70):
        relative='dep-'+str(index)+'.so';packet['unselected_executable_files'].append({'device_major':1,'device_minor':1,
            'inode':100+index,'segments':1,'path_sha256':reader.sha(('/EXAMPLE/approved/'+relative).encode()),'deleted_path_observed':False})
        approval['artifacts'].append({**deepcopy(config['artifacts'][0]),'relative':relative,'sha256':'a'*64})
    packet['unselected_executable_file_count']=70;raw=artifacts.canonical(approval)
    small=prepare(config,envelope,raw,budget=100)
    assert small['selection_ready'] and len(small['planned_configs'])==7
    assert sum(len(c['artifacts']) for c in small['planned_configs'])==70
    assert all(sum(a['max_bytes'] for a in c['artifacts'])<=100 for c in small['planned_configs'])
    larger=prepare(config,envelope,raw,budget=10000)
    assert [len(c['artifacts']) for c in larger['planned_configs']]==[64,6]
    assert not larger['all_selected_file_bytes_verified']


def test_duplicate_selected_and_unselected_physical_identity_is_not_overwritten():
    config,packet,envelope,approval,raw=setup()
    packet['unselected_executable_files'][0].update(device_major=0,device_minor=1,inode=2)
    with pytest.raises(ValueError,match='PHYSICAL_IDENTITY_AMBIGUOUS'):prepare(config,envelope,raw)


def approved_source_setup(version='0.5.23'):
    config,packet,envelope,approval,raw=setup(version)
    approval['artifacts'].append({**deepcopy(config['artifacts'][0]),'relative':'installed.py',
        'role':'source','sha256':'b'*64,'require_executable_mapping':False})
    return config,envelope,artifacts.canonical(approval)


def source_collection(planned):
    _,_,packet,envelope=world(planned['version']);selected=planned['artifacts'][0]
    packet['artifacts'][0].update(root=selected['root'],relative_sha256=reader.sha(selected['relative'].encode()),
        role=selected['role'],executable_segments_before=0,executable_segments_after=0,mapped_through_collection=False)
    packet['artifacts'][0]['file'].update(sha256=selected['sha256'],elf_magic_observed=False)
    packet['artifacts'][0]['file']['identity'][1]=8
    packet['unselected_executable_files']=[
        {'device_major':0,'device_minor':1,'inode':2,'segments':1,'path_sha256':reader.sha(b'/EXAMPLE/approved/native.so'),'deleted_path_observed':False},
        {'device_major':1,'device_minor':1,'inode':3,'segments':1,'path_sha256':reader.sha(b'/EXAMPLE/approved/other.so'),'deleted_path_observed':False}]
    packet['unselected_executable_file_count']=2
    envelope['stdin_sha256']=reader.sha(artifacts.canonical(planned))
    return {'config':deepcopy(planned),'envelope':envelope}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_approval_scope_collects_unmapped_source_without_claiming_execution(version):
    config,envelope,raw=approved_source_setup(version)
    args=dict(probe_config=config,approved_raw=raw,approved_sha256=reader.sha(raw),batch_total_file_bytes=10)
    default=scope.prepare_native_scope(envelope,**args)
    assert [a['relative'] for c in default['planned_configs'] for a in c['artifacts']]==['other.so']
    assert default['collection_scope']=='sampled_native'
    plan=scope.prepare_native_scope(envelope,collection_scope='approved_selection',**args)
    assert plan['selection_ready'] and plan['approved_selection_file_count']==3
    items=[source_collection(c) if c['artifacts'][0]['role']=='source' else batch_collection(c)
        for c in plan['planned_configs']]
    result=scope.review_native_scope(envelope,collections=items,collection_scope='approved_selection',**args)
    assert result['approved_selection_comparison_complete'] and result['approved_selection_complete_file_bytes_match']
    assert not result['actual_native_calls_or_content_consumption_verified']
    assert not result['approval_origin_authenticated'] and not result['policy_enforcement_verified']
    assert not result['all_runtime_dependency_loads_verified'] and not result['whole_scope_complete']
    normal=scope.review_native_scope(envelope,collections=[batch_collection(c) for c in default['planned_configs']],**args)
    assert not normal['approved_selection_comparison_complete']


@pytest.mark.parametrize('damage',['missing-source','source-mismatch','required-mapping'])
def test_explicit_scope_keeps_unmapped_missing_deviation_and_required_mapping_separate(damage):
    config,envelope,raw=approved_source_setup()
    if damage=='required-mapping':
        approval=__import__('json').loads(raw);approval['artifacts'][-1].update(role='native_dependency',require_executable_mapping=True)
        raw=artifacts.canonical(approval)
    args=dict(probe_config=config,approved_raw=raw,approved_sha256=reader.sha(raw),batch_total_file_bytes=10,collection_scope='approved_selection')
    plan=scope.prepare_native_scope(envelope,**args)
    if damage=='required-mapping':
        assert not plan['selection_ready'] and any(r['reason']=='approved_required_mapping_unobserved' for r in plan['unresolved'])
        return
    items=[source_collection(c) if c['artifacts'][0]['role']=='source' else batch_collection(c) for c in plan['planned_configs']]
    index=next(i for i,item in enumerate(items) if item['config']['artifacts'][0]['role']=='source')
    if damage=='missing-source':items.pop(index)
    else:
        p=items[index]['envelope']['packet'];p['artifacts'][0]['file']['sha256']='0'*64
        p['artifacts'][0]['declared_digest_matches']=False;p['all_selected_declared_digests_match']=False
    result=scope.review_native_scope(envelope,collections=items,**args)
    assert not result['approved_selection_complete_file_bytes_match']
    assert result['approved_selection_comparison_complete']==(damage=='source-mismatch')
    assert bool(result['byte_mismatches'])==(damage=='source-mismatch')


@pytest.mark.parametrize('value',[[],{},None,'all-observed-autoapproved'])
def test_collection_scope_is_explicit_and_malformed_values_reject_cleanly(value):
    config,envelope,raw=approved_source_setup()
    with pytest.raises(ValueError,match='COLLECTION_SCOPE_INVALID'):
        scope.prepare_native_scope(envelope,probe_config=config,approved_raw=raw,approved_sha256=reader.sha(raw),
            batch_total_file_bytes=100,collection_scope=value)


@pytest.mark.parametrize('selection',['sampled_native','approved_selection'])
def test_mapping_requirement_is_preserved_for_observed_native_even_if_approval_did_not_require_it(selection):
    config,packet,envelope,approval,raw=setup();approval['artifacts'][1]['require_executable_mapping']=False
    raw=artifacts.canonical(approval)
    args=dict(probe_config=config,approved_raw=raw,approved_sha256=reader.sha(raw),batch_total_file_bytes=100,collection_scope=selection)
    plan=scope.prepare_native_scope(envelope,**args);item=batch_collection(plan['planned_configs'][0])
    item['envelope']['packet']['artifacts'][0].update(executable_segments_after=0,mapped_through_collection=False)
    result=scope.review_native_scope(envelope,collections=[item],**args)
    assert 'native_scope_selected_mapping_not_stable' in result['missing']
    assert not result['approved_selection_comparison_complete'] and not result['sampled_scope_comparison_complete']
