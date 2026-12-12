"""Approved bounded source selection; all inventory fixtures are EXAMPLE."""
from copy import deepcopy
import os
import pytest
from guard_sglang.native_b import artifacts,artifact_observation as reader
from guard_sglang.native_b import worker_dependency_batch as host,worker_dependency_preflight as preflight
from guard_sglang.native_b import worker_dependency_preflight_observation as raw
from test_native_b_native_scope import setup


def inputs(version='0.5.23',count=1):
    config,packet,envelope,approval,approved=setup(version)
    modules={'schema':'guard-sglang-approved-module-selection/1','version':version,'image_proof_sha256':config['image_proof_sha256'],
        'artifact_selection_sha256':reader.sha(approved),'modules':[{'module':'EXAMPLE.module'+str(i),'root':'selected','relative':'native.so'} for i in range(count)]}
    return {'probe_envelope':envelope,'probe_config':config,'approved_raw':approved,'approved_sha256':reader.sha(approved),
        'modules_raw':artifacts.canonical(modules),'modules_sha256':reader.sha(artifacts.canonical(modules)),
        'batch_total_file_bytes':100,'total_file_bytes':1000}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('count',[1,65])
def test_approved_selection_becomes_original_preflight_templates_without_stale_actor(version,count):
    args=inputs(version,count);before=deepcopy(args)
    result=host.prepare_approved_worker_dependencies(**args)
    assert args==before and result==host.prepare_approved_worker_dependencies(**args)
    assert result['group_count']==(1 if count==1 else 2) and result['module_count']==count
    assert result['reserved_file_bytes']==10*result['group_count']
    assert result['file_plan']['collection_scope']=='approved_selection'
    for template in result['worker_templates']:
        assert 'expected_context' not in template['artifact_policy'] and 'expected_mount_namespace' not in template['artifact_policy']
        assert preflight.worker_dependency_preflight_contract(template)['requires_current_interpreter']
    assert result['planning_actor_identity_discarded'] and result['current_worker_preflight_required']
    assert not result['actual_loaded_modules_verified'] and not result['entire_active_inventory_covered']
    assert not result['approval_origin_authenticated'] and not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_current_preflight_reuses_existing_source_without_importing_selected_modules(version):
    import sys
    args=inputs(version);before=set(sys.modules)
    template=host.prepare_approved_worker_dependencies(**args)['worker_templates'][0]
    packet=raw.prepare(template)
    assert packet['dependency_observer_installed'] is False and packet['whole_check_verified'] is False
    assert not any(n.startswith('EXAMPLE.module') for n in set(sys.modules)-before)
    if os.name=='posix':
        assert not packet['gaps'] and packet['actor_before']['context']['pid']==os.getpid()
        assert packet['runtime_config']['artifact_config']['expected_context']==packet['actor_before']['context']
        assert packet['runtime_config']['artifact_config']['expected_context']!=args['probe_config']['expected_context']
        assert packet['mount_before']==packet['runtime_config']['artifact_config']['expected_mount_namespace']
    else:
        assert packet['gaps'] and packet['runtime_config'] is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_current_group_preparers_feed_original_batch_validator_without_load_or_file_read(version):
    args=inputs(version,count=65)
    plan=host.prepare_approved_worker_dependencies(**args)
    packets=[raw.prepare(t) for t in plan['worker_templates']]
    if os.name=='posix':
        assert all(not p['gaps'] for p in packets)
        current=host.prepare_dependency_batch([p['runtime_config'] for p in packets],total_file_bytes=plan['total_file_bytes'])
        assert current['module_count']==65 and len(current['configs'])==2
        assert all(c['artifact_config']['expected_context']['pid']==os.getpid() for c in current['configs'])
        assert current['same_trigger_required'] and not current['all_dependency_scope_authorized']
    else:
        assert all(p['gaps'] and p['runtime_config'] is None for p in packets)


@pytest.mark.parametrize('damage',['module-hash','artifact-hash','version','image','binding-selection','duplicate','unknown-file',
    'module-shape','path-shape','name','count','file-budget','total-budget','too-many-groups','role','extra'])
def test_missing_mixed_unapproved_or_unbounded_input_is_not_repaired(damage):
    args=inputs();modules=__import__('json').loads(args['modules_raw'])
    if damage=='module-hash':args['modules_sha256']='0'*64
    elif damage=='artifact-hash':args['approved_sha256']='0'*64
    elif damage=='version':modules['version']='0.5.22'
    elif damage=='image':modules['image_proof_sha256']='0'*64
    elif damage=='binding-selection':modules['artifact_selection_sha256']='0'*64
    elif damage=='duplicate':modules['modules']*=2
    elif damage=='unknown-file':modules['modules'][0]['relative']='unapproved.so'
    elif damage=='module-shape':modules['modules'][0]['module']=[]
    elif damage=='path-shape':modules['modules'][0]['relative']={}
    elif damage=='name':modules['modules'][0]['module']='invalid/name'
    elif damage=='count':modules['modules']=[]
    elif damage=='file-budget':args['batch_total_file_bytes']=9
    elif damage=='total-budget':args['total_file_bytes']=9
    elif damage=='too-many-groups':
        args=inputs(count=1025);modules=__import__('json').loads(args['modules_raw'])
    elif damage=='role':
        approval=__import__('json').loads(args['approved_raw']);approval['artifacts'][0].update(role='path_configuration',require_executable_mapping=False)
        args['approved_raw']=artifacts.canonical(approval);args['approved_sha256']=reader.sha(args['approved_raw'])
        modules['artifact_selection_sha256']=args['approved_sha256']
    else:modules['all_loaded_dependencies_approved']=True
    if damage!='module-hash':
        args['modules_raw']=artifacts.canonical(modules);args['modules_sha256']=reader.sha(args['modules_raw'])
    with pytest.raises(ValueError):host.prepare_approved_worker_dependencies(**args)


def test_shared_artifact_budget_is_reserved_once_per_group_but_never_across_readers():
    args=inputs(count=65);args['total_file_bytes']=19
    with pytest.raises(ValueError,match='BYTE_BUDGET_UNVERIFIED'):host.prepare_approved_worker_dependencies(**args)
    args['total_file_bytes']=20
    assert host.prepare_approved_worker_dependencies(**args)['reserved_file_bytes']==20


def test_unapproved_probe_mapping_is_retained_while_independent_selected_inputs_remain_preparable():
    args=inputs();args['probe_envelope']['packet']['unselected_executable_files'][0]['path_sha256']='0'*64
    result=host.prepare_approved_worker_dependencies(**args)
    assert result['worker_templates'] and not result['file_plan']['selection_ready']
    assert result['file_plan']['unresolved'] and not result['whole_check_verified']
