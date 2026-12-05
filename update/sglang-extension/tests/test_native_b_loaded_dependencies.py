"""Current-module producer doubles + original artifact gates, no engine run."""
from copy import deepcopy
import os
import stat
import sys
import time
import types
import pytest
from guard_sglang.native_b import loaded_dependencies as host, loaded_dependencies_observation as raw
from test_native_b_artifacts import world
from test_native_b_record_set import package


def frame(version='0.5.23'):
    c,_,artifact,_=world(version)
    cfg=host.prepare_loaded_dependencies(c,[{'module':'EXAMPLE.loaded_native','artifact_index':0}])
    identity=deepcopy(artifact['artifacts'][0]['file']['identity'])
    point={'module':'EXAMPLE.loaded_native','artifact_index':0,
        'selected_path_sha256':raw.sha(b'/EXAMPLE/approved/native.so'),'module_present':True,
        'selected_path_matches':True,'file_identity':identity,'gap':None}
    artifact.update(started_ns=30,finished_ns=40)
    packet={'schema':raw.SCHEMA,'input_sha256':raw.sha(raw.canonical(cfg)),'started_ns':10,'finished_ns':60,
        'before_finished_ns':20,'after_started_ns':50,'module_table_scope':'EXAMPLE_explicit_module_table',
        'context_before':deepcopy(c['expected_context']),'context_after':deepcopy(c['expected_context']),
        'modules':[{'before':point,'after':deepcopy(point),'same_module_object':True,'same_file_identity':True}],
        'artifact_packet':artifact,'gaps':[],'actual_module_body_execution_verified':False,
        'original_import_open_inode_verified':False,'active_dependency_scope_authorized':False,'whole_scope_complete':False}
    env={'sources_before_sha256':{'observer':host.SOURCE_SHA256,**raw.PINS},
        'sources_after_sha256':{'observer':host.SOURCE_SHA256,**raw.PINS},'config_sha256':packet['input_sha256'],
        'binding_before_sha256':c['binding_sha256'],'binding_after_sha256':c['binding_sha256'],
        'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return cfg,env


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_module_byte_and_map_correspondence_is_not_import_or_deployment_approval(version):
    cfg,env=frame(version);result=host.project_loaded_dependencies(env,config=cfg)
    assert result['all_selected_modules_correspond'] and result['all_selected_module_bytes_match_declarations']
    assert result['facts'][0]['file_observation']['mapped_through_collection']
    assert result['nested_artifact_read_is_one_collection']
    assert not result['all_active_dependencies_approved'] and not result['whole_check_verified']
    assert not result['facts'][0]['module_body_execution_verified']


def test_actual_complete_digest_deviation_is_kept_separate_from_identity_and_missing_evidence():
    cfg,env=frame();a=env['packet']['artifact_packet'];a['artifacts'][0]['file']['sha256']='0'*64
    a['artifacts'][0]['declared_digest_matches']=False;a['all_selected_declared_digests_match']=False
    result=host.project_loaded_dependencies(env,config=cfg)
    assert result['all_selected_modules_correspond'] and not result['all_selected_module_bytes_match_declarations']
    assert not result['collection_gaps'] and not result['actual_policy_enforcement_verified']


@pytest.mark.parametrize('damage',['source','module-wire','identity-wire','counterfeit-effect','clock','nested-source-bytes'])
def test_unverified_sources_clock_or_invented_effect_is_cleanly_rejected(damage):
    cfg,env=frame()
    if damage=='source':env['sources_after_sha256']={}
    if damage=='module-wire':env['packet']['modules'][0]['before']['module']=[]
    if damage=='identity-wire':env['packet']['modules'][0]['before']['file_identity']=[1]
    if damage=='counterfeit-effect':env['packet']['actual_module_body_execution_verified']=True
    if damage=='clock':env['packet']['before_finished_ns']=31
    if damage=='nested-source-bytes':cfg['sources']['process']='AAAA'
    with pytest.raises(ValueError,match='UNVERIFIED'):host.project_loaded_dependencies(env,config=cfg)


@pytest.mark.parametrize('damage',['binding','cleanup','object-replaced','path-changed','different-worker'])
def test_missing_or_unbound_collection_retains_original_file_fact_without_qualifying(damage):
    cfg,env=frame();row=env['packet']['modules'][0]
    if damage=='binding':env['binding_after_sha256']='0'*64
    if damage=='cleanup':env['transport_report']['cleanup_errors']=['EXAMPLE-original-export-not-confirmed']
    if damage=='object-replaced':row['same_module_object']=False
    if damage=='path-changed':row['after'].update(selected_path_matches=False,file_identity=None,gap='selected_dependency_current_path_mismatch');row['same_file_identity']=False
    if damage=='different-worker':env['packet']['context_after']={**env['packet']['context_after'],'start_ticks':2}
    result=host.project_loaded_dependencies(env,config=cfg)
    assert not result['all_selected_modules_correspond'] and result['collection_gaps']
    assert result['facts'][0]['file_observation'] and not result['whole_check_verified']


def test_absent_unrelated_selected_module_does_not_discard_separately_verified_module_fact():
    cfg,env=frame();cfg['module_bindings'].insert(0,{'module':'EXAMPLE.absent','artifact_index':0})
    old=deepcopy(env['packet']['modules'][0]);absent=deepcopy(old)
    for k in ('before','after'):absent[k].update(module='EXAMPLE.absent',module_present=False,selected_path_matches=False,file_identity=None,gap='selected_dependency_module_absent_or_foreign')
    absent.update(same_module_object=False,same_file_identity=False);env['packet']['modules']=[absent,old]
    env['config_sha256']=raw.sha(raw.canonical(cfg));env['packet']['input_sha256']=env['config_sha256']
    result=host.project_loaded_dependencies(env,config=cfg)
    assert not result['all_selected_modules_correspond']
    assert not result['facts'][0]['current_module_and_read_file_correspond']
    assert result['facts'][1]['current_module_and_read_file_correspond']


@pytest.mark.parametrize('foreign',[False,True])
def test_actual_producer_brackets_delegated_reader_and_never_imports_or_invokes_module(monkeypatch,foreign):
    cfg,env=frame();c=cfg['artifact_config'];c['expected_context']['pid']=os.getpid()
    table={};module=types.ModuleType('EXAMPLE.loaded_native');module.__file__='/EXAMPLE/approved/native.so'
    class Foreign:
        def __getattribute__(self,name):raise AssertionError('must not invoke foreign module properties')
    table['EXAMPLE.loaded_native']=Foreign() if foreign else module
    observed=[];a=deepcopy(env['packet']['artifact_packet']);a.update(actor_before=c['expected_context'],actor_after=c['expected_context'])
    def collect(config,**kwargs):
        observed.append('one delegated original reader');a.update(started_ns=time.monotonic_ns(),finished_ns=time.monotonic_ns());return a
    reader=types.SimpleNamespace(collect_artifacts=collect)
    process=types.SimpleNamespace(inspect_process=lambda pid:{'context':deepcopy(c['expected_context'])})
    monkeypatch.setattr(raw,'dependencies',lambda config:(reader,process,{'installation':b'EXAMPLE','process':b'EXAMPLE'}))
    ident=env['packet']['modules'][0]['before']['file_identity']
    monkeypatch.setattr(raw.os,'stat',lambda *args,**kwargs:types.SimpleNamespace(**dict(zip(
        ('st_dev','st_ino','st_mode','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns','st_nlink'),ident))))
    packet=raw.observe(cfg,module_table=table)
    assert observed==['one delegated original reader']
    assert table['EXAMPLE.loaded_native'] is (module if not foreign else table['EXAMPLE.loaded_native'])
    assert packet['before_finished_ns']<=a['started_ns']<=a['finished_ns']<=packet['after_started_ns']
    # Restore host's exact-source dependency validator before consuming output.
    monkeypatch.undo();env['packet']=packet;env['config_sha256']=raw.sha(raw.canonical(cfg))
    result=host.project_loaded_dependencies(env,config=cfg)
    assert result['all_selected_modules_correspond'] is (not foreign)
    assert not result['whole_check_verified']


def test_real_source_recipe_only_prepares_pinned_stdlib_code_without_importing_engine():
    cfg,env=frame();before=set(sys.modules);recipe=host.loaded_dependencies_contract(cfg)
    assert recipe['inside_current_worker_required'] and recipe['source_sha256']==raw.sha(recipe['source'])
    assert not any(n.startswith(('sglang','torch','transformers')) for n in set(sys.modules)-before)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('size',[5,6])
def test_actual_module_read_compares_independent_record_bytes_and_size_separately(version,size):
    cfg,env=frame(version);c=cfg['artifact_config'];c['roots']['selected']+='/lib'
    for value in ('before','after'):
        env['packet']['modules'][0][value]['selected_path_sha256']=raw.sha(b'/EXAMPLE/approved/lib/native.so')
    env['config_sha256']=raw.sha(raw.canonical(cfg));env['packet']['input_sha256']=env['config_sha256']
    records=[package(version,size=size)]
    result=host.correlate_record_loaded_dependencies(records,envelope=env,config=cfg)
    assert result['selected_module_files_match_records'] is (size==5)
    assert result['comparisons'][0]['complete_byte_digest_matches']
    assert result['comparisons'][0]['declared_size_matches'] is (size==5)
    assert len(result['byte_or_size_deviations'])==(size!=5)
    assert not result['record_origin_authenticated'] and not result['whole_check_verified']


def test_unrelated_record_scope_is_missing_approval_not_a_file_read_failure():
    cfg,env=frame();result=host.correlate_record_loaded_dependencies([package()],envelope=env,config=cfg)
    assert result['original_review']['all_selected_modules_correspond']
    assert 'actual_selected_module_file_outside_pinned_record_selection' in result['missing']
    assert not result['byte_or_size_deviations'] and not result['selected_module_files_match_records']


def test_early_actual_producer_context_failure_is_consumed_as_gap_not_empty_success(monkeypatch):
    cfg,env=frame();c=cfg['artifact_config']
    reader=types.SimpleNamespace(collect_artifacts=lambda *args,**kwargs:pytest.fail('not the selected worker'))
    process=types.SimpleNamespace(inspect_process=lambda pid:{'context':{**c['expected_context'],'start_ticks':99}})
    monkeypatch.setattr(raw,'dependencies',lambda config:(reader,process,{}))
    packet=raw.observe(cfg,module_table={});monkeypatch.undo();env['packet']=packet
    result=host.project_loaded_dependencies(env,config=cfg)
    assert not result['all_selected_modules_correspond'] and not result['facts']
    assert 'selected_dependency_current_worker_unverified' in result['collection_gaps']
    assert 'selected_dependency_actual_file_collection_unobserved' in result['collection_gaps']
