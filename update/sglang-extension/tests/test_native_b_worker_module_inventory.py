"""Own metadata/calibration modules; no native engine or approval guarantee."""
from copy import deepcopy
from pathlib import Path
import importlib.machinery
import os
import types
import pytest
from guard_sglang.native_b import worker_module_inventory as host,worker_module_inventory_observation as raw
from guard_sglang.native_b import process_observation,supply
from test_native_b_loaded_dependencies import frame


def world(monkeypatch,version='0.5.23'):
    runtime,_=frame(version);config=host.prepare_worker_module_inventory(runtime)
    process=types.SimpleNamespace(inspect_process=lambda pid:{'context':deepcopy(config['expected_context'])})
    monkeypatch.setattr(raw,'_mount_namespace',lambda:config['expected_mount_namespace'])
    module=types.ModuleType('EXAMPLE.loaded_native');module.__file__='/EXAMPLE/approved/native.so'
    builtin=types.ModuleType('EXAMPLE.builtin');builtin.__spec__=importlib.machinery.ModuleSpec('EXAMPLE.builtin',None,origin='built-in')
    return runtime,config,process,{'EXAMPLE.loaded_native':module,'EXAMPLE.builtin':builtin}


def envelope(config,packet):
    return {'source_before_sha256':host.SOURCE_SHA256,'source_after_sha256':host.SOURCE_SHA256,
        'process_before_sha256':raw.PROCESS_SHA256,'process_after_sha256':raw.PROCESS_SHA256,
        'input_sha256':raw.sha(raw.canonical(config)),'binding_before_sha256':config['binding_sha256'],
        'binding_after_sha256':config['binding_sha256'],'packet':packet,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_default_producer_or_explicit_calibration_reaches_consumer_without_source_approval(monkeypatch,version):
    runtime,config,process,table=world(monkeypatch,version)
    packet=raw.observe(config,process_module=process,module_table=table)
    result=host.project_worker_module_inventory(envelope(config,packet),config=config)
    assert result['collection_usable'] and len(result['file_modules'])==1
    assert len(result['declared_builtin_frozen_modules'])==1 and not result['all_active_dependencies_approved']
    assert not result['actual_file_identity_or_import_verified'] and not result['whole_check_verified']
    assert '/EXAMPLE/approved' not in raw.canonical(packet).decode()
    coverage=host.review_worker_module_coverage(envelope(config,packet),config=config,dependency_configs=[runtime],total_file_bytes=100)
    assert coverage['all_observed_file_modules_in_configured_scope'] and coverage['builtin_frozen_declarations_not_automatically_approved']


def test_unknown_and_malformed_entries_are_counted_without_getattr_repr_or_false_complete():
    class Foreign:
        def __getattribute__(self,name):raise AssertionError('no inspection')
        def __repr__(self):raise AssertionError('no repr')
    value,_=raw.snapshot({'EXAMPLE.foreign':Foreign(),'bad/name':Foreign()})
    assert value['total']==2 and value['omitted']==value['malformed_names']==1
    assert value['rows'][0]['origin_kind']=='unresolved' and not value['rows'][0]['plain_module_object']


def test_inventory_bound_does_not_slice_into_an_apparently_complete_list():
    table={'EXAMPLE.m'+str(i):None for i in range(raw.MAX_MODULES+1)}
    result,objects=raw.snapshot(table)
    assert not result['rows'] and not objects and result['omitted']==result['total']==raw.MAX_MODULES+1


@pytest.mark.parametrize('damage',['actor','omitted','source','counts','effect','context-shape','mapping','transport'])
def test_malformed_metadata_is_rejected_or_retained_as_explicit_unusable(monkeypatch,damage):
    _,config,process,table=world(monkeypatch)
    packet=raw.observe(config,process_module=process,module_table=table);wire=envelope(config,packet)
    if damage=='actor':packet['context_after']['start_ticks']+=1
    elif damage=='omitted':packet['module_mapping_stable']=False;packet['gaps']=['module_inventory_details_omitted']
    elif damage=='source':wire['source_after_sha256']='0'*64
    elif damage=='counts':packet['snapshot_before']['total']+=1
    elif damage=='effect':packet['approval_origin_authenticated']=True
    elif damage=='context-shape':packet['context_before']={}
    elif damage=='mapping':packet['snapshot_after']['rows'][0]['path_sha256']='0'*64
    else:wire['transport_report']['cleanup_errors']=['OWNED_UNCONFIRMED']
    if damage in ('actor','omitted','transport'):
        assert not host.project_worker_module_inventory(wire,config=config)['collection_usable']
    else:
        with pytest.raises(ValueError):host.project_worker_module_inventory(wire,config=config)


def test_unselected_actual_module_and_path_mismatch_remain_missing_not_approved(monkeypatch):
    runtime,config,process,table=world(monkeypatch)
    table['EXAMPLE.extra']=types.ModuleType('EXAMPLE.extra');table['EXAMPLE.extra'].__file__='/EXAMPLE/not-approved.so'
    table['EXAMPLE.loaded_native'].__file__='/EXAMPLE/different-generation.so'
    packet=raw.observe(config,process_module=process,module_table=table)
    result=host.review_worker_module_coverage(envelope(config,packet),config=config,dependency_configs=[runtime],total_file_bytes=100)
    assert len(result['unselected_file_modules'])==1 and len(result['selected_path_mismatches'])==1
    assert not result['all_observed_file_modules_in_configured_scope']


@pytest.mark.parametrize('kind',['success','inventory-failure','primary-failure','late-process-callback','late-observe'])
def test_sink_preserves_primary_identity_and_runs_only_one_inventory(monkeypatch,kind):
    _,config,_,_=world(monkeypatch);records=[];primary=[];sentinel=object();failure=RuntimeError('OWN-native')
    base=types.ModuleType('_EXAMPLE_code_helper');exec(compile(supply.lifecycle_base(),'own-helper','exec'),vars(base))
    original_observe=raw.observe
    def observing(config,*,process_module):return {'owned_count_only':True}
    monkeypatch.setattr(raw,'observe',observing)
    def on_primary(value):
        primary.append(value)
        if kind=='primary-failure':raise failure
        return sentinel
    def on_inventory(value):
        if kind=='inventory-failure':raise SystemExit('OWN-private')
        records.append(value)
    # The target bootstrap compiles exact raw source in a private module. Do
    # the same, rather than substituting a host-imported cached code object.
    source=Path(process_observation.__file__).read_bytes()
    process=types.ModuleType('_owned_private_process');process.__file__=str(process_observation.__file__)
    exec(compile(source,process.__file__,'exec',dont_inherit=True,optimize=0),vars(process))
    sink=raw.create_inventory_sink(config,process_module=process,process_source=source,
        code_digest=base.code_digest,on_primary_record=on_primary,on_inventory=on_inventory)
    if kind=='late-process-callback':monkeypatch.setattr(process,'inspect_process',lambda pid:None)
    if kind=='late-observe':monkeypatch.setattr(raw,'observe',original_observe)
    if kind=='primary-failure':
        with pytest.raises(RuntimeError) as caught:sink(b'OWN-primary')
        assert caught.value is failure and not sink.status['attempted']
    else:
        assert sink(b'OWN-primary') is sentinel and sink(b'OWN-repeat') is sentinel
        assert len(primary)==2 and sink.status['attempted']
        assert len(records)==(1 if kind=='success' else 0)
    assert not sink.status['whole_check_verified']


def test_field_mode_never_accepts_an_explicit_fake_module_table(monkeypatch):
    _,config,process,table=world(monkeypatch);config['input_kind']='FIELD'
    with pytest.raises(ValueError,match='EXPLICIT_TABLE_UNVERIFIED'):raw.observe(config,process_module=process,module_table=table)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_unmodified_default_producer_has_no_parent_identity_fallback(version):
    runtime,_=frame(version);config=host.prepare_worker_module_inventory(runtime)
    source=Path(process_observation.__file__).read_bytes();process=types.ModuleType('_owned_actual_process')
    exec(compile(source,'<own-fixed-process>','exec',dont_inherit=True,optimize=0),vars(process))
    try:
        current=process.inspect_process(os.getpid())['context']
    except ValueError:current=None
    if current is not None:
        config['expected_context']=current;config['expected_mount_namespace']=raw._mount_namespace()
    packet=raw.observe(config,process_module=process)
    result=host.project_worker_module_inventory(envelope(config,packet),config=config)
    assert packet['table_scope']=='current_worker_sys_modules' and not result['all_active_dependencies_approved']
    if current is None:
        assert packet['context_before'] is None and not result['collection_usable'] and result['missing']
    else:
        assert packet['context_before']==current and packet['snapshot_before'] is not None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_factory_default_packet_reaches_strict_consumer_preserving_primary_return(version):
    runtime,_=frame(version);config=host.prepare_worker_module_inventory(runtime)
    source=Path(process_observation.__file__).read_bytes();process=types.ModuleType('_owned_factory_process')
    exec(compile(source,'<own-fixed-factory-process>','exec',dont_inherit=True,optimize=0),vars(process))
    try:config['expected_context']=process.inspect_process(os.getpid())['context'];config['expected_mount_namespace']=raw._mount_namespace()
    except ValueError:pass
    base=types.ModuleType('_owned_digest');exec(compile(supply.lifecycle_base(),'own-digest','exec'),vars(base))
    outputs=[];sentinel=object()
    sink=raw.create_inventory_sink(config,process_module=process,process_source=source,code_digest=base.code_digest,
        on_primary_record=lambda original:sentinel,on_inventory=outputs.append)
    assert sink(b'OWN-primary') is sentinel and len(outputs)==1
    exported=__import__('json').loads(outputs[0]);packet=exported['packet']
    assert exported['primary_export_sha256']==raw.sha(b'OWN-primary')
    result=host.project_worker_module_inventory(envelope(config,packet),config=config)
    assert not result['whole_check_verified'] and not result['all_active_dependencies_approved']


@pytest.mark.parametrize('kind',['empty','builtin-only'])
def test_no_observed_file_modules_is_not_full_file_scope_coverage(monkeypatch,kind):
    runtime,config,process,table=world(monkeypatch)
    table={} if kind=='empty' else {k:v for k,v in table.items() if k.endswith('builtin')}
    packet=raw.observe(config,process_module=process,module_table=table)
    result=host.review_worker_module_coverage(envelope(config,packet),config=config,dependency_configs=[runtime],total_file_bytes=100)
    assert result['inventory']['collection_usable'] and not result['all_observed_file_modules_in_configured_scope']
