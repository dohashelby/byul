"""Existing exact own wrapper/export -> inventory byte-reference consumer."""
from copy import deepcopy
import types
import pytest
from guard_sglang.native_b import worker_module_inventory as host,worker_module_inventory_observation as raw
from test_native_b_worker_dependency_join import example
from test_native_b_worker_module_inventory import envelope


def inputs(tmp_path,monkeypatch,version='0.5.23'):
    primary,kwargs=example(tmp_path,monkeypatch,version);runtime=kwargs['config']
    config=host.prepare_worker_module_inventory(runtime)
    process=types.SimpleNamespace(inspect_process=lambda pid:{'context':deepcopy(config['expected_context'])})
    monkeypatch.setattr(raw,'_mount_namespace',lambda:config['expected_mount_namespace'])
    module=types.ModuleType('EXAMPLE.loaded_native');module.__file__='/EXAMPLE/approved/native.so'
    packet=raw.observe(config,process_module=process,module_table={'EXAMPLE.loaded_native':module})
    # Explicit clock calibration only; neither kernel nor engine device data.
    packet['started_ns']=max(packet['started_ns'],kwargs['envelope']['packet']['finished_ns']+1)
    packet['finished_ns']=max(packet['finished_ns'],packet['started_ns']+1)
    exported={'schema':'guard-sglang-worker-module-inventory-export/1','primary_export_sha256':raw.sha(primary),'packet':packet}
    return exported,{'primary_export_raw':primary,'primary_kwargs':kwargs,'envelope':envelope(config,packet),
        'config':config,'dependency_configs':[runtime],'total_file_bytes':runtime['artifact_config']['total_file_bytes']}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_primary_export_and_original_source_return_link_inventory_without_approval(tmp_path,monkeypatch,version):
    value,args=inputs(tmp_path,monkeypatch,version);original=raw.canonical(value)+b'\n'
    result=host.correlate_worker_module_inventory(original,export_sha256=raw.sha(original),**args)
    assert result['same_source_primary_export_and_worker_inventory_observed']
    assert result['coverage']['all_observed_file_modules_in_configured_scope']
    assert not result['same_operation_inferred_from_PID_or_path'] and not result['all_active_dependencies_approved']


@pytest.mark.parametrize('damage',['hash','clock','source','packet','config','declared-effect'])
def test_same_PID_or_source_filename_cannot_fill_missing_original_relation(tmp_path,monkeypatch,damage):
    value,args=inputs(tmp_path,monkeypatch)
    if damage=='hash':value['primary_export_sha256']='0'*64
    elif damage=='clock':value['packet'].update(started_ns=0,finished_ns=1)
    elif damage=='source':args['primary_kwargs']['capture']['projection']['recordings'][0]['summary']['physical_process_binding_verified']=False
    elif damage=='packet':value['packet']['approval_origin_authenticated']=True
    elif damage=='config':args['dependency_configs'][0]=deepcopy(args['dependency_configs'][0]);args['dependency_configs'][0]['artifact_config']['attempt_sha256']='0'*64
    else:value['whole_check_verified']=True
    original=raw.canonical(value)+b'\n'
    if damage in ('clock','source'):
        result=host.correlate_worker_module_inventory(original,export_sha256=raw.sha(original),**args)
        assert not result['same_source_primary_export_and_worker_inventory_observed']
        assert result['coverage']['inventory'] and not result['whole_check_verified']
    else:
        with pytest.raises(ValueError):host.correlate_worker_module_inventory(original,export_sha256=raw.sha(original),**args)
