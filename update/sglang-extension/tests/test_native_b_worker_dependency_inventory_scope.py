"""Selected declarations vs observed module universe, same original bytes."""
from copy import deepcopy
import types
import pytest
from guard_sglang.native_b import worker_dependency_batch as host
from guard_sglang.native_b import worker_module_inventory as inventory,worker_module_inventory_observation as raw
from test_native_b_worker_dependency_batch import joined_world
from test_native_b_worker_dependency_record_batch import records
from test_native_b_worker_module_inventory import envelope


def example(tmp_path,monkeypatch,version='0.5.23'):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch,version)
    config=inventory.prepare_worker_module_inventory(configs[0])
    process=types.SimpleNamespace(inspect_process=lambda pid:{'context':deepcopy(config['expected_context'])})
    monkeypatch.setattr(raw,'_mount_namespace',lambda:config['expected_mount_namespace'])
    modules={}
    for c in configs:
        for binding in c['module_bindings']:
            module=types.ModuleType(binding['module']);module.__file__='/EXAMPLE/approved/native.so';modules[binding['module']]=module
    packet=raw.observe(config,process_module=process,module_table=modules)
    packet['started_ns']=max(packet['started_ns'],collections[0]['envelope']['packet']['finished_ns']+1)
    packet['finished_ns']=max(packet['finished_ns'],packet['started_ns']+1)
    value={'schema':'guard-sglang-worker-module-inventory-export/1','primary_export_sha256':raw.sha(collections[0]['export_raw']),'packet':packet}
    encoded=raw.canonical(value)+b'\n'
    bundle={'export_raw':encoded,'export_sha256':raw.sha(encoded),'envelope':envelope(config,packet),'config':config}
    return configs,collections,kwargs,bundle


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_observed_file_module_scope_and_records_use_one_source_primary_without_whole_approval(tmp_path,monkeypatch,version):
    configs,collections,kwargs,bundle=example(tmp_path,monkeypatch,version)
    result=host.review_record_dependency_batch(records(version),configs,collections,module_inventory_bundle=bundle,**kwargs)
    assert result['all_configured_worker_module_files_match_pinned_records']
    assert result['all_observed_worker_file_modules_selected_and_match_records']
    assert result['batch']['distinct_matched_worker_load_returns']==1
    assert not result['worker_module_inventory']['source_association_missing']
    assert not result['entire_active_dependency_inventory_verified'] and not result['actual_deployment_or_import_policy_enforced']


@pytest.mark.parametrize('damage',['primary-missing','primary-ambiguous','unselected','path','transport','different-primary','extra-field'])
def test_unselected_or_unassociated_inventory_cannot_complete_selected_record_facts(tmp_path,monkeypatch,damage):
    configs,collections,kwargs,bundle=example(tmp_path,monkeypatch)
    if damage=='primary-missing':collections.pop(0)
    elif damage=='primary-ambiguous':
        other=deepcopy(collections[0]);other['envelope']['binding_after_sha256']='0'*64;collections.append(other)
    elif damage in ('unselected','path'):
        p=bundle['envelope']['packet']
        for phase in ('snapshot_before','snapshot_after'):
            if damage=='path':p[phase]['rows'][0]['path_sha256']='0'*64
            else:
                p[phase]['rows'].append({'module':'EXAMPLE.unselected','path_sha256':'1'*64,'origin_kind':'file','plain_module_object':True})
                p[phase]['rows'].sort(key=lambda x:x['module']);p[phase]['total']+=1
        value={'schema':'guard-sglang-worker-module-inventory-export/1','primary_export_sha256':raw.sha(collections[0]['export_raw']),'packet':p}
        bundle['export_raw']=raw.canonical(value)+b'\n';bundle['export_sha256']=raw.sha(bundle['export_raw'])
    elif damage=='transport':bundle['envelope']['transport_report']['cleanup_errors']=['OWNED_UNCONFIRMED']
    elif damage=='different-primary':
        value=__import__('json').loads(bundle['export_raw']);value['primary_export_sha256']='0'*64
        bundle['export_raw']=raw.canonical(value)+b'\n';bundle['export_sha256']=raw.sha(bundle['export_raw'])
    else:bundle['whole_check_verified']=True
    if damage in ('different-primary','extra-field'):
        with pytest.raises(ValueError):host.review_record_dependency_batch(records('0.5.23'),configs,collections,module_inventory_bundle=bundle,**kwargs)
        return
    result=host.review_record_dependency_batch(records('0.5.23'),configs,collections,module_inventory_bundle=bundle,**kwargs)
    assert not result['all_observed_worker_file_modules_selected_and_match_records']
    assert result['groups'][1]['record_correspondence']['selected_module_files_match_records']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('difference',['selected-unobserved','unresolved'])
def test_scope_relation_preserves_selected_superset_but_blocks_unresolved_inventory(tmp_path,monkeypatch,version,difference):
    configs,collections,kwargs,bundle=example(tmp_path,monkeypatch,version)
    packet=bundle['envelope']['packet']
    for phase in ('snapshot_before','snapshot_after'):
        snapshot=packet[phase]
        if difference=='selected-unobserved':
            snapshot['rows']=[r for r in snapshot['rows'] if r['module']!='EXAMPLE.second_native'];snapshot['total']-=1
        else:
            snapshot['rows'].append({'module':'EXAMPLE.unresolved','path_sha256':None,'origin_kind':'unresolved','plain_module_object':False})
            snapshot['rows'].sort(key=lambda r:r['module']);snapshot['total']+=1
    value={'schema':'guard-sglang-worker-module-inventory-export/1',
        'primary_export_sha256':raw.sha(collections[0]['export_raw']),'packet':packet}
    bundle['export_raw']=raw.canonical(value)+b'\n';bundle['export_sha256']=raw.sha(bundle['export_raw'])
    result=host.review_record_dependency_batch(records(version),configs,collections,module_inventory_bundle=bundle,**kwargs)
    # Extra permitted/previously read modules need not all remain loaded.
    # Unclassified current entries cannot be silently excluded as non-file.
    assert result['all_configured_worker_module_files_match_pinned_records']
    assert result['all_observed_worker_file_modules_selected_and_match_records']==(difference=='selected-unobserved')
    coverage=result['worker_module_inventory']['coverage']
    assert coverage['all_observed_file_modules_in_configured_scope']
    assert not coverage['configured_file_module_scope_matches_inventory']
    assert coverage['observed_file_module_scope_resolved_and_selected']==(difference=='selected-unobserved')
    if difference=='selected-unobserved':
        assert [r['module'] for r in coverage['configured_file_modules_unobserved']]==['EXAMPLE.second_native']
    else:assert [r['module'] for r in coverage['inventory']['unresolved_modules']]==['EXAMPLE.unresolved']
    assert not result['whole_check_verified']
