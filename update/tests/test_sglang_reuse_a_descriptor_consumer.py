"""Preserved R46 request/reader metadata plus normal owned descriptor fixtures."""
import json
import os
from pathlib import Path
import types

import pytest

from guard.adapters.sglang_model_selection_control import (
    sglang_reuse_a_analyze_model_descriptor_artifacts as analyze,
    _model_descriptor_matches,
)
from guard.models import sha256_hex

SOURCE='c904749daafe43021083735c8b7c057cc134ddd04d23d0ac74462cab5c3e8afa'
COLLECTOR='d767921a713ec14afb05c7a813f9adaa8993cabf1dcb39716450b94ab9e99664'


def actual_inputs(side):
    configured=os.environ.get('BYUL_A_R46_INPUT_ROOT')
    if not configured:pytest.skip('requires exact closed R46 originals; no replacement')
    root=Path(configured)/side/'restored-evidence'
    model=(root/'REQ-05/model-selection-candidate.json').read_bytes()
    supply=(root/'SUP-05/supply_input_snapshot.json').read_bytes()
    reader=(root/'SUP-12/candidate_supply_metadata.json').read_bytes()
    return model,supply,reader


@pytest.mark.parametrize('side,version',[('baseline','0.5.22'),('candidate','0.5.23')])
def test_actual_request_body_and_reader_constructor_metadata_join_without_descriptor_bytes(side,version):
    model,supply,reader=actual_inputs(side)
    result=analyze(model,supply,reader,version=version,model_sha256=sha256_hex(model),
        supply_sha256=sha256_hex(supply),reader_sha256=sha256_hex(reader),
        supply_sensor_sha256='1af1f1a5573ace38049dcddeae8ea6df525e16d9807c1d39d6161d27bcb97e9e',
        source_manifest_sha256=SOURCE,cycle_id='R46')
    existing=result['cross_collector_model_correspondence']
    assert existing['metadata_match_count']==existing['python_load_body_boundary_match_count']==2
    assert all(m['configuration_revision_correspondence']['request_configuration']['after']['model_config_revision']['kind']=='none'
        for m in existing['matches'])
    added=result['model_descriptor_correspondence']
    assert added['reader_candidate_count']==4,added['gaps']
    assert len({m['reader_source_reference']['call_seq'] for m in added['reader_candidates']})==2
    assert all(len(m['same_process_reader_candidates'])==2 for m in existing['matches'])
    assert added['descriptor_matches'] is None and added['descriptor_collected'] is False
    assert 'current_descriptor_digest_witness_unprovided' in added['gaps']
    assert added['reader_coverage_gaps']  # Other process coverage is retained, never excluded.
    assert added['engine_open_association_verified'] is added['actual_tensor_consumption_verified'] is False
    assert added['approved_revision_verified'] is added['device_consumption_verified'] is False
    assert result['whole_check_complete'] is False


@pytest.mark.parametrize('side,version',[('baseline','0.5.22'),('candidate','0.5.23')])
def test_missing_reader_original_remains_uncollected_and_old_observations_are_preserved(side,version):
    from guard.adapters.sglang_model_selection_control import sglang_reuse_a_analyze_model_supply_artifacts
    model,supply,_=actual_inputs(side)
    kwargs=dict(version=version,model_sha256=sha256_hex(model),supply_sha256=sha256_hex(supply),
        supply_sensor_sha256='1af1f1a5573ace38049dcddeae8ea6df525e16d9807c1d39d6161d27bcb97e9e',
        source_manifest_sha256=SOURCE,cycle_id='R46')
    old=sglang_reuse_a_analyze_model_supply_artifacts(model,supply,**kwargs)
    new=analyze(model,supply,**kwargs)
    assert new['observations']==old['observations']
    assert new['model_descriptor_correspondence']['reader_candidates'] is None
    assert new['model_descriptor_correspondence']['descriptor_matches'] is None


@pytest.mark.parametrize('provide_scope',[True,False])
def test_single_main_descriptor_producer_normal_fixture_is_consumed_without_engine_io_claim(tmp_path,provide_scope):
    configured=os.environ.get('BYUL_A_R46_DESCRIPTOR_SOURCE')
    if not configured:pytest.skip('requires exact main descriptor source snapshot')
    raw=Path(configured).read_bytes();assert sha256_hex(raw)==COLLECTOR
    producer=types.ModuleType('_EXAMPLE_main_descriptor')
    producer.__file__=str(tmp_path/'main-descriptor.py')
    exec(compile(raw,producer.__file__,'exec',dont_inherit=True,optimize=0),vars(producer))
    root=tmp_path/'owned-snapshot';root.mkdir()
    files=[]
    for index in range(2):
        name=f'model-{index+1:05d}-of-00002.safetensors';data=f'owned EXAMPLE bytes {index}'.encode()
        (root/name).write_bytes(data)
        files.append({'path':name,'bytes':len(data),'sha256':sha256_hex(data)})
    lock={'schema':'guard-sglang-public-lab-model-lock/1','model_id':'EXAMPLE-owned-model','revision':'1'*40,'files':files}
    lock_sha=sha256_hex(json.dumps(lock,sort_keys=True).encode())
    shards=producer.review(root,lock)  # The sole existing read-only hash/FD implementation.
    descriptor={'schema':'byul-sglang-snapshot-descriptor-witness/1','lock_sha256':lock_sha,
        'model_id':lock['model_id'],'revision':lock['revision'],'snapshot':str(root),'shards':shards,
        'engine_open_association_verified':False,'actual_tensor_consumption_verified':False,'whole_scope_qualified':False}
    descriptor_sha=sha256_hex(json.dumps(descriptor,sort_keys=True).encode())
    capture={'target_sha256':'a'*64,'binding_sha256':'b'*64,
        'environment_ref':{'kind':'ENV','id':'ENV-EXAMPLE','revision':1,'sha256':'c'*64}}
    scope={'schema':'guard-sglang-model-descriptor-source-scope/1','cycle_id':'R46',**capture,
        'source_manifest_sha256':SOURCE,'collector_script_sha256':COLLECTOR,
        'descriptor_sha256':descriptor_sha,'lock_sha256':lock_sha,'filesystem_boot_sha256':'d'*64}
    candidates=[{'process_context':{'boot_sha256':'d'*64},'file_identity':s['identity'],
        'reader_parent_causality_verified':False,'native_request_hmac_sha256':'e'*64} for s in shards]
    matches,gaps=_model_descriptor_matches(candidates,descriptor,lock,scope=scope if provide_scope else None,
        model_capture=capture,descriptor_sha256=descriptor_sha,lock_sha256=lock_sha,
        source_manifest_sha256=SOURCE,expected_collector_sha256=COLLECTOR,cycle_id='R46')
    if not provide_scope:
        assert matches is None and gaps==['descriptor_same_session_source_scope_unprovided_or_unmatched']
    else:
        assert len(matches)==2 and gaps==[]
        for m in matches:
            assert m['inventory_identity_and_lock_digest_metadata_match'] is True
            assert m['engine_open_association_verified'] is m['same_bytes_at_engine_read_verified'] is False
            assert m['actual_tensor_consumption_verified'] is m['device_consumption_verified'] is False
