"""Preserved bounded R48 constructor metadata, never full reader/GPU proof."""
import json
import os
from pathlib import Path

import pytest

from guard_sglang.native_a.sglang_reuse_a_model_consumer import sglang_reuse_a_analyze_model_descriptor_artifacts as analyze
from guard.models import sha256_hex

PINS = {
 'baseline': ('ef97e8f7b4bfeb2f6cd4126f76976522ee16f59a43884cb975aed589ed0011e4',
              'ea7c4491adc831f0124fd41a13c3f0b41035585fd9d00d8952757ff5993344b6',
              '3f64c74418d59031a680acf88a4b2140b6ffa1ccbc60726ccc0800956f214962'),
 'candidate': ('a3848fb6592d71fc6f71d359667f2308feb3c87072b04bdbdf3917257e8dea9e',
               '49132014c39ede11246bf0dc70e65ba65effb5dbb3d0af5f27ae2c06f36cc9d2',
               'f8aeb9a52dd8504864ee7afff2100b27f94c590eced3d723e8e87a5727d5f8be'),
}


@pytest.mark.parametrize('side,version', [('baseline','0.5.22'),('candidate','0.5.23')])
@pytest.mark.parametrize('reader_provided', [False, True])
def test_archived_bounded_constructor_pairs_preserve_full_inventory_failure_and_missing_inputs(side,version,reader_provided):
    root=Path(os.environ['BYUL_A_R48_INPUT_ROOT'])/side/'restored-evidence'
    paths=('REQ-05/model-selection-candidate.json','SUP-05/supply_input_snapshot.json','SUP-12/candidate_supply_metadata.json')
    raw=[(root/p).read_bytes() for p in paths]
    assert tuple(sha256_hex(x) for x in raw)==PINS[side]
    model,supply,reader=raw
    result=analyze(model,supply,reader if reader_provided else None,version=version,
        model_sha256=PINS[side][0],supply_sha256=PINS[side][1],
        reader_sha256=PINS[side][2] if reader_provided else None,
        supply_sensor_sha256='c6eee38315bd880b880242465bb854b548116f77d14b9d0ce9a987bc76578c72',
        source_manifest_sha256='b94c5337a74ed83b68a23770081ad3d24ca217aea32050893bc4cbb27cccc351',cycle_id='R48')
    full=result['model_descriptor_correspondence']
    assert result['cross_collector_model_correspondence']['metadata_match_count']==2
    assert full['engine_open_association_verified'] is full['actual_tensor_consumption_verified'] is False
    assert full['approved_revision_verified'] is full['device_consumption_verified'] is full['whole_check_complete'] is False
    assert full['descriptor_matches'] is None
    if not reader_provided:
        assert full.get('partial_reader_constructor_metadata') is None
        assert full['reader_candidates'] is None
        assert 'reader_capture_unprovided' in full['gaps']
        return
    assert full['reader_candidate_count']==0 and full['reader_candidates']==[]
    assert 'supply_reader_native_monitor_bound_reached' in full['reader_integrity_gaps']
    assert 'same_process_load_reader_metadata_unobserved' in full['gaps']
    part=full['partial_reader_constructor_metadata']
    assert part['candidate_count']==4  # Two recorded constructors x two model requests, not four readers.
    assert len({(x['reader_source_reference']['call_seq'],x['reader_source_reference']['return_seq'])
                for x in part['candidates']})==2
    assert part['original_inventory_integrity_gaps']==full['reader_integrity_gaps']
    assert part['original_process_coverage_gaps']==full['reader_coverage_gaps']
    assert part['complete_inventory_preserved_as_unqualified'] is True
    assert part['reader_call_coverage_complete'] is part['device_consumption_verified'] is part['whole_check_complete'] is False
    assert all(x['known_record_gaps']==['supply_reader_native_monitor_bound_reached']
        and x['observed_prefix_only'] is True and x['reader_call_coverage_complete'] is False
        and x['reader_parent_causality_verified'] is False for x in part['candidates'])
    # No original or old rule input was rewritten by this pure receiver.
    assert tuple(sha256_hex((root/p).read_bytes()) for p in paths)==PINS[side]
    from guard_sglang.native_a.sglang_reuse_a_model_consumer import sglang_reuse_a_analyze_model_supply_artifacts
    prior_receiver=sglang_reuse_a_analyze_model_supply_artifacts(model,supply,version=version,
        model_sha256=PINS[side][0],supply_sha256=PINS[side][1],
        supply_sensor_sha256='c6eee38315bd880b880242465bb854b548116f77d14b9d0ce9a987bc76578c72',
        source_manifest_sha256='b94c5337a74ed83b68a23770081ad3d24ca217aea32050893bc4cbb27cccc351',cycle_id='R48')
    assert result['observations']==prior_receiver['observations']
