"""Read-only R41 input/Python call provenance; never new GPU qualification."""
import json
import os
from pathlib import Path
import pytest
from guard.models import sha256_hex
from guard_sglang.native_a.sglang_reuse_a_input_consumer import _selected_python_forward_bindings,_eager_load_candidates
from guard_sglang.native_a.sglang_reuse_a_cohort_budget import _source_reference

PINS={'baseline:REQ-08': 'f24d9093f91f76bdf798d03f97450de535ec88dec22b31262a2bcc3defb01c05', 'baseline:SUP-08': 'c7fcabd5e8a31e9f75901e1c3656acf1ed103ced76c98954a8da37121089619e', 'candidate:REQ-08': 'feadf742a02571dc21986b1ab69e92072ee8dc5c179d6097e14efd4c4bb2d9c8', 'candidate:SUP-08': 'b345e582f1ddedceac8af7f30a3b3cb73c4aa5a30e294fc24faaa231cbfb4d24'}

@pytest.mark.parametrize('side,version',[('baseline','0.5.22'),('candidate','0.5.23')])
@pytest.mark.parametrize('check',['REQ-08','SUP-08'])
def test_archived_input_to_python_correspondence_stays_metadata_only(side,version,check):
    root=Path(os.environ['BYUL_A_R41_INPUT_ROOT']);path=root/side/'restored-evidence'/check/'input-fields-candidate.json'
    raw=path.read_bytes();assert sha256_hex(raw)==PINS[side+':'+check]
    original=json.loads(raw);calls=[]
    for record in original['native']['projection']['recordings']:
        summary=record['summary']
        if summary.get('recording_closed') is not True or summary.get('physical_process_binding_verified') is not True:continue
        calls.extend({**row,'candidate_process_context':summary['context'],
            'source_reference':_source_reference(record,call_seq=row.get('call_seq'),return_seq=row.get('return_seq'))}
            for row in summary['calls'] if row.get('source_pair_verified') is True)
    candidates=[]
    for row in calls:
        if row['point']!='ModelRunner.forward' or row['phase']!='RETURN':continue
        result=_selected_python_forward_bindings(row,_eager_load_candidates(row,calls))
        assert result['device_execution_verified'] is result['token_values_equal_verified'] is False
        candidates.extend(result['candidates'])
    assert len(candidates)==4
    # EagerRunner returns a static batch; outer runner before/after identity
    # changes. Preserve that actual mismatch and use only the exact eager
    # RETURN -> Python argument object correspondence observed in this cycle.
    assert all(c['same_input_object_at_runner_boundaries'] is False
        and c['same_forward_batch_at_runner_boundaries'] is False
        and c['unique_eager_return_arguments_observed'] is True for c in candidates)
    assert all(c['approved_revision_binding_verified'] is c['device_execution_verified']
        is c['token_values_equal_verified'] is False for c in candidates)
    assert original['whole_check_complete'] is False
    assert sha256_hex(path.read_bytes())==PINS[side+':'+check]
