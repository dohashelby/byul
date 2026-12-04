"""Existing receipt joins saved HTTP facts without authenticating its sender."""
from datetime import timedelta
import json
from pathlib import Path
import pytest

from guard.adapters.sglang_audit_auth_stored_originals import review_http_capture_receipt
from guard.executors.stored_response_contract import stamp
from guard.models import canonical_json,load_pack,utcnow
from tests.test_sglang_reuse_c_stored_stage import trial_inputs
from tests.test_sglang_reuse_c_stored_snapshot import executor_for
from tools.sglang_reuse_c_stored_stage import stage


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('incomplete',[False,True])
def test_existing_capture_receipt_is_forwarded_to_actual_product(tmp_path,monkeypatch,version,incomplete):
    env,values,inputs,_=trial_inputs(tmp_path,version,source_assessment=True)
    if incomplete:inputs.update(capture_incomplete=True,post_cleanup=None,post_cleanup_source=None)
    staged=stage(inputs,output_dir=tmp_path/'stage')
    capture=json.loads(Path(inputs['capture']['path']).read_bytes())
    assert staged['HTTP_capture_receipt_original_sha256']==capture['receipt']['sha256']
    cfg=json.loads(Path(staged['executor_settings']['path']).read_bytes())
    executor,calls=executor_for(cfg,values,monkeypatch)
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    draft=executor.run(check,env,values,None,tmp_path/'product')
    receipt=draft.observations['stored_effects'].value[0]['HTTP_capture_receipt']
    assert receipt['receipt_original_sha256']==capture['receipt']['sha256']
    assert receipt['same_session_target_scope_and_original_references']
    assert receipt['reported_saved_at_relative_to_GET']=='at_or_after_GET'
    assert receipt['clock_reference_error_seconds'] is None
    assert all(receipt[k] is False for k in ('source_authenticated','independent_arrival_verified',
        'HTTP_principal_authenticated','store_worker_verified','whole_scope_complete'))
    assert not calls and draft.status.value==('ABORTED' if incomplete else 'COMPLETED')


def test_reported_wall_clock_order_is_a_gap_not_an_authenticated_arrival(tmp_path):
    _,_,inputs,_=trial_inputs(tmp_path,'0.5.23',source_assessment=True)
    capture=json.loads(Path(inputs['capture']['path']).read_bytes())
    proof_raw=Path(capture['proof']['path']).read_bytes();proof=json.loads(proof_raw)
    receipt=json.loads(Path(capture['receipt']['path']).read_bytes())
    receipt['saved_at']=(stamp(proof['history'][-1]['at'])-timedelta(seconds=1)).isoformat()
    report=review_http_capture_receipt(canonical_json(receipt),proof_raw,
        original_refs={k:capture[k] for k in ('create_body','get_body')})
    assert report['reported_GET_to_save_seconds']==-1 and not report['independent_arrival_verified']
    assert 'HTTP_receipt_reported_wall_clock_order_inconsistent' in report['gaps']


def test_operator_receipt_without_same_session_cannot_join_normal_proof(tmp_path):
    _,_,inputs,_=trial_inputs(tmp_path,'0.5.23',source_assessment=True)
    capture=json.loads(Path(inputs['capture']['path']).read_bytes())
    receipt=json.loads(Path(capture['receipt']['path']).read_bytes());receipt['session']='f'*32
    with pytest.raises(ValueError,match='HTTP_RECEIPT_SCOPE_MISMATCH'):
        review_http_capture_receipt(canonical_json(receipt),Path(capture['proof']['path']).read_bytes(),
            original_refs={k:capture[k] for k in ('create_body','get_body')})
