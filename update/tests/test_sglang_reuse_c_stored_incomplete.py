"""Keep accepted same-owner HTTP facts when later collection is unavailable."""
from datetime import timedelta
import json
from pathlib import Path

import pytest

from guard.core.judge import judge_evidence
from guard.executors.stored_response_contract import stamp
from guard.models import canonical_json, load_pack, sha256_hex, utcnow
from tests.builders import evidence,policy
from tests.test_sglang_reuse_c_stored_stage import trial_inputs
from tests.test_sglang_reuse_c_stored_snapshot import executor_for
from tools.sglang_reuse_c_stored_stage import stage,_read


def incomplete_inputs(tmp_path,version):
    env,values,inputs,_=trial_inputs(tmp_path,version,source_assessment=True)
    # Local CPU metadata only; no exception or operational stimulus is injected.
    inputs.update(capture_incomplete=True,post_cleanup=None,post_cleanup_source=None)
    return env,values,inputs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_accepted_HTTP_survives_missing_cleanup_as_aborted_product_evidence(tmp_path,monkeypatch,version):
    env,values,inputs=incomplete_inputs(tmp_path,version)
    staged=stage(inputs,output_dir=tmp_path/'staged')
    assert staged['original_HTTP_bytes_reverified'] and staged['saved_installed_assessment_linked']
    assert staged['post_cleanup_manifest_sha256'] is None
    assert staged['post_cleanup_source_original_bytes_reverified'] is None
    assert staged['expected_execution_status']=='ABORTED'
    cfg=json.loads(Path(staged['executor_settings']['path']).read_bytes())
    executor,calls=executor_for(cfg,values,monkeypatch)
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    draft=executor.run(check,env,values,None,tmp_path/'product')
    assert calls==[] and draft.status.value=='ABORTED'
    assert draft.abort_reason=='STORED_NORMAL_CAPTURE_INCOMPLETE'
    assert draft.observations['stored_effects'].value[0]['original_HTTP_bytes_reverified']
    cleanup=draft.observations['stored_cleanup'].value[0]
    assert cleanup['summary_pod_absent_after'] is None and cleanup['summary_gpu_idle_after'] is None
    assert cleanup['separate_post_cleanup_originals'] is None and not cleanup['actual_cleanup_verified']
    assert 'normal_capture_incomplete_after_GET' in draft.observations['stored_missing'].value
    assert 'separate_post_cleanup_originals_missing' in draft.observations['stored_missing'].value
    assert all(draft.observations[k].value is False for k in ('stored_producer_authenticated',
        'stored_object_owner_verified','stored_worker_effect_verified','stored_scope_complete'))
    evd=evidence(status=draft.status,check_id=check.id,observations=draft.observations,
        normal=draft.normal_control.model_dump(),attempted=False)
    result=judge_evidence(check,evd,policy(values={check.id:values}),utcnow(),binary_security=True)
    assert result.verdicts.security.value=='FAIL'
    assert 'CONFIRMED_VIOLATION' not in {t.value for t in result.security_failure_tags}


@pytest.mark.parametrize('case',['missing_mode','cleanup_present'])
def test_incomplete_capture_requires_explicit_mode_and_no_cleanup_claim(tmp_path,case):
    _,_,inputs=incomplete_inputs(tmp_path,'0.5.23')
    if case=='missing_mode':inputs.pop('capture_incomplete')
    else:inputs['post_cleanup']=inputs['capture']
    with pytest.raises(ValueError):stage(inputs,output_dir=tmp_path/'not-created')
    assert not (tmp_path/'not-created').exists()


def test_original_location_reader_cannot_replace_the_pinned_bytes(tmp_path):
    raw=canonical_json({'EXAMPLE':'original'})
    ref={'path':str(tmp_path/'unavailable-original.json'),'sha256':sha256_hex(raw)}
    with pytest.raises(ValueError,match='ORIGINAL_BYTES_MISMATCH'):
        _read(ref,reader=lambda ref,limit:canonical_json({'EXAMPLE':'other'}))


def test_incomplete_saved_capture_does_not_reopen_an_expired_execution_scope(tmp_path,monkeypatch):
    env,values,inputs=incomplete_inputs(tmp_path,'0.5.23')
    staged=stage(inputs,output_dir=tmp_path/'stage')
    cfg=json.loads(Path(staged['executor_settings']['path']).read_bytes())
    executor,calls=executor_for(cfg,values,monkeypatch)
    from guard.executors import kubernetes_stored_response_source as product
    monkeypatch.setattr(product,'utcnow',lambda:stamp(values['stored_validity_end'])+timedelta(seconds=1))
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    with pytest.raises(ValueError,match='SOURCE_TARGET_UNVERIFIED'):
        executor.run(check,env,values,None,tmp_path/'product')
    assert calls==[]
