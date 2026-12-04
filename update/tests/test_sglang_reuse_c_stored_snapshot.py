"""Post-GET product consumption from pinned originals with no live Pod read."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters.sglang_audit_auth_stored_originals import read_product_normal
from guard.core.judge import judge_evidence
from guard.executors import kubernetes_stored_response_source as product
from guard.models import canonical_json,load_pack,sha256_hex,utcnow
from guard.runtime.kubernetes_http import KubernetesHTTP
from tests.builders import evidence,policy
from tests.test_sglang_reuse_c_stored_stage import trial_inputs
from tools.sglang_reuse_c_stored_stage import stage


def executor_for(cfg,values,monkeypatch):
    executor=product.KubernetesStoredResponseSourceExecutor(cfg,
        expected_target_sha256=values['stored_target_sha256'])
    monkeypatch.setattr(executor,'prepared_sources',lambda *a:('e'*64,{}))
    calls=[]
    def no_live_read(*a,**kw):
        calls.append(True)
        raise AssertionError('Saved-only consumption must not call live source/Pod methods')
    monkeypatch.setattr(product,'verify_sources',no_live_read)
    monkeypatch.setattr(KubernetesHTTP,'_call',no_live_read)
    monkeypatch.setattr(KubernetesHTTP,'_verify',no_live_read)
    real=product.get_provider('sglang')
    monkeypatch.setattr(product,'get_provider',lambda _:SimpleNamespace(evidence_contract=lambda key,*args:
        read_product_normal if key=='stored_response_saved_normal' else real.evidence_contract(key,*args)))
    return executor,calls


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_saved_pre_get_assessment_and_post_cleanup_reach_real_product_without_live_read(tmp_path,monkeypatch,version):
    env,values,inputs,_=trial_inputs(tmp_path,version,source_assessment=True)
    receipt=stage(inputs,output_dir=tmp_path/'stage')
    cfg=json.loads(Path(receipt['executor_settings']['path']).read_bytes())
    assert cfg['owned_normal_originals_snapshot_only'] is True
    executor,calls=executor_for(cfg,values,monkeypatch)
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    draft=executor.run(check,env,values,None,tmp_path/'product')
    assert calls==[] and draft.status.value=='COMPLETED' and draft.data_origin.value=='EXAMPLE'
    assert not draft.normal_control.attempted and all(not c.attempted for c in draft.challenges)
    assessment=draft.observations['stored_effects'].value[0]['saved_installed_source_assessment']
    assert assessment['assessment_original_sha256']==inputs['installed_source_before_get']['sha256']
    assert assessment['same_declaration_and_generation_references']
    assert not assessment['capture_authority_verified'] and not assessment['raw_source_and_asset_inventories_reverified']
    artifact=json.loads(draft.artifacts[0].path.read_bytes())
    assert artifact['installed'] is None and artifact['source_observation_mode']=='saved_assessment_only'
    assert artifact['diagnostic']=='STORED_RESPONSE_SAVED_ASSESSMENT_ONLY'
    assert draft.observations['stored_cleanup'].value[0]['separate_post_cleanup_originals']
    assert 'current_live_source_not_collected_saved_original_replay' in draft.observations['stored_missing'].value
    assert all(draft.observations[k].value is False for k in ('stored_producer_authenticated',
        'stored_object_owner_verified','stored_worker_effect_verified','stored_scope_complete'))
    evd=evidence(check_id=check.id,observations=draft.observations,normal=draft.normal_control.model_dump(),attempted=False)
    result=judge_evidence(check,evd,policy(values={check.id:values}),utcnow(),binary_security=True)
    assert result.verdicts.security.value=='FAIL'
    assert 'INSUFFICIENT_EVIDENCE' in {t.value for t in result.security_failure_tags}
    assert 'CONFIRMED_VIOLATION' not in {t.value for t in result.security_failure_tags}


def test_saved_only_does_not_fall_back_to_live_reads_when_assessment_input_is_missing(tmp_path,monkeypatch):
    env,values,inputs,_=trial_inputs(tmp_path,'0.5.23')
    receipt=stage(inputs,output_dir=tmp_path/'stage')
    cfg=json.loads(Path(receipt['executor_settings']['path']).read_bytes())
    cfg['owned_normal_originals_snapshot_only']=True
    executor,calls=executor_for(cfg,values,monkeypatch)
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    draft=executor.run(check,env,values,None,tmp_path/'product')
    assert calls==[] and draft.status.value=='ABORTED'
    assert draft.abort_reason=='STORED_NORMAL_ORIGINALS_UNVERIFIED'
    assert not draft.normal_control.attempted


def test_saved_assessment_from_an_unlinked_declaration_is_not_reinterpreted(tmp_path):
    env,values,inputs,_=trial_inputs(tmp_path,'0.5.23',source_assessment=True)
    # A fresh CPU capture with a missing declaration reference is an input gap,
    # not a new request, challenge, key change or operational failure injection.
    capture=json.loads(Path(inputs['capture']['path']).read_bytes())
    proof=json.loads(Path(capture['proof']['path']).read_bytes())
    proof['declared_scope']['declaration_capture_sha256']='e'*64
    proof['scope_sha256']=sha256_hex(canonical_json(proof['declared_scope']))
    raw=canonical_json(proof);p=tmp_path/'unlinked-proof.json';p.write_bytes(raw)
    from guard.adapters.sglang_audit_auth_stored_originals import review_installed_source_before_get
    with pytest.raises(ValueError,match='SAVED_SOURCE_SCOPE_MISMATCH'):
        review_installed_source_before_get(Path(inputs['installed_source_before_get']['path']).read_bytes(),
            Path(inputs['target']['path']).read_bytes(),raw,env=env,target_sha256=values['stored_target_sha256'])


def test_exact_saved_source_bytes_and_canonical_declaration_keep_distinct_hash_domains(tmp_path):
    env,values,inputs,_=trial_inputs(tmp_path,'0.5.23',source_assessment=True,formatted_assessment=True)
    original=Path(inputs['installed_source_before_get']['path']).read_bytes()
    receipt=stage(inputs,output_dir=tmp_path/'stage')
    ref=receipt['normal_originals']
    report=read_product_normal(ref['path'],ref['sha256'],env=env,values=values,
        target_sha256=values['stored_target_sha256'])
    assessment=report['saved_installed_source_assessment']
    assert assessment['assessment_original_sha256']==sha256_hex(original)
    assert assessment['assessment_canonical_sha256']==sha256_hex(canonical_json(json.loads(original)))
    assert assessment['assessment_canonical_sha256']!=assessment['assessment_original_sha256']
    assert Path(inputs['installed_source_before_get']['path']).read_bytes()==original
    assert not assessment['current_live_source_verification']
