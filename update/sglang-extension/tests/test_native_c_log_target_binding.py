"""Actual reader protocol fixtures, closed binding metadata, original Guard graph."""
import json
import pytest
import test_native_c_log_kubernetes_reader as examples
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c.log_kubernetes_reader import (collect_kubernetes_log_originals,
    review_kubernetes_log_report,ARTIFACT,BINDING_ARTIFACT)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['complete','other_generation','row_binding','missing_original',
    'other_attempt','other_trial','extra_binding_field','legacy_receipt','outer_extra_not_retained'])
def test_same_attempt_generation_binding_requires_its_own_original_and_never_changes_old_verdict(version,state,tmp_path,monkeypatch):
    def collect(**kw):
        if state=='outer_extra_not_retained':kw['target']['unapproved_extra']='EXAMPLE-do-not-retain-extra-value'
        draft=collect_kubernetes_log_originals(**kw)
        def artifact(name):return next(a for a in draft.artifacts if a.name==name)
        original=artifact(BINDING_ARTIFACT);receipt=artifact(ARTIFACT)
        binding=json.loads(original.path.read_bytes());packet=json.loads(receipt.path.read_bytes())
        assert packet['schema']=='guard-sglang-kubernetes-log-read-receipts/2'
        assert packet['binding_original_sha256']==sha256_hex(original.path.read_bytes())
        if state=='other_generation':binding['kubernetes']['engine']['restart_count']+=1
        elif state=='other_attempt':binding['attempt_id']='EXAMPLE-another-attempt'
        elif state=='other_trial':binding['trial_binding_sha256']='d'*64
        elif state=='extra_binding_field':binding['kubernetes']['engine']['extra']='EXAMPLE-not-approved'
        elif state=='row_binding':packet['rows'][0]['binding_sha256']='e'*64
        elif state=='missing_original':draft.artifacts.remove(original)
        elif state=='legacy_receipt':
            packet['schema']='guard-sglang-kubernetes-log-read-receipts/1'
            packet.pop('binding_original_sha256');draft.artifacts.remove(original)
        if state in {'other_generation','other_attempt','other_trial','extra_binding_field'}:
            original.path.write_bytes(canonical_json(binding));packet['binding_original_sha256']=sha256_hex(original.path.read_bytes())
        receipt.path.write_bytes(canonical_json(packet))
        return draft
    monkeypatch.setattr(examples,'collect_kubernetes_log_originals',collect)
    store,evd,result,report,calls=examples.graph(tmp_path,version,'complete')
    if state in {'other_generation','row_binding','missing_original','other_attempt','other_trial','extra_binding_field'}:
        with pytest.raises(ValueError):review_kubernetes_log_report(store,report.ref(),evd.ref())
    else:
        reviewed=review_kubernetes_log_report(store,report.ref(),evd.ref())
        assert reviewed['kubernetes_binding_original_correlated_to_attempt']==(state!='legacy_receipt')
        assert reviewed['same_attempt_generation_and_source_bytes_correlated']==(state!='legacy_receipt')
        assert not reviewed['binding_sha256_recomputed_from_target_original']
        assert reviewed['original_security_verdict']==result.verdicts.security.value
        assert not reviewed['actual_source_authority_verified'] and not reviewed['independent_clock_verified']
        assert not reviewed['whole_check_verified']
    assert all('exec' not in a and 'attach' not in a for a in calls)
    for a in evd.artifacts:
        raw=(store.root/a.path).read_bytes()
        assert b'EXAMPLE-do-not-retain-extra-value' not in raw
        assert b'EXAMPLE-private-input' not in raw and b'EXAMPLE-private-error-id' not in raw
