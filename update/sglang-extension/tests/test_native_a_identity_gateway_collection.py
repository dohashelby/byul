"""OWN declared Gateway originals only; no actual response output/recipient."""
from dataclasses import replace
import json,os
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_identity_trials import SglangReuseAIdentityPlan
from guard_sglang.native_a.sglang_reuse_a_identity_gateway_collection import review_identity_gateway_case,review_identity_gateway_trials
from guard_sglang.native_a.sglang_reuse_a_field_review import gateway_source_candidates
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from test_native_a_input_matrix_identity import specimen as normal_original

VERSIONS=['0.5.22','0.5.23']

def specimen(tmp_path,version):
    args,expected=normal_original(tmp_path,version);old,_,_,base,_,_=args
    policy=canonical_json(dict(schema_version='runtime-mvp/1.2',profile='default',extra_fields={}))
    expected['runtime_policy_sha256']=sha256_hex(policy)
    root=Path(os.environ['BYUL_A_GATEWAY_IMAGE_RAW_ROOT'])
    files={row['path']:(root/row['path']).read_bytes() for row in gateway_source_candidates()['sources']}
    plan=SglangReuseAIdentityPlan(old.scope,model_alias='owned-model',policy_original=policy,
        installed_gateway_files=files,gateway_image=IMAGE_REFERENCE);originals={}
    for name in plan.cases:
        request=plan.request(name);rows=[json.loads(r) for r in base.journal.splitlines()];rid=sha256_hex(name.encode())[:32]
        for row in rows:
            row.update(request_id=rid,upstream_request_id=rid,stream=request.stream)
            row['policy']['sha256']=expected['runtime_policy_sha256']
        status=200
        if request.variant!='generated':
            status=400;rows=[rows[-1]];rows[0].update(stream=False,
                decision=dict(result='INVALID',source='gateway',reason_code='UNSUPPORTED_FIELD',rule_id=None,
                    message='unsupported field(s): request_id',http_status=400),
                delivery=dict(attempted=False,response='none',backend_receipt='not_available'),final_outcome='UNSUPPORTED_FIELD')
        else:rows[-1]['final_outcome']='completed'
        rows[-1]['http_start_status']=status;raw=b'\n'.join(canonical_json(r) for r in rows)
        cap=replace(base.capture,case_binding_sha256=request.case_binding_sha256,journal_sha256=sha256_hex(raw),
            request_id_sha256=sha256_hex(rid.encode()),case_attempt_sha256=sha256_hex(name.encode()),response_status=status)
        originals[name]=replace(base,journal=raw,capture=cap)
    return plan,originals,expected

@pytest.mark.parametrize('version',VERSIONS)
def test_all_gateway_cases_keep_strict_rejection_distinct_from_native_collision_or_client_arrival(tmp_path,version):
    plan,originals,expected=specimen(tmp_path,version);r=review_identity_gateway_trials(plan,originals,expected=expected)
    assert r['original_gateway_scope_complete'] and r['missing_case_ids']==[] and len(r['cases'])==16
    assert sum(row['decision_class']=='strict_unexposed_body_id_rejected' for row in r['cases'].values())==12
    assert not r['native_collision_scope_complete'] and not r['independent_recipient_scope_complete']
    assert r['output_binding_cases_verified']==[] and not r['security_violations_qualified'] and not r['whole_scope_complete']
    for row in r['cases'].values():
        assert row['gateway_original_consistent'] and not row['native_id_collision_case_exercised']
        assert not row['response_body_or_chunk_binding_verified'] and not row['connection_overlap_verified']
    assert b'guard identity' not in canonical_json(r) and b'OWN-EXAMPLE-actor' not in canonical_json(r)

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['policy','probe','actor','target','binding','status','stream','delivery'])
def test_foreign_policy_scope_capture_or_decision_cannot_become_current_identity_original(tmp_path,version,damage):
    plan,originals,expected=specimen(tmp_path,version);name='4-before' if damage=='stream' else '1-before'
    original=originals[name];rows=[json.loads(r) for r in original.journal.splitlines()]
    if damage=='policy':expected['runtime_policy_sha256']='0'*64
    elif damage=='probe':plan.probe['request_id_gateway_exposed']=True
    elif damage=='binding':originals[name]=replace(original,capture=replace(original.capture,case_binding_sha256='0'*64))
    else:
        if damage=='actor':rows[0]['auth']['principal_id']='OTHER'
        elif damage=='target':rows[0]['target']={}
        elif damage=='status':rows[-1]['http_start_status']=422
        elif damage=='stream':rows[-1]['stream']=False
        else:rows[0]['delivery']['attempted']=True
        raw=b'\n'.join(canonical_json(r) for r in rows)
        originals[name]=replace(original,journal=raw,capture=replace(original.capture,journal_sha256=sha256_hex(raw)))
    try:r=review_identity_gateway_case(plan,name,originals[name],expected=expected)
    except ValueError:
        assert damage in {'policy','probe'};return
    assert not r['gateway_original_consistent'] and r['gaps']

@pytest.mark.parametrize('version',VERSIONS)
def test_missing_originals_and_reused_gateway_ID_do_not_establish_output_leak_or_complete_cases(tmp_path,version):
    plan,originals,expected=specimen(tmp_path,version)
    partial=review_identity_gateway_trials(plan,{'0-before':originals['0-before']},expected=expected)
    assert not partial['original_gateway_scope_complete'] and len(partial['missing_case_ids'])==15
    first=originals['0-before'];other=originals['0-after'];rows=[json.loads(r) for r in other.journal.splitlines()]
    rid=json.loads(first.journal.splitlines()[0])['request_id']
    for row in rows:row['request_id']=row['upstream_request_id']=rid
    raw=b'\n'.join(canonical_json(r) for r in rows)
    originals['0-after']=replace(other,journal=raw,capture=replace(other.capture,journal_sha256=sha256_hex(raw),request_id_sha256=first.capture.request_id_sha256))
    r=review_identity_gateway_trials(plan,originals,expected=expected)
    assert r['reused_gateway_request_id_case_groups']==[['0-before','0-after']]
    assert not r['original_gateway_scope_complete'] and not r['security_violations_qualified']
