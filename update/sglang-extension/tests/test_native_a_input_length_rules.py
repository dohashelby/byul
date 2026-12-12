"""Pinned source compile + OWN declared metadata; no engine calls or evidence."""
from pathlib import Path
from copy import deepcopy
from types import SimpleNamespace
import os
import pytest
from guard_sglang.native_a.sglang_reuse_a_input_length_rules import input_length_rule_sites,review_length_source_candidates
from guard_sglang.native_a.sglang_reuse_a_sampling_frontend import input_validation_snapshot


def original(version):
    root=Path(os.environ['BYUL_A_OUTPUT_SKIP_SOURCE_ROOT'])
    return (root/version/'python/sglang/srt/managers/tokenizer_manager.py').read_bytes()


def specimen(version,kind):
    filename='/OWN-source/'+version+'/sglang/srt/managers/tokenizer_manager.py';raw=original(version)
    sites=input_length_rule_sites(version,raw,source_filename=filename)
    context,reserved,count,after_count,new,after_new,truncate,phase=8,1,2,2,1,1,False,'RETURN'
    rule=None
    if kind=='input-refusal':reserved=0;count=after_count=8;phase='RAISE';rule='input_context'
    elif kind=='total-refusal':count=after_count=6;new=after_new=2;phase='RAISE';rule='total_context'
    elif kind=='truncate':count=10;after_count=8;truncate=True;after_new=0
    elif kind=='reservation-reset':reserved=7;truncate=True
    owner=SimpleNamespace(context_len=context,num_reserved_tokens=reserved,allow_auto_truncate=truncate,validate_total_tokens=True)
    request=SimpleNamespace(sampling_params=dict(max_new_tokens=new))
    before=input_validation_snapshot(owner,request,[None]*count,vars)
    request.sampling_params['max_new_tokens']=after_new
    after=input_validation_snapshot(owner,request,[None]*after_count,vars)
    site=None if rule is None else dict(kind='value_error',source_frame_count=1,traceback_bound_reached=False,
        instruction_offset=sites['rules'][rule]['raise_offset'],original_raise_instruction_observed=True)
    c=dict(scope_sha256='a'*64,native_request_hmac_sha256='b'*64,source_code_sha256=sites['code_sha256'],
        phase=phase,before=before,after=after,error_site=site,settings_unchanged=True)
    return raw,filename,c,sites


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('kind',['normal','input-refusal','total-refusal','truncate','reservation-reset'])
def test_exact_original_length_sites_and_arithmetic_do_not_rewrite_reservation_or_claim_enforcement(version,kind):
    raw,path,c,sites=specimen(version,kind)
    result=review_length_source_candidates([c],version,raw,source_filename=path,selected_max_input_tokens=4)
    row=result['candidates'][0]
    assert row['exact_source_code_matched'] and row['settings_known_and_stable']
    assert row['exact_source_raise_and_snapshot_constraint_matched'] is kind.endswith('refusal')
    assert row['normal_source_count_transition_consistent'] is (not kind.endswith('refusal'))
    if kind=='input-refusal':assert row['matched_raise_rule']=='input_context' and row['total_context_predicate'] is None
    if kind=='total-refusal':assert row['matched_raise_rule']=='total_context' and row['total_context_predicate'] is True
    if kind=='reservation-reset':assert row['input_context_predicate'] is True and row['total_context_predicate'] is False
    assert row['current_source_target_qualified'] is row['actual_limit_enforcement_verified'] is False
    assert row['downstream_nonarrival_verified'] is row['worker_consumption_verified'] is row['whole_scope_complete'] is False
    assert sites['rules']['input_context']['raise_offset']!=sites['rules']['total_context']['raise_offset']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['code','raise-offset','changed-settings','missing-context','after-count','after-maximum','other-filename'])
def test_missing_or_inconsistent_source_counts_cannot_complete_branch_candidate(version,damage):
    kind='input-refusal' if damage in {'code','raise-offset','changed-settings','missing-context','other-filename'} else 'truncate'
    raw,path,c,_=specimen(version,kind)
    if damage=='code':c['source_code_sha256']='0'*64
    elif damage=='raise-offset':c['error_site']['instruction_offset']+=2
    elif damage=='changed-settings':c['settings_unchanged']=False
    elif damage=='missing-context':c['before']['limits']['context_len']=dict(kind='missing',value=None)
    elif damage=='after-count':c['after']['input']['tokens']=9
    elif damage=='after-maximum':c['after']['max_new_tokens']['value']=1
    else:path='/different/source/tokenizer_manager.py'
    row=review_length_source_candidates([c],version,raw,source_filename=path,selected_max_input_tokens=4)['candidates'][0]
    assert not row['exact_source_raise_and_snapshot_constraint_matched'] and not row['normal_source_count_transition_consistent']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_foreign_source_or_relative_filename_is_rejected_without_engine_import(version):
    raw,path,_,_=specimen(version,'normal')
    with pytest.raises(ValueError,match='SOURCE_INVALID'):input_length_rule_sites(version,raw+b'\n',source_filename=path)
    with pytest.raises(ValueError,match='SOURCE_INVALID'):input_length_rule_sites(version,raw,source_filename='relative.py')
