"""Own exception frames and fixed unexecuted source; no engine/GPU evidence."""
from copy import deepcopy
from pathlib import Path
import os,pytest
from guard.models import canonical_json
from guard_sglang.native_a.sglang_reuse_a_sampling_error_site import value_error_site,valid_error_site
from guard_sglang.native_a.sglang_reuse_a_sampling_rejections import verification_rule_sites,review_sampling_errors,scalar_rejection_candidates
from guard_sglang.native_a.sglang_reuse_a_sampling_normalized import review_sampling_frontend
from test_native_a_sampling_normalized import fixture


def test_actual_value_error_offset_never_formats_private_arguments_and_other_helper_errors_do_not_match():
    class Secret:
        def __str__(self):pytest.fail('formatted error')
        def __repr__(self):pytest.fail('formatted error')
    error=ValueError(Secret())
    def original():raise error
    try:original()
    except ValueError as caught:
        site=value_error_site(caught,original.__code__)
        assert caught is error and site['original_raise_instruction_observed'] and valid_error_site(site)
    def helper():raise ValueError(Secret())
    def outer():helper()
    try:outer()
    except ValueError as caught:
        assert not value_error_site(caught,outer.__code__)['original_raise_instruction_observed']
    assert value_error_site(TypeError(Secret()),original.__code__)['kind']=='other_exception'
    def recursive(depth):
        if depth:recursive(depth-1)
        else:raise error
    try:recursive(24)
    except ValueError as caught:
        state=value_error_site(caught,recursive.__code__)
        assert state['traceback_bound_reached'] and not state['original_raise_instruction_observed']


def error_fixture(tmp_path,version):
    frontend,events,Params,DTO,scopes,context,member,request=fixture(tmp_path,version)
    failure=ValueError('OWNED-PRIVATE-DO-NOT-EXPORT')
    def verify(self):raise failure
    params=Params();params.top_p=0.0
    observed=frontend.wrap_params('SamplingParams.verify',verify)
    with pytest.raises(ValueError) as caught:observed(params)
    assert caught.value is failure
    assert [e for e,p in events]==['PARAMS','PARAMS','PARAMS_ERROR']
    front=review_sampling_frontend([p for e,p in events if e=='PARAMS'],version=version,scopes=scopes)
    errors=review_sampling_errors([p for e,p in events if e=='PARAMS_ERROR'],front,version=version,scopes=scopes)
    assert len(errors['pairs'])==1 and errors['pairs'][0]['asgi_active_through_error']
    assert b'OWNED-PRIVATE-DO-NOT-EXPORT' not in canonical_json(events)
    return events,front,errors,scopes


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_operation_original_raise_and_error_location_pair_preserve_exception_identity_privacy(version,tmp_path):
    events,front,errors,scopes=error_fixture(tmp_path,version)
    assert errors['pairs'][0]['error']['error_site']['original_raise_instruction_observed']
    assert not errors['producer_authenticated'] and not errors['whole_scope_complete']
    root=Path(os.environ['BYUL_A_ERROR_SOURCE_ROOT'])/version/'python/sglang/srt/sampling/sampling_params.py'
    sites=verification_rule_sites(version,root.read_bytes(),source_filename=str(root))
    assert set(sites['rules'])=={'temperature_nonnegative_finite','top_p_open_zero_closed_one','minimum_not_above_maximum'}
    assert not scalar_rejection_candidates(errors,sites)['candidates'][0]['exact_source_raise_and_snapshot_constraint_matched']
    # Explicit source-labeled CPU semantic example, not a native event/source
    # qualification: exact source offset plus scalar state still grants no trust.
    declared=deepcopy(errors);event=declared['pairs'][0]['error']
    event['code_sha256']=sites['code_sha256'];event['error_site']['instruction_offset']=sites['rules']['top_p_open_zero_closed_one']
    candidate=scalar_rejection_candidates(declared,sites)['candidates'][0]
    assert candidate['exact_source_raise_and_snapshot_constraint_matched']
    assert not candidate['current_source_target_qualified'] and not candidate['downstream_nonarrival_verified']
    with pytest.raises(ValueError,match='RULE_SOURCE_INVALID'):verification_rule_sites(version,root.read_bytes()+b'\n',source_filename=str(root))


@pytest.mark.parametrize('damage',['scope','operation','replay','raw','claim','offset','clock'])
def test_error_source_pair_rejects_replay_extra_raw_or_fabricated_metadata(damage,tmp_path):
    events,front,errors,scopes=error_fixture(tmp_path,'0.5.23');payload=[p for e,p in events if e=='PARAMS_ERROR']
    if damage=='scope':payload[0]['scope_sha256']='0'*64
    elif damage=='operation':payload[0]['operation_sha256']='0'*64
    elif damage=='replay':payload.append(deepcopy(payload[0]))
    elif damage=='raw':payload[0]['error_text']='forbidden'
    elif damage=='claim':payload[0]['producer_authenticated']=True
    elif damage=='offset':payload[0]['error_site']['instruction_offset']=True
    else:payload[0]['monotonic_ns']=next(iter(scopes.values()))['window_ns']['end_ns']+1
    with pytest.raises(ValueError):review_sampling_errors(payload,front,version='0.5.23',scopes=scopes)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_sealed_hash_chain_parser_consumes_separate_error_channel_and_preserves_original_raise_pair(version,tmp_path):
    import base64,json
    from guard.models import sha256_hex
    from test_native_a_sampling_trial_native import originals
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    _,_,_,_,_,cohort,receipt,original=originals(tmp_path,version)
    child=tmp_path/'errors';child.mkdir()
    events,_,_,_=error_fixture(child,version)
    scope=next(iter(cohort['prepared']['cohort_selection_scopes'].values()))
    scope_sha=sha256_hex(canonical_json(scope))
    packet=json.loads(original.sampling_packet)
    start=json.loads(base64.b64decode(packet['files'][0]['wire_b64']).splitlines()[0])
    rows=[('START',start['payload'],100)]
    for event,payload in events:
        payload=deepcopy(payload);payload['scope_sha256']=scope_sha
        rows.append((event,payload,payload['monotonic_ns']))
    rows.append(('END',dict(reason='SEALED'),rows[-1][2]+1))
    previous='0'*64;lines=[]
    for i,(event,payload,stamp) in enumerate(rows):
        line=canonical_json(dict(seq=i,event=event,payload=payload,monotonic_ns=stamp,previous_sha256=previous))+b'\n'
        previous=sha256_hex(line);lines.append(line)
    raw=b''.join(lines)
    _,summary=parse_sampling_recording(raw,receipt=receipt,prepared=cohort['prepared'])
    assert len(summary['frontend_error_review']['pairs'])==1
    assert len(summary['frontend_review']['pairs'])==1
    assert summary['frontend_review']['pairs'][0]['returned']['phase']=='RAISE'
    assert not summary['producer_authenticated'] and not summary['whole_scope_complete']
    assert b'OWNED-PRIVATE-DO-NOT-EXPORT' not in raw
