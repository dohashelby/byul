"""Inert local CALL selection, explicitly separate from helper argument proof."""
from copy import deepcopy
from dataclasses import replace
import sys,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard_sglang.native_a.sglang_reuse_a_sampling_seed import review_seed_dispatch_events,review_seed_helper_events
from test_native_a_sampling_seed_helper import unit


def selected(tmp_path,monkeypatch,version='0.5.23',*,bypass=False):
    site,scope,row,info,events,gaps,monitor,owner,observer,marker,objid=unit(tmp_path,monkeypatch,version)
    dispatch=[];prior=observer.emit
    def emit(name,value):
        if name=='SEED_DISPATCH':dispatch.append(value)
        else:prior(name,value)
    observer.emit=emit
    if bypass:
        namespace=type(owner)._sample_from_probs.__globals__;original=namespace[site.point]
        exec('def OWNED_inert_wrapper(*args,**kwargs):\n return None\n',namespace)
        wrapper=namespace['OWNED_inert_wrapper'];wrapper.__wrapped__=original;namespace[site.point]=wrapper
        site=replace(site,wrapper_codes=(wrapper.__code__,),wrapper_code_sha256=(code_digest(wrapper.__code__),))
        observer.sites={site.code:site}
        def trap(value):pytest.fail('dispatch inspected seed arguments or info fields')
        observer.fields=trap
    return site,scope,info,events,dispatch,gaps,monitor,owner,observer


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('bypass',[False,True])
def test_actual_parent_call_is_visible_even_when_own_wrapper_does_not_enter_inner_body(version,bypass,tmp_path,monkeypatch):
    site,scope,info,events,dispatch,gaps,monitor,owner,observer=selected(tmp_path,monkeypatch,version,bypass=bypass)
    try:
        result=owner.forward(info)
        assert result is (None if bypass else info.sampling_seed)
        assert len(dispatch)==1 and not gaps
        assert len(events)==(0 if bypass else 2)
        parsed=review_seed_dispatch_events(dispatch,(site,),scopes={'owned':scope})
        assert len(parsed['records'])==1
        assert not parsed['seed_argument_verified'] and not parsed['helper_body_entry_inferred']
        assert not parsed['whole_scope_complete'] and not parsed['device_completion_verified']
        assert dispatch[0]['wrapper_depth']==int(bypass)
        assert sys.monitoring.get_events(3)==0
        for code in observer.dispatch_sites:
            assert sys.monitoring.get_local_events(3,code)==sys.monitoring.events.CALL
            with pytest.raises(ValueError):monitor.add_call_observer(code,lambda *args:None)
        pairs=review_seed_helper_events(events,(site,),scopes={'owned':scope})
        assert len(pairs['pairs'])==(0 if bypass else 1)
        assert b'OWNED_inert_wrapper' not in canonical_json(parsed)
    finally:monitor.close()
    assert sys.monitoring.get_tool(3) is None
    assert all(sys.monitoring.get_local_events(3,c)==0 for c in observer.dispatch_sites)


@pytest.mark.parametrize('damage',['source','scope','offset','depth','bool-depth','raw','argument-claim','sequence','info'])
def test_dispatch_source_scope_and_closed_fields_cannot_be_relabelled_as_argument_proof(damage,tmp_path,monkeypatch):
    site,scope,info,events,dispatch,gaps,monitor,owner,observer=selected(tmp_path,monkeypatch)
    try:owner.forward(info)
    finally:monitor.close()
    assert len(dispatch)==1
    if damage=='source':dispatch[0]['source_sha256']='0'*64
    elif damage=='scope':dispatch[0]['scope_sha256']='0'*64
    elif damage=='offset':dispatch[0]['parent_call_offset']+=1
    elif damage=='depth':dispatch[0]['wrapper_depth']=2
    elif damage=='bool-depth':dispatch[0]['wrapper_depth']=False
    elif damage=='raw':dispatch[0]['sampling_seed']='unaccepted field'
    elif damage=='argument-claim':dispatch[0]['seed_argument_verified']=True
    elif damage=='sequence':dispatch+=deepcopy(dispatch)
    else:dispatch[0]['sampling_info_object_hmac_sha256']=None
    with pytest.raises(ValueError):review_seed_dispatch_events(dispatch,(site,),scopes={'owned':scope})


@pytest.mark.parametrize('missing',[True,False])
def test_missing_private_membership_or_changed_wrapped_export_emits_no_dispatch_and_keeps_original_result(missing,tmp_path,monkeypatch):
    site,scope,info,events,dispatch,gaps,monitor,owner,observer=selected(tmp_path,monkeypatch,bypass=not missing)
    if missing:observer.bindings=lambda *a:None
    else:
        namespace=type(owner)._sample_from_probs.__globals__
        namespace[site.point].__wrapped__=lambda *a:None
    try:
        assert owner.forward(info) is (info.sampling_seed if missing else None)
        assert dispatch==[]
    finally:monitor.close()


def test_dispatch_bound_does_not_consume_inner_helper_event_budget(tmp_path,monkeypatch):
    site,scope,info,events,dispatch,gaps,monitor,owner,observer=selected(tmp_path,monkeypatch)
    observer.dispatch_count=observer.maximum
    try:assert owner.forward(info) is info.sampling_seed
    finally:monitor.close()
    assert dispatch==[] and len(events)==2


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('before_site',[False,True])
def test_sealed_dispatch_is_a_separate_closed_observation_and_requires_prior_site(version,before_site,tmp_path,monkeypatch):
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    from guard_sglang.native_a.sglang_reuse_a_sampling_collection import parse_sampling_recording
    from guard_sglang.native_a.sglang_reuse_a_sampling_session import SCHEMA,PROFILE
    from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import BASE_SHA256
    from guard_sglang.native_a.sglang_reuse_a_sampling_worker import sampling_source_release
    from guard_sglang.native_a.sglang_reuse_a_sampling_seed import seed_site_descriptor
    site,scope,info,events,dispatch,gaps,monitor,owner,observer=selected(tmp_path,monkeypatch,version,bypass=True)
    try:assert owner.forward(info) is None
    finally:monitor.close()
    assert len(dispatch)==1 and events==[]
    _,private,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    prepared=evidence_contract('sglang_owned_input_cohort_selection_bind',prepared,{'0-before':scope})
    dispatch[0]['scope_sha256']=sha256_hex(canonical_json(scope))
    _,receipt=evidence_contract('sglang_owned_sampling_session_prepare',prepared,tool_id=3)
    start=dict(schema=SCHEMA,profile=PROFILE,commit=sampling_source_release(version)['source_commit'],
        session=receipt['session'],input_session=receipt['input_session'],cohort_sha256=receipt['cohort_sha256'],
        settings_sha256=receipt['config_sha256'],sensor_sha256=receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
        writer_helper_sha256=BASE_SHA256,context=dispatch[0]['context'],producer_authenticated=False)
    middle=[('SEED_SITE',seed_site_descriptor(site)),('SEED_DISPATCH',dispatch[0])]
    if before_site:middle.reverse()
    rows=[('START',start),*middle,('END',{'reason':'SEALED'})];lines=[];previous='0'*64;stamp=0
    for seq,(name,payload) in enumerate(rows):
        stamp=max(stamp+1,payload.get('monotonic_ns',0))
        line=canonical_json(dict(seq=seq,event=name,monotonic_ns=stamp,previous_sha256=previous,payload=payload))+b'\n'
        lines.append(line);previous=sha256_hex(line)
    if before_site:
        with pytest.raises(ValueError,match='DISPATCH_CONTEXT_INVALID'):
            parse_sampling_recording(b''.join(lines),receipt=receipt,prepared=prepared)
    else:
        _,summary=parse_sampling_recording(b''.join(lines),receipt=receipt,prepared=prepared)
        assert len(summary['seed_dispatch_review']['records'])==1 and summary['seed_helper_review']['pairs']==[]
        assert not summary['seed_dispatch_review']['seed_argument_verified'] and not summary['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_private_normal_consumer_requires_inner_argument_boundary_even_with_dispatch_metadata(version,tmp_path,monkeypatch):
    from test_native_a_sampling_seed_consumption import specimen
    from guard_sglang.native_a.sglang_reuse_a_sampling_consumption import review_sampling_normal_consumption
    plan,name,original,expected,native,capture,stop,mode=specimen(tmp_path,monkeypatch,version)
    case=native['cases'][name];case['seed_helper_candidates']=[]
    case['seed_dispatch_candidates']=[{'OWNED-EXAMPLE-dispatch-only':True,'seed_argument_verified':True}]
    digest=sha256_hex(canonical_json(case));capture=replace(capture,native_case_sha256=digest)
    stop=replace(stop,native_case_sha256=digest)
    result=review_sampling_normal_consumption(plan,name,original,expected=expected,native_review=native,
        capture=capture,stop_capture=stop,target_identity=mode)
    assert not result['source_argument_path_verified'] and not result['exposed_seed']['sampler_seed_consumption_verified']
    assert 'sampling_actual_seed_consumer_unobserved' in result['gaps']
