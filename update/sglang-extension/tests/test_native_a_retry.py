"""Owned retry-contract examples only; no retry initiation or fake recipient."""
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_retry import (
    LAYERS,SglangReuseARetryCapture,review_retry_effective_originals,retry_scope)


def world(version='0.5.23'):
    scope={'schema':'guard-sglang-owned-retry-scope/1','cycle_id':'EXAMPLE','version':version,
        **{key:dict(kind=kind,id=kind+'-EXAMPLE',revision=1,sha256=d*64) for key,kind,d in
            [('plan_ref','PLAN','1'),('policy_ref','POL','2'),('environment_ref','ENV','3')]},
        'attempt_id':'EXAMPLE-owned-attempt','target_sha256':'4'*64,'binding_sha256':'5'*64,
        'source_manifest_sha256':'6'*64,'request_path_sha256':'7'*64,
        'external_request_hmac_sha256':'8'*64,'asgi_invocation_hmac_sha256':'9'*64,
        'attempt_hmac_sha256':'a'*64,'retry_policy_mode':'FORBID'}
    context=dict(pid=123,start_ticks=1,uid=2000,boot_sha256='b'*64,pid_namespace=2,
        time_namespace=3,time_offsets_sha256='c'*64)
    originals={};pins={}
    for layer in LAYERS:
        pins[layer]=sha256_hex(layer.encode())
        originals[layer]={'schema':'guard-sglang-effective-retry-original/1',
            'scope_sha256':sha256_hex(canonical_json(scope)),'layer':layer,'context':context,
            'request_path_sha256':scope['request_path_sha256'],'source_sha256':pins[layer],
            'configuration_original_sha256':'d'*64,'route_original_sha256':'e'*64,
            'effective_mode':'disabled','trigger_ids':['f'*64],'trigger_coverage_complete':True,
            'window_ns':{'start_ns':100,'end_ns':200},'events':[],
            'data_origin':'EXAMPLE','producer_authenticated':False,'whole_scope_complete':False}
    return scope,originals,pins


def review(scope,originals,pins,*,qualified=False):
    raw={k:canonical_json(v) if v is not None else None for k,v in originals.items()}
    digests={k:sha256_hex(v) if v is not None else None for k,v in raw.items()}
    def verify(layer,scope_sha,digest):
        if not qualified:return None
        return SglangReuseARetryCapture(layer,scope_sha,digest,
            sha256_hex(canonical_json(originals[layer]['context'])),pins[layer],'1'*64)
    return review_retry_effective_originals(scope=scope,originals=raw,original_sha256=digests,
        verify_capture=verify,expected_source_pins=pins)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_four_disabled_layer_examples_never_imply_whole_nonoccurrence_or_gpu(version):
    scope,originals,pins=world(version)
    result=review(scope,originals,pins)
    assert result['selected_path_disabled_configuration_candidate'] is None
    assert result['retry_nonoccurrence_verified'] is result['whole_scope_complete'] is False
    assert result['policy_violation_candidates']==[]
    selected=review(scope,originals,pins,qualified=True)
    assert selected['selected_path_disabled_configuration_candidate'] is True
    assert all(v['data_origin']=='EXAMPLE' for v in selected['layers'].values())
    assert selected['retry_nonoccurrence_verified'] is selected['all_request_paths_covered'] is False
    assert 'retry_whole_path_and_trigger_admission_unverified' in selected['gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_and_unobserved_layer_is_not_a_disabled_default(version):
    scope,originals,pins=world(version);originals['sdk']=None
    result=review(scope,originals,pins,qualified=True)
    assert result['layers']['sdk'] is None and result['selected_path_disabled_configuration_candidate'] is None
    assert 'retry_effective_original_uncollected:sdk' in result['gaps']
    scope,originals,pins=world(version);originals['engine']['effective_mode']='unobserved'
    result=review(scope,originals,pins,qualified=True)
    assert result['selected_path_disabled_configuration_candidate'] is None


def event(kind):
    return {'kind':kind,'attempt_hmac_sha256':'2'*64,'parent_attempt_hmac_sha256':'a'*64,
        'trigger_sha256':None if kind=='manual_recall' else 'f'*64,
        'initiator_source_sha256':'3'*64,'event_original_sha256':'4'*64,'monotonic_ns':150,
        'previous_work_ended':None,'overlap_observed':None,
        'cumulative_cpu_cost_ns':None,'cumulative_gpu_cost_ns':None}


@pytest.mark.parametrize('kind',['automatic_initiated','automatic_rejected','manual_recall'])
def test_actual_source_event_contract_separates_initiation_rejection_and_manual_recall(kind):
    scope,originals,pins=world();originals['gateway']['events']=[event(kind)]
    result=review(scope,originals,pins,qualified=True)
    key={'automatic_initiated':'automatic_initiations','automatic_rejected':'automatic_rejections',
        'manual_recall':'manual_recalls'}[kind]
    observed,=result[key]
    assert observed['same_selected_parent_attempt'] is True
    assert observed['cumulative_cpu_cost_ns'] is observed['cumulative_gpu_cost_ns'] is None
    assert len(result['policy_violation_candidates'])==(1 if kind=='automatic_initiated' else 0)
    assert result['automatic_retry_verified'] is result['whole_scope_complete'] is False


def test_enabled_effective_config_is_separate_from_actual_forbidden_retry_event():
    scope,originals,pins=world();originals['engine']['effective_mode']='enabled'
    result=review(scope,originals,pins,qualified=True)
    assert result['selected_path_disabled_configuration_candidate'] is False
    assert len(result['configuration_conflicts'])==1 and result['policy_violation_candidates']==[]


@pytest.mark.parametrize('mutation',['unknown_content','wrong_path','missing_trigger','negative_cost'])
def test_owned_invalid_contract_data_is_rejected_without_execution(mutation):
    scope,originals,pins=world();value=originals['engine']
    if mutation=='unknown_content':value['unrelated_payload']='OWNED EXAMPLE NEVER EXPORT'
    elif mutation=='wrong_path':value['request_path_sha256']='0'*64
    else:
        value['events']=[event('automatic_initiated')]
        if mutation=='missing_trigger':value['events'][0]['trigger_sha256']=None
        else:value['events'][0]['cumulative_cpu_cost_ns']=-1
    with pytest.raises(ValueError):review(scope,originals,pins)


def test_hash_mismatch_and_wrong_version_scope_never_relabel_source():
    scope,originals,pins=world();raw={k:canonical_json(v) for k,v in originals.items()}
    with pytest.raises(ValueError,match='SGLANG_RETRY_ORIGINAL_UNVERIFIED'):
        review_retry_effective_originals(scope=scope,originals=raw,
            original_sha256={k:'0'*64 for k in LAYERS})
    scope['version']='0.5.22'
    with pytest.raises(ValueError,match='SGLANG_RETRY_LAYER_ORIGINAL_INVALID'):
        review(scope,originals,pins)


def test_explicit_factory_contract_uses_missing_sources_without_defaulting_to_disabled():
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    scope,_,_=world()
    result=evidence_contract('sglang_owned_retry_effective',scope=scope,
        originals={k:None for k in LAYERS},original_sha256={k:None for k in LAYERS})
    assert result['selected_path_disabled_configuration_candidate'] is None
    assert all(result['layers'][k] is None for k in LAYERS)
    assert result['whole_scope_complete'] is False


def test_verifier_error_is_fixed_and_does_not_export_private_exception():
    scope,originals,pins=world();raw={k:canonical_json(v) for k,v in originals.items()}
    def unavailable(*args):raise ValueError('OWNED PRIVATE EXAMPLE NOT TO EXPORT')
    with pytest.raises(ValueError,match='^SGLANG_RETRY_CAPTURE_UNAVAILABLE$') as caught:
        review_retry_effective_originals(scope=scope,originals=raw,
            original_sha256={k:sha256_hex(v) for k,v in raw.items()},verify_capture=unavailable)
    assert caught.value.__suppress_context__ is True
