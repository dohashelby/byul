"""Saved normal EXAMPLE metadata comparisons, no requests or target execution."""
from copy import deepcopy

import pytest

from guard.adapters.sglang_initialization_analysis import sglang_reuse_b_saved_gateway_readiness as project
from guard.models import canonical_json,sha256_hex
from tests.test_sglang_reuse_b_r29_normal_inventory import stage_capture,ENV


def inputs(version):
    _,capture=stage_capture(version)
    worker=capture['projection']['recordings'][0]['summary']
    worker['calls']=[c for c in worker['calls'] if c['point'] not in
        {'engine._wait_for_scheduler_ready','TokenizerManager.is_ready'}]
    engine={'pod':'EXAMPLE-engine','pod_uid':'EXAMPLE-uid','node':'EXAMPLE-node','container':'engine',
        'container_id':'EXAMPLE-container','restart_count':0,'image_id':'registry/EXAMPLE@sha256:'+'a'*64}
    target={'environment_ref':ENV,'kubernetes':{'engine':engine},
        'engine':{'image_digest':'different-name/EXAMPLE@sha256:'+'a'*64}}
    capture['target_sha256']=sha256_hex(canonical_json(target))
    capture['installed_source_comparisons']=[{'source_bytes_match':True} for _ in range(2)]
    capture['bootstrap_asset_comparisons']=[{'asset_bytes_match':True,'private_key_metadata_match':True,'mount_readonly':True} for _ in range(2)]
    current={k:v for k,v in engine.items() if k!='image_id'};current['image_digest']='sha256:'+'a'*64
    ready={'http_status':200,'body':{'status':'ok','target':{'registration':'ok',
        'verification':{'state':'ok','last_confirmed_at':'2026-12-03T09:00:00+00:00'},'instance':{'current':current}},
        'observation_session_id':'EXAMPLE-session','run_id':'EXAMPLE-run',
        'auth':{'credential':'EXAMPLE-PRIVATE-MUST-NOT-APPEAR'},'backend':{'credential':'EXAMPLE-PRIVATE-MUST-NOT-APPEAR'},
        'policy':{'loaded':True,'gateway_active':True,'profile':'default'}}}
    generated={'http_status':200,'observed_at':'2026-12-03T09:00:01+00:00','wall_ms':3000,
        'body':{'id':'EXAMPLE-PRIVATE-MUST-NOT-APPEAR','model':'EXAMPLE-PRIVATE-MUST-NOT-APPEAR',
            'choices':[{'message':{'content':'EXAMPLE-PRIVATE-MUST-NOT-APPEAR'}}]}}
    return capture,target,ready,generated


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_saved_target_and_normal_success_are_separate_from_request_clock_and_policy(version):
    args=inputs(version);before=deepcopy(args)
    result=project(*args,environment_ref=ENV)
    assert result['source_bound_startup_parent_chain_observed'] is True
    assert result['startup_target_and_gateway_ready_instance_match'] is True
    assert result['gateway_readiness_http_200_observed'] is True
    assert result['normal_generation_http_200_shape_observed'] is True
    assert result['saved_utc_label_order_observed'] is True
    for k in ['gateway_strict_policy_route_verified','generation_request_instance_lineage_verified',
        'native_to_gateway_clock_mapping_verified','before_during_policy_trials_verified',
        'generation_observed_at_semantics_verified','actual_service_admission_verified',
        'gpu_preparation_or_termination_verified','whole_check_complete']:
        assert result[k] is False
    assert 'EXAMPLE-PRIVATE-MUST-NOT-APPEAR' not in repr(result)
    assert args==before


@pytest.mark.parametrize('field',['pod_uid','container_id','restart_count','image_digest'])
def test_different_saved_instance_is_not_joined(field):
    args=inputs('0.5.23');current=args[2]['body']['target']['instance']['current']
    current[field]=1 if field=='restart_count' else 'EXAMPLE-other'
    result=project(*args,environment_ref=ENV)
    assert result['startup_target_and_gateway_ready_instance_match'] is False
    assert result['normal_generation_http_200_shape_observed'] is True
    assert 'gateway_readiness_target_instance_unverified' in result['gaps']


@pytest.mark.parametrize('case',['source-comparison','asset-comparison','physical-binding','target-hash','unsealed'])
def test_original_binding_source_and_seal_boundaries_remain_required(case):
    args=inputs('0.5.23');cap=args[0]
    if case=='source-comparison':cap['installed_source_comparisons'][0]['source_bytes_match']=False
    elif case=='asset-comparison':cap['bootstrap_asset_comparisons'][1]['asset_bytes_match']=False
    elif case=='physical-binding':cap['projection']['recordings'][-1]['summary']['physical_process_binding_verified']=False
    elif case=='target-hash':cap['target_sha256']='b'*64
    else:cap['projection']['sealed_observer_files_collected']=False
    with pytest.raises(ValueError,match='UNVERIFIED'):project(*args,environment_ref=ENV)


@pytest.mark.parametrize('case',['no-timestamps','unordered-timestamps','naive-timestamps','no-generation','no-startup-chain'])
def test_missing_normal_evidence_stays_partial_without_clock_inference(case):
    args=inputs('0.5.22')
    if case=='no-timestamps':args[3].pop('observed_at')
    elif case=='unordered-timestamps':args[3]['observed_at']='2026-12-02T09:00:00+00:00'
    elif case=='naive-timestamps':args[3]['observed_at']='2026-12-03T09:00:00'
    elif case=='no-generation':args[3].pop('body')
    else:args[0]['projection']['recordings'][0]['summary']['calls']=[]
    result=project(*args,environment_ref=ENV)
    if case.endswith('timestamps'):assert result['saved_utc_labels'] is None
    if case=='no-generation':assert not result['normal_generation_http_200_shape_observed']
    if case=='no-startup-chain':assert not result['source_bound_startup_parent_chain_observed']
    assert result['native_to_gateway_clock_mapping_verified'] is result['whole_check_complete'] is False


@pytest.mark.parametrize('case',['normal','other-receipt-id','other-instance','body-receipt-mismatch','other-session','no-native-assignment'])
def test_saved_gateway_audit_pair_is_independent_of_missing_native_assignment(case):
    args=inputs('0.5.23');body=args[3]['body'];raw=canonical_json(body)
    receipt={'status':200,'response_body_bytes':len(raw),'response_body_sha256':sha256_hex(raw),
        'gateway_request_ids':['EXAMPLE-private-request-id']}
    engine=args[1]['kubernetes']['engine']
    target={k:engine[k] for k in ('pod_uid','container_id','restart_count')};target['image_digest']='sha256:'+'a'*64
    rows=[{'phase':phase,'route':'POST /v1/chat/completions','request_id':'EXAMPLE-private-request-id',
        'target':dict(target),'observation_session_id':'EXAMPLE-session','run_id':'EXAMPLE-run',
        'http_start_status':None if phase=='started' else 200,
        'final_outcome':None if phase=='started' else 'completed'} for phase in ('started','final')]
    if case=='other-receipt-id':receipt['gateway_request_ids']=['EXAMPLE-other']
    elif case=='other-instance':rows[-1]['target']['container_id']='EXAMPLE-other'
    elif case=='body-receipt-mismatch':receipt['response_body_sha256']='b'*64
    elif case=='other-session':rows[-1]['observation_session_id']='EXAMPLE-other'
    result=project(*args,environment_ref=ENV,response_receipt=receipt,response_bytes=raw,scoped_records=rows)
    assert result['gateway_saved_request_target_lineage_observed'] is (case in {'normal','no-native-assignment'})
    assert result['generation_request_instance_lineage_verified'] is result['actual_service_admission_verified'] is False
    assert 'gateway_native_assignment_lineage_unverified' in result['gaps']
    assert 'EXAMPLE-private-request-id' not in repr(result) and 'EXAMPLE-PRIVATE-MUST-NOT-APPEAR' not in repr(result)
