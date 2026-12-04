"""Saved API EXAMPLE versions remain distinct from early admission/device proof."""
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters.sglang_initialization_analysis import sglang_reuse_b_saved_pod_ready_transition as project
from tests.test_sglang_reuse_b_r30_saved_gateway import inputs as previous,ENV


def inputs(version):
    cap,target,readiness,generation=previous(version);engine=target['kubernetes']['engine'];engine['namespace']='EXAMPLE-namespace'
    cap['target_sha256']=sha256_hex(canonical_json(target));raw=canonical_json(generation['body'])
    receipt={'status':200,'response_body_sha256':sha256_hex(raw),'response_body_bytes':len(raw),'observed_at':'2026-12-03T09:00:01+00:00'}
    def pod(ready,version,time):
        return {'apiVersion':'v1','kind':'Pod','metadata':{'name':engine['pod'],'namespace':engine['namespace'],'uid':engine['pod_uid'],'resourceVersion':version},
            'spec':{'nodeName':engine['node']},'status':{'conditions':[{'type':'Ready','status':ready,'lastTransitionTime':time}],
                'containerStatuses':[{'name':engine['container'],'containerID':engine['container_id'],'imageID':engine['image_id'],
                    'restartCount':0,'state':{'running':{'startedAt':'2026-12-03T08:59:00Z'}}}]}}
    return cap,target,pod('False','10','2026-12-03T08:58:00Z'),pod('True','20','2026-12-03T09:00:00Z'),readiness,receipt,raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_saved_api_versions_and_original_response_are_partial_metadata(version):
    args=inputs(version);saved=deepcopy(args);result=project(*args,environment_ref=ENV)
    assert result['api_ready_false_to_true_observed'] is result['same_running_container'] is True
    assert result['normal_response_after_api_ready_seconds']==1
    assert result['native_and_gateway_metadata']['gateway_saved_response_bytes_match_receipt'] is True
    assert result['before_during_inference_admission_observed'] is result['whole_check_complete'] is False
    assert result['native_to_gateway_clock_mapping_verified'] is result['gpu_preparation_or_termination_verified'] is False
    assert 'EXAMPLE-PRIVATE-MUST-NOT-APPEAR' not in repr(result) and args==saved


@pytest.mark.parametrize('boundary',['container','running-start','resource-version','ready-value','native-source'])
def test_identity_version_or_native_source_mismatch_is_not_a_startup_transition(boundary):
    args=inputs('0.5.23');cap,target,before,after,ready,receipt,raw=args
    if boundary=='container':after['status']['containerStatuses'][0]['containerID']='EXAMPLE-other'
    elif boundary=='running-start':after['status']['containerStatuses'][0]['state']['running']['startedAt']='2026-12-03T09:00:00Z'
    elif boundary=='resource-version':after['metadata']['resourceVersion']=before['metadata']['resourceVersion']
    elif boundary=='ready-value':before['status']['conditions'][0]['status']='True'
    else:cap['installed_source_comparisons'][0]['source_bytes_match']=False
    with pytest.raises(ValueError,match='UNVERIFIED'):project(*args,environment_ref=ENV)


def test_api_ready_transition_does_not_imply_active_policy():
    args=inputs('0.5.22');args[4]['body']['policy']['gateway_active']=False
    result=project(*args,environment_ref=ENV)
    assert result['api_ready_false_to_true_observed'] is True and result['saved_default_policy_state_observed'] is False
    assert result['actual_service_admission_verified'] is result['whole_check_complete'] is False
