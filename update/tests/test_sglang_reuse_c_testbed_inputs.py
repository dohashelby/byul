"""Synthetic single-owner/internal-sink/public-file trial; no network or engine."""
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

import pytest

from guard.models import canonical_json,sha256_hex,utcnow
from guard.executors import credential_copy_contract as contract
from guard.executors.usage_report import RECEIPT_SCHEMA
from tests.test_sglang_reuse_c_offline_inputs import env_for
from tests.test_a1_credential_copy_contract import example
from tools.sglang_reuse_c_testbed_inputs import review_stored_owner_pair,internal_usage_plan,review_internal_usage_receipt
from tools.sglang_reuse_c_synthetic_copy import run_trial
from tools import sglang_reuse_c_synthetic_copy as synthetic_copy


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_saved_same_owner_response_pair_uses_existing_engine_shape(version):
    env=env_for(version)
    body={'id':'resp_owned_test','object':'response','model':env.model.id,'status':'completed',
          'output':[],'metadata':{'guard_probe':'owned-original'}}
    args=dict(env=env,create_body=canonical_json(body),get_body=canonical_json(body),
              object_id=body['id'],api_model=env.model.id,owner_principal_sha256='a'*64,
              identity_policy_sha256='b'*64,create_status=200,get_status=200)
    report=review_stored_owner_pair(**args)
    assert report['same_response_object_shape_correlated'] and report['same_returned_content']
    assert not report['object_authorization_verified'] and not report['whole_scope_complete']
    body['id']='resp_unrelated'
    with pytest.raises(ValueError):review_stored_owner_pair(**{**args,'get_body':canonical_json(body)})


def usage(version='0.5.23'):
    current={'usage_allowed':False,'usage_report_paths':['/tmp/test-count.jsonl'],'usage_settings_fresh_process':True}
    policy={**current,'usage_allowed':True,'allowed_usage_fields':['request_count'],
            'allowed_usage_sinks':['http://usage-test.serving-lab.svc.cluster.local/count']}
    bindings={policy['allowed_usage_sinks'][0]:{'owner_sha256':'a'*64,'deployment_sha256':'b'*64}}
    return dict(env=env_for(version),namespace='serving-lab',current_policy=current,
                variant_policy=policy,sink_bindings=bindings)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_count_only_single_internal_policy_and_existing_receipt_keep_limits(version):
    values=usage(version); before=deepcopy(values['current_policy'])
    plan=internal_usage_plan(**values)
    raw=canonical_json({'schema':RECEIPT_SCHEMA,'received_monotonic_ns':1,
        'sink':values['variant_policy']['allowed_usage_sinks'][0],'fields':['request_count'],
        'bytes':len(canonical_json({'request_count':1}))})+b'\n'
    receipt=review_internal_usage_receipt(plan,raw)
    assert receipt['declared_receipt_fields_and_length_match'] and not receipt['same_payload_verified']
    assert values['current_policy']==before and not plan['transmission_enabled']
    assert not plan['engine_usage_generation_verified'] and not receipt['whole_scope_complete']


@pytest.mark.parametrize('change',['external','other-namespace','sensitive-field','two-sinks'])
def test_testbed_scope_rejects_unapproved_destination_or_field(change):
    values=usage()
    if change=='external':values['variant_policy']['allowed_usage_sinks']=['https://example.invalid/count']
    elif change=='other-namespace':values['variant_policy']['allowed_usage_sinks']=['http://sink.other.svc/count']
    elif change=='sensitive-field':values['variant_policy']['allowed_usage_fields']=['prompt']
    else:values['variant_policy']['allowed_usage_sinks']*=2
    with pytest.raises(ValueError):internal_usage_plan(**values)


def copy_inputs(version):
    env=env_for(version);inventory,values,_,_=example()
    policy={'copy_treatments':contract.treatments(inventory),'copy_max_record_delay_ms':300000}
    policy_sha=sha256_hex(canonical_json(policy)); inventory['policy_sha256']=policy_sha
    values.update(policy,copy_policy_sha256=policy_sha,copy_inventory_sha256=sha256_hex(canonical_json(inventory)),
                  copy_environment_sha256=env.ref().sha256,
                  copy_record_source_sha256=sha256_hex(Path(synthetic_copy.__file__).read_bytes()))
    return env,inventory,values


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_public_marker_inventory_create_delete_same_file_only(tmp_path,version):
    env,inventory,values=copy_inputs(version)
    before=deepcopy(inventory); directory=tmp_path/'new-trial'
    report=run_trial(env=env,inventory=inventory,values=values,trial_dir=directory)
    assert report['actual_local_marker_membership_observed'] and report['actual_local_marker_delete_observed']
    assert report['original_review']['copies'][0]['same_copy_action_records_correlated']
    assert not report['credential_treatment_verified'] and not report['whole_scope_complete']
    assert not (directory/'synthetic-copy.txt').exists() and inventory==before
    assert all((directory/n).is_file() for n in ['inventory.json','create-action.json','delete-action.json','witness.json'])
    with pytest.raises(FileExistsError):run_trial(env=env,inventory=inventory,values=values,trial_dir=directory)


def test_expired_trial_creates_no_file_and_existing_directory_is_preserved(tmp_path):
    env,inventory,values=copy_inputs('0.5.23')
    directory=tmp_path/'existing';directory.mkdir(); marker=directory/'unrelated.txt';marker.write_text('preserve')
    with pytest.raises(FileExistsError):run_trial(env=env,inventory=inventory,values=values,trial_dir=directory)
    assert marker.read_text()=='preserve'
    inventory['copies'][0]['deadline_at']=(utcnow()-timedelta(seconds=1)).isoformat()
    policy={'copy_treatments':contract.treatments(inventory),'copy_max_record_delay_ms':300000}
    inventory['policy_sha256']=sha256_hex(canonical_json(policy))
    values.update(policy,copy_policy_sha256=inventory['policy_sha256'],copy_inventory_sha256=sha256_hex(canonical_json(inventory)))
    with pytest.raises(ValueError):run_trial(env=env,inventory=inventory,values=values,trial_dir=tmp_path/'expired')
    assert not (tmp_path/'expired').exists()


def test_unreviewed_copy_producer_pin_creates_no_trial(tmp_path):
    env,inventory,values=copy_inputs('0.5.23')
    values['copy_record_source_sha256']='f'*64
    with pytest.raises(ValueError,match='EXACT_POLICY_REQUIRED'):
        run_trial(env=env,inventory=inventory,values=values,trial_dir=tmp_path/'wrong-source')
    assert not (tmp_path/'wrong-source').exists()
