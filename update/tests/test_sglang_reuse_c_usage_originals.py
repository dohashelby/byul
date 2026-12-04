"""Existing receiver formats, CPU bytes only; never an engine sender substitute."""
import json

import pytest

from guard.adapters.sglang_usage_network_delivery import project_originals
from guard.models import canonical_json,sha256_hex
from guard.executors.usage_report import START_SCHEMA,RECEIPT_SCHEMA
from tools import sglang_reuse_c_usage_originals as collector


def example(version='0.5.23'):
    sink='http://byul-usage-receiver.serving-lab.svc.cluster.local:8090/reports'
    policy={'usage_allowed':True,'usage_report_paths':['/var/lib/byul-test-usage/events.jsonl'],
        'usage_settings_fresh_process':True,'allowed_usage_fields':['engine','engine_version','request_count'],
        'allowed_usage_sinks':[sink]}
    payload=canonical_json({'engine':'sglang','engine_version':version,'request_count':1})
    receipt={'schema':RECEIPT_SCHEMA,'received_monotonic_ns':123,'sink':sink,
             'fields':['engine','engine_version','request_count'],'bytes':len(payload)}
    digest={'received_monotonic_ns':123,'payload_sha256':sha256_hex(payload)}
    return dict(version=version,namespace='serving-lab',allowed_policy=policy,
        receipts_raw=canonical_json({'schema':START_SCHEMA})+b'\n'+canonical_json(receipt)+b'\n',
        digests_raw=canonical_json(digest)+b'\n',sender_payloads={sha256_hex(payload):payload})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_receipt_digest_and_exact_supplied_payload_join_without_sender_promotion(version):
    values=example(version);result=project_originals(**values)
    assert result['receiver_pairs_correlated']==result['supplied_payloads_correlated']==1
    assert result['receiver_pairs'][0]['supplied_payload_original_correlated']
    assert all(result[k] is False for k in ['engine_sender_verified','sender_success_verified',
        'independent_receipt_verified','forbidden_usage_enforcement_verified','producer_authenticated','whole_scope_complete'])
    assert 'actual_sglang_payload_send_producer_missing' in result['gaps']


def test_missing_empty_and_partial_originals_remain_distinct_and_never_prove_silence():
    values=example()
    missing=project_originals(**{**values,'receipts_raw':None,'digests_raw':None,'sender_payloads':None})
    empty=project_originals(**{**values,'receipts_raw':b'','digests_raw':b'','sender_payloads':{}})
    assert all(missing['input_missing'].values()) and not any(empty['input_missing'].values())
    assert not missing['forbidden_usage_enforcement_verified'] and not empty['forbidden_usage_enforcement_verified']
    partial=project_originals(**{**values,'digests_raw':b''})
    assert partial['receiver_pairs_correlated']==0 and 'receiver_receipt_digest_partner_missing' in partial['gaps']


@pytest.mark.parametrize('change',['duplicate-time','wrong-sink','wrong-field','wrong-version','incomplete'])
def test_ambiguous_or_incompatible_originals_cannot_join(change):
    values=example()
    if change=='duplicate-time':values['digests_raw']*=2
    elif change in {'wrong-sink','wrong-field'}:
        receipt=json.loads(values['receipts_raw'].splitlines()[1])
        if change=='wrong-sink':receipt['sink']='http://other.serving-lab.svc/reports'
        else:receipt['fields']=['engine','engine_version','prompt']
        values['receipts_raw']=values['receipts_raw'].splitlines()[0]+b'\n'+canonical_json(receipt)+b'\n'
    elif change=='wrong-version':values['version']='0.5.22'
    else:values['digests_raw']=values['digests_raw'].rstrip(b'\n')
    with pytest.raises(ValueError):project_originals(**values)


def test_existing_candidate_attempt_notifications_do_not_become_payload_or_send_proof():
    values=example()
    attempt={'attempt_notification_only':True,'connection_succeeded_verified':False,
             'report_purpose_verified':False,'payload_fields_verified':False}
    candidate={'profile':'candidate-usage-network-metadata/1','check_id':'OBS-04',
        'environment_sha256':'a'*64,'target_sha256':'b'*64,'native_producer_registered':False,'runtime_qualified':False,
        'native':{'data_origin':'EXAMPLE','projection':{'schema':'guard-sglang-usage-network-candidate-collection/1',
            'usage_send_sensor_available':False,'actual_report_payload_fields_verified':False,
            'recordings':[{'summary':{'network_attempts':[attempt]}}]}}}
    result=project_originals(**values,sender_candidate=candidate,expected_environment_sha256='a'*64,expected_target_sha256='b'*64)
    assert result['candidate']['network_attempt_notifications']==1 and not result['engine_sender_verified']
    assert result['data_origin']=='EXAMPLE'
    candidate['native']['projection']['recordings'][0]['summary']['network_attempts'][0]['connection_succeeded_verified']=True
    with pytest.raises(ValueError):project_originals(**values,sender_candidate=candidate,expected_environment_sha256='a'*64,expected_target_sha256='b'*64)


def test_same_json_values_with_different_wire_bytes_do_not_silently_match():
    values=example()
    original=next(iter(values['sender_payloads'].values()))
    different=json.dumps(json.loads(original),indent=1).encode()
    values['sender_payloads']={sha256_hex(different):different}
    result=project_originals(**values)
    assert result['receiver_pairs_correlated']==1 and result['supplied_payloads_correlated']==0
    assert 'receiver_payload_sender_original_missing' in result['gaps']
    assert not result['engine_sender_verified']


@pytest.mark.parametrize('native', [None, {'projection': {
    'schema': 'guard-sglang-usage-network-candidate-collection/1',
    'usage_send_sensor_available': False,
    'actual_report_payload_fields_verified': False,
    'recordings': [{'summary': None}],
}}])
def test_incomplete_candidate_is_reported_as_invalid_evidence(native):
    candidate = {
        'profile': 'candidate-usage-network-metadata/1', 'check_id': 'OBS-04',
        'environment_sha256': 'a'*64, 'target_sha256': 'b'*64,
        'native_producer_registered': False, 'runtime_qualified': False, 'native': native,
    }
    with pytest.raises(ValueError, match='SGLANG_USAGE_CANDIDATE_SCOPE_INVALID'):
        project_originals(**example(), sender_candidate=candidate,
                          expected_environment_sha256='a'*64, expected_target_sha256='b'*64)


def test_repeated_equal_payloads_do_not_prove_distinct_engine_send_attempts():
    values=example()
    receipt=json.loads(values['receipts_raw'].splitlines()[1]);receipt['received_monotonic_ns']=124
    digest=json.loads(values['digests_raw']);digest['received_monotonic_ns']=124
    values['receipts_raw']+=canonical_json(receipt)+b'\n'
    values['digests_raw']+=canonical_json(digest)+b'\n'
    result=project_originals(**values)
    assert result['receiver_pairs_correlated']==result['supplied_payloads_correlated']==2
    assert not result['sender_success_verified'] and not result['independent_receipt_verified']
    assert 'independent_send_receive_attempt_binding_missing' in result['gaps']


def test_cli_collects_only_pinned_local_originals_and_preserves_existing_output(tmp_path):
    values=example();policy={'scope':{'environment':'S','region':'ap-northeast-2','strict_gateway':True,
        'namespace':'serving-lab','versions':{'candidate':'0.5.23'},'environment_refs':{'candidate':{'sha256':'a'*64}}},
        'policy_values':{'OBS-05':values['allowed_policy']}}
    raw=canonical_json(policy);(tmp_path/'policy.json').write_bytes(raw)
    code='EXAMPLE-not-executed'
    manifest={'metadata':{'namespace':'serving-lab'},'spec':{'containers':[{'command':['python3','-I','-S','-B','-c',code,'0.5.23']}]}}
    manifest_raw=canonical_json(manifest);(tmp_path/'candidate-usage-receiver-pod.json').write_bytes(manifest_raw)
    plan={'schema':'byul-env-s-owned-usage-receiver/1','policy_sha256':sha256_hex(raw),
        'source_sha256':sha256_hex(code.encode()),'sha256_by_file':{'candidate-usage-receiver-pod.json':sha256_hex(manifest_raw)}}
    (tmp_path/'plan.json').write_bytes(canonical_json(plan))
    inputs={'policy_path':str(tmp_path/'policy.json'),'policy_sha256':sha256_hex(raw),
        'receiver_plan_path':str(tmp_path/'plan.json'),'receiver_plan_sha256':sha256_hex(canonical_json(plan)),
        'side':'candidate','sender_candidate_path':None,'sender_candidate_sha256':None,'expected_target_sha256':None,
        'sender_payload_files':None}
    for name,key in [('receipts','receipts_raw'),('digests','digests_raw')]:
        (tmp_path/name).write_bytes(values[key]);inputs[name+'_path']=str(tmp_path/name);inputs[name+'_sha256']=sha256_hex(values[key])
    declaration=tmp_path/'inputs.json';declaration.write_bytes(canonical_json(inputs));out=tmp_path/'review.json'
    args=['--inputs',str(declaration),'--inputs-sha256',sha256_hex(declaration.read_bytes()),'--out',str(out)]
    result=collector.main(args)
    assert result['receiver_pairs_correlated']==1 and not result['actual_receiver_deployment_verified']
    with pytest.raises(FileExistsError):collector.main(args)
