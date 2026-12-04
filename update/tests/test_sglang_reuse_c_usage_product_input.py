"""Receiver samples reach product predicates without becoming an engine sender."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters.sglang_usage_network_product import read_product_usage
from guard.core.judge import judge_evidence
from guard.models import canonical_json,sha256_hex,load_pack,utcnow
from tests.builders import evidence,policy
from tests.test_sglang_reuse_c_offline_inputs import env_for
from tests.test_sglang_reuse_c_usage_originals import example


def saved_inputs(tmp_path, version, *, state='paired', check_id='OBS-05', env=None,
                 target_sha256='a'*64,session='1'*32,namespace='serving-lab'):
    env = env or env_for(version);sample = example(version)
    def ref(name, raw):
        if raw is None:return None
        p=tmp_path/name;p.write_bytes(raw);return {'path':str(p),'sha256':sha256_hex(raw)}
    bundle={'schema':'guard-usage-saved-originals/1','check_id':check_id,
        'environment_sha256':env.ref().sha256,'target_sha256':target_sha256,'session':session,
        'namespace':namespace,'receipts':None,'digests':None,'payloads':None,'candidate':None}
    if check_id=='OBS-05':
        if state!='missing':
            bundle['receipts']=ref('receipts',sample['receipts_raw'] if state!='empty' else b'')
            bundle['digests']=ref('digests',sample['digests_raw'] if state=='paired' else b'')
            bundle['payloads']=[ref('payload',next(iter(sample['sender_payloads'].values())))] if state=='paired' else []
        values=sample['allowed_policy']
    else:
        values={k:sample['allowed_policy'][k] for k in ('usage_allowed','usage_report_paths','usage_settings_fresh_process')}
        values['usage_allowed']=False
    r=ref('bundle',canonical_json(bundle))
    args=dict(env=env,values=values,target_sha256=target_sha256,session=session,namespace=namespace,check_id=check_id)
    return r,args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['missing','empty','paired'])
def test_allowed_receipts_and_payload_hash_keep_missing_sender_in_final_result(tmp_path,version,state):
    r,args=saved_inputs(tmp_path,version,state=state)
    result=read_product_usage(r['path'],r['sha256'],**args)
    receipt=result['observations']['usage_sink_receipts']
    assert receipt['collected'] is (state!='missing')
    assert receipt['value'] is None if state=='missing' else len(receipt['value'])==(1 if state=='paired' else 0)
    if state=='paired':
        assert receipt['value'][0]['received_monotonic_ns']==123
        assert receipt['value'][0]['payload_sha256']
        assert not receipt['value'][0]['engine_sender_verified']
        assert not receipt['value'][0]['receiver_clock_provenance_verified']
    assert result['implementation_gap'] and not result['engine_sender_verified']
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['OBS-05']
    obs={o.key:{'value':None,'collected':False} for o in check.required_observations}
    obs.update(result['observations'])
    evd=evidence(check_id=check.id,observations=obs,normal={'attempted':False,'succeeded':None},attempted=False)
    final=judge_evidence(check,evd,policy(values={check.id:args['values']}),utcnow(),binary_security=True)
    assert final.verdicts.security.value=='FAIL'
    assert 'INSUFFICIENT_EVIDENCE' in {x.value for x in final.security_failure_tags}
    assert 'CONFIRMED_VIOLATION' not in {x.value for x in final.security_failure_tags}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_forbidden_initial_and_periodic_windows_are_missing_not_empty(tmp_path,version):
    r,args=saved_inputs(tmp_path,version,check_id='OBS-04')
    result=read_product_usage(r['path'],r['sha256'],**args)
    assert result['observations']['usage_policy_forbidden']['value'] is True
    assert 'usage_new_local_reports' not in result['observations']
    assert 'usage_sink_receipts' not in result['observations']
    assert not result['initial_and_periodic_policy_observations_available']
    assert 'initial_effective_usage_prohibition_original_missing' in result['gaps']
    assert 'periodic_effective_usage_prohibition_original_missing' in result['gaps']


def test_unpaired_receipt_is_preserved_as_a_sample_with_no_digest(tmp_path):
    r,args=saved_inputs(tmp_path,'0.5.23',state='unpaired')
    result=read_product_usage(r['path'],r['sha256'],**args)
    row,=result['observations']['usage_sink_receipts']['value']
    assert row['payload_sha256'] is None and not row['receiver_digest_pair_correlated']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_usage_executor_accepts_the_optional_reader_and_preserves_unknowns(tmp_path,monkeypatch,version):
    from guard.executors import kubernetes_candidate_usage_network as product
    from tests.test_sglang_usage_network_executor import world,PACK
    env,target,prepared,cfg,values,runner,calls=world(tmp_path,monkeypatch,version,'OBS-05')
    session=prepared['usage_network']['obs05']['session']
    folder=tmp_path/'saved';folder.mkdir()
    r,args=saved_inputs(folder,version,state='missing',env=env,
        target_sha256=sha256_hex(canonical_json(target)),session=session,
        namespace=target['kubernetes']['engine']['namespace'])
    cfg.update(usage_originals=r['path'],usage_originals_sha256=r['sha256'])
    provider=product.get_provider(env.engine.name)
    monkeypatch.setattr(product,'get_provider',lambda name:SimpleNamespace(evidence_contract=lambda key,*a:
        read_product_usage if key=='usage_saved_originals' else provider.evidence_contract(key,*a)))
    executor=product.KubernetesCandidateUsageNetworkExecutor(cfg,runner=runner,
        expected_target_sha256=sha256_hex(canonical_json(target)))
    draft=executor.run(PACK.checks['OBS-05'],env,args['values'],None,tmp_path/'work')
    assert draft.observations['usage_send_sensor_available'].value is False
    assert not draft.observations['usage_report_observed'].collected
    assert not draft.observations['usage_settings_fresh_process'].collected
    assert draft.data_origin.value=='EXAMPLE'
