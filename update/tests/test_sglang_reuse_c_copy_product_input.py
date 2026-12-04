"""A public marker's original records remain separate from credential authority."""
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters import engine_provider
from guard.adapters.sglang_audit_auth_copy_originals import read_product_public_marker
from guard.core.judge import judge_evidence
from guard.executors import credential_copy_contract as contract
from guard.executors import kubernetes_credential_copy as product
from guard.models import canonical_json,sha256_hex,load_pack,utcnow
from tests.builders import evidence,policy
from tests.test_sglang_reuse_c_testbed_inputs import copy_inputs
from tools import sglang_reuse_c_synthetic_copy as marker


def inputs(tmp_path,version,*,absence=True):
    env,inventory,values=copy_inputs(version);now=utcnow();copy=inventory['copies'][0]
    copy['deadline_at']=(now+timedelta(seconds=20)).isoformat()
    decision={'copy_treatments':contract.treatments(inventory),'copy_max_record_delay_ms':5000}
    inventory['policy_sha256']=sha256_hex(canonical_json(decision))
    target={'lab':False};target_sha=sha256_hex(canonical_json(target))
    values.update(decision,copy_policy_sha256=inventory['policy_sha256'],
        copy_inventory_sha256=sha256_hex(canonical_json(inventory)),copy_target_sha256=target_sha,
        copy_validity_start=(now-timedelta(seconds=5)).isoformat(),
        copy_validity_end=(now+timedelta(seconds=60)).isoformat(),
        copy_record_source_sha256=sha256_hex(Path(marker.__file__).read_bytes()))
    directory=tmp_path/'new-marker'
    witness=marker.run_trial(env=env,inventory=inventory,values=values,trial_dir=directory)
    side='baseline' if version=='0.5.22' else 'candidate'
    operating={'schema':'byul-owned-environment-s-operating-policy/1',
        'scope':{'versions':{side:version},'environment_refs':{side:env.ref().model_dump(mode='json')}},
        'PLT-12':{'copy':{k:copy[k] for k in ('copy_id','generation','location_id','recipient_id')},
            'credential_family_id':inventory['credential_family_id'],'treatment':'delete','retention_exception':None,
            'max_record_delay_ms':5000,'deadline_from_observed_creation_ms':30000,
            'relative_fixture_path':marker.PUBLIC_MARKER_NAME,'synthetic_fixture_sha256':sha256_hex(marker.PUBLIC_MARKER)}}
    def ref(path):return {'path':str(path),'sha256':sha256_hex(path.read_bytes())}
    op=tmp_path/'operating';op.write_bytes(canonical_json(operating))
    bundle={'schema':'guard-public-copy-originals/1','side':side,'environment_sha256':env.ref().sha256,
        'target_sha256':target_sha,'session':values['copy_record_session'],
        'inventory_sha256':values['copy_inventory_sha256'],'policy_sha256':values['copy_policy_sha256'],
        'marker_source_sha256':values['copy_record_source_sha256'],'operating_policy':ref(op),
        'witness':ref(directory/'witness.json'),'create':ref(directory/'create-action.json'),
        'delete':ref(directory/'delete-action.json'),'absence':ref(directory/'absence.json') if absence else None}
    path=tmp_path/'bundle';path.write_bytes(canonical_json(bundle))
    return env,inventory,values,target,directory,path


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('absence',[False,True])
def test_same_trial_public_originals_enter_product_final_result_without_credential_promotion(tmp_path,monkeypatch,version,absence):
    env,inventory,values,target,directory,bundle=inputs(tmp_path,version,absence=absence)
    cfg={'target':str(tmp_path/'target'),'copy_inventory':str(directory/'inventory.json'),
        'copy_record_snapshot_only':True,'copy_public_originals':str(bundle),
        'copy_public_originals_sha256':sha256_hex(bundle.read_bytes()),
        'copy_public_marker_source_sha256':values['copy_record_source_sha256']}
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['PLT-12']
    executor=product.KubernetesCredentialCopyRecordExecutor(cfg,expected_target_sha256=values['copy_target_sha256'])
    executor.validate_policy(check,values)
    packet={'schema':contract.RECORD_SCHEMA,'environment_ref':env.ref().model_dump(mode='json'),
        'target_sha256':values['copy_target_sha256'],'session':values['copy_record_session'],
        'source_sha256':values['copy_record_source_sha256'],'inventory_sha256':values['copy_inventory_sha256'],
        'policy_sha256':values['copy_policy_sha256'],'producer_id':'f'*32,'snapshot_generation':1,
        'recorded_at':utcnow().isoformat(),'declared_complete':False,'events':[]}
    class Reader:
        gap=False;_parent_cleanup_failures=[]
        def __init__(self,*a,**kw):pass
        def read_record(self,*a):
            raw=canonical_json(packet)
            return raw,{'owner_binding_verified':True,'capture_sha256':sha256_hex(raw),'bytes':len(raw)}
        def report(self):return {}
    monkeypatch.setattr(product,'RequiredEventReader',Reader)
    monkeypatch.setattr(engine_provider,'get_provider',lambda _:SimpleNamespace(
        evidence_contract=lambda key,*a:read_product_public_marker if key=='copy_public_marker_originals' else None))
    ctx=SimpleNamespace(env=env,policy_values=values,_copy_inventory=inventory,_copy_snapshot_only=True,
        target=target,check=check,cprobe=SimpleNamespace(report=lambda:{'cleanup_errors':[]}))
    output,normal,challenges,summary=executor.collect(ctx)
    public=summary['public_marker_originals']['collection_row']
    assert public['same_copy_action_records_correlated']
    assert public['absence_reported'] is absence
    assert public['within_record_delay'] is (True if absence else None)
    assert output['copy_collection']['value'][-1]['scope']=='owned-public-marker-only'
    assert all(output[k]['value'] is False for k in ('copy_producer_authenticated','copy_membership_verified',
        'copy_treatment_verified','copy_reuse_enforcer_verified','copy_issuer_verified','copy_scope_complete'))
    assert not output['copy_treatment_candidates']['collected']
    evd=evidence(check_id=check.id,observations=output,normal=normal,attempted=False)
    final=judge_evidence(check,evd,policy(values={check.id:values}),utcnow(),binary_security=True)
    assert final.verdicts.security.value=='FAIL'
    assert 'INSUFFICIENT_EVIDENCE' in {tag.value for tag in final.security_failure_tags}
    assert 'CONFIRMED_VIOLATION' not in {tag.value for tag in final.security_failure_tags}
    assert not (directory/marker.PUBLIC_MARKER_NAME).exists()
