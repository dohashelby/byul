"""Same-owner staging from accepted bytes to product result, CPU originals only."""
from datetime import timedelta
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters.sglang_audit_auth_stored_originals import read_product_normal
from guard.core.judge import judge_evidence
from guard.executors import kubernetes_stored_response_source as product
from guard.executors.stored_response_contract import reviewed_sources,stamp
from guard.models import canonical_json,load_pack,sha256_hex,utcnow
from tests.builders import evidence,policy
from tests.test_sglang_reuse_c_stored_lifetime import fixture,response
from tests.test_kubernetes_request_binding import target as request_binding_target
from tools.sglang_reuse_c_stored_lifetime import OwnedNormalResponseFixture
from tools import sglang_reuse_c_stored_stage as staging


def trial_inputs(tmp_path,version,*,binding_case=None,source_assessment=False,formatted_assessment=False,variant_id=None):
    _,env,scope,binding=fixture(version)
    if variant_id is not None:scope['variant_id']=variant_id
    side='baseline' if version=='0.5.22' else 'candidate'
    target=request_binding_target(env)
    api_model='owned-stage-model'
    target.update(lab=False,engine_kind='sglang',observed_version=version,
        model_mapping={'repository_id':env.model.id,'revision':env.model.revision,'api_model':api_model})
    target['engine']['image_digest']=env.engine.image_digest
    engine=target['kubernetes']['engine']
    engine.update(namespace='serving-lab',pod=scope['variant_id'],image=env.engine.image_digest,image_id=env.engine.image_digest)
    generation={'pod_uid':engine['pod_uid'],'container_id':engine['container_id'],
        'engine_image_id':engine['image_id'],'node_name':engine['node']}
    if binding_case=='missing_model_mapping':target.pop('model_mapping')
    if binding_case=='other_api_model':target['model_mapping']['api_model']='other-declared-alias'
    scope['api_model_sha256']=sha256_hex(api_model.encode())
    scope['target_sha256']=binding['target_sha256']=sha256_hex(canonical_json(target))
    trial_policy={'schema':'byul-owned-environment-s-operating-policy/1',
        'scope':{'versions':{side:version},'environment_refs':{side:env.ref().model_dump(mode='json')}}}
    scope['decision_sha256']=sha256_hex(canonical_json(trial_policy))
    installed_ref=None
    if source_assessment:
        installed={'binding_sha256':sha256_hex(canonical_json(target['kubernetes'])),
            'source_comparison':{'source_bytes_match':True,'missing':[],'mismatched':[],
                'inventory_sha256':sha256_hex(b'EXAMPLE-source-inventory')},
            'asset_comparison':{'asset_bytes_match':True,'asset_count':1,'private_file_count':0,
                'private_key_metadata_match':True,'mount_readonly':True,'native_producer_registered':False,
                'runtime_qualified':False,'inventory_sha256':sha256_hex(b'EXAMPLE-asset-inventory')}}
        raw=(json.dumps(installed,indent=2)+'\n').encode() if formatted_assessment else canonical_json(installed)
        path=tmp_path/'installed-sources-before-get.json';path.write_bytes(raw)
        installed_ref={'path':str(path),'sha256':sha256_hex(raw)}
        scope['declaration_capture_sha256']=sha256_hex(canonical_json(installed))
    obj=OwnedNormalResponseFixture(env=env,scope=scope,api_model=api_model)
    request=obj.create_request();body=response(request,api_model)
    obj.accept_create(body,status=200,**binding);obj.get_request()
    proof=obj.accept_get(body,status=200,**binding)
    capture=obj.save_product_capture(tmp_path/'captured',owned_pod_generation=generation)
    manifest=json.loads(Path(capture['capture']['path']).read_bytes())
    assert Path(manifest['create_body']['path']).read_bytes()==body
    assert Path(manifest['get_body']['path']).read_bytes()==body
    proof_raw=Path(capture['proof']['path']).read_bytes()
    at=(stamp(proof['history'][-1]['at'])+timedelta(milliseconds=1)).isoformat()
    def save(name,value):
        raw=value if type(value) is bytes else canonical_json(value)
        p=tmp_path/name;p.write_bytes(raw);return {'path':str(p),'sha256':sha256_hex(raw)}
    container='1'*64
    # Existing R36 source-binding shape; no commands or external callbacks run.
    source={'schema':'guard-owned-stored-post-cleanup-source/1','namespace':'serving-lab',
        'node_name':generation['node_name'],'pod_uid':generation['pod_uid'],
        'container_id_sha256':sha256_hex(container.encode()),
        'process_identity_before':save('before.json',{'container_id':container,'pid':123,'start_ticks':2000,
            'cgroup_path':'/sys/fs/cgroup/example-'+container,'cgroup_inode':55}),
        'process_inventory_after':save('after.json',{'container_id':container,'cgroup_absent':True,
            'original_process_present':False,'cgroup_pids':[]}),
        'device_inventory':save('device.csv',b'GPU-EXAMPLE\n'),
        'collector_source_sha256':sha256_hex(b'EXAMPLE-R36-source-shape'),
        'local_monotonic_ns':[100,200,300],'observed_clock':'operator_received_at',
        'independent_clock_calibrated':False}
    source_ref=save('source-binding.json',source)
    post={'schema':'guard-owned-stored-post-cleanup-originals/1','proof_sha256':sha256_hex(proof_raw),
        **{k:scope[k] for k in ('environment_sha256','target_sha256','session')},
        'pod_uid':generation['pod_uid'],'gpu_uuid_sha256':sha256_hex(b'GPU-EXAMPLE'),
        'source_binding_sha256':source_ref['sha256'],'cleanup_completed_at':at,'observed_at':at,
        'pod_list':save('pods.json',{'kind':'PodList','metadata':{'resourceVersion':'EXAMPLE-1'},'items':[]}),
        'process_state':save('process-state.json',{'engine_pod_uid':generation['pod_uid'],'observed_at':at,'active_process_count':0}),
        'gpu_processes':save('gpu.csv',b'pid, gpu_uuid\n')}
    pre={'engine_pod_uid':generation['pod_uid'],'active_process_count':2,
        'observed_at':(stamp(proof['history'][0]['at'])-timedelta(milliseconds=10)).isoformat()}
    values={'stored_environment_sha256':env.ref().sha256,'stored_target_sha256':scope['target_sha256'],
        'stored_session':scope['session'],'stored_identity_policy_sha256':scope['identity_policy_sha256'],
        'stored_validity_start':scope['validity_start'],'stored_validity_end':scope['validity_end'],
        'stored_origins':['direct'],'stored_operations':['read'],'stored_retention':'retain-owned-lab-objects'}
    values.update({'stored_'+k+'_source_sha256':v for k,v in reviewed_sources(env).items()})
    if binding_case=='unknown_policy_key':values['unregistered_metadata']=True
    inputs={'schema':'guard-owned-stored-product-stage-input/1','side':side,
        'environment':save('env.json',env.to_dict()),'values':save('values.json',values),
        'target':save('target.json',target),'prepared':save('prepared.json',{'EXAMPLE':'already prepared'}),
        'trial_policy':save('policy.json',trial_policy),'capture':capture['capture'],
        'gpu_state':save('old-state.json',pre),'post_cleanup':save('post.json',post),
        'post_cleanup_source':source_ref}
    if installed_ref is not None:inputs['installed_source_before_get']=installed_ref
    return env,values,inputs,obj


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_one_capture_post_cleanup_stage_and_actual_product_result(tmp_path,monkeypatch,version):
    env,values,inputs,obj=trial_inputs(tmp_path,version)
    staged=staging.stage(inputs,output_dir=tmp_path/'staged')
    assert staged['original_HTTP_bytes_reverified'] and staged['post_cleanup_source_original_bytes_reverified']
    assert staged['product_static_binding_checked'] and staged['api_model_reference_matches_capture']
    cfg=json.loads(Path(staged['executor_settings']['path']).read_bytes())
    report=read_product_normal(cfg['owned_normal_originals'],cfg['owned_normal_originals_sha256'],
        env=env,values=values,target_sha256=values['stored_target_sha256'])
    cleanup,=report['observations']['stored_cleanup']
    assert cleanup['saved_state']['timestamp_relative_to_fixture']=='before_create'
    assert cleanup['saved_state']['gpu_idle_reported'] is False
    post=cleanup['separate_post_cleanup_originals']
    assert post['pod_uid_absent_in_saved_list'] and post['saved_selected_GPU_process_count']==0
    assert post['source_originals']['same_proof_generation_and_device_references']
    assert len(post['source_originals']['nested_originals_sha256'])==3
    assert not post['source_originals']['source_authenticated']
    assert not post['source_originals']['clock_reference_verified'] and not cleanup['actual_cleanup_verified']
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    executor=product.KubernetesStoredResponseSourceExecutor(cfg,expected_target_sha256=values['stored_target_sha256'])
    monkeypatch.setattr(executor,'prepared_sources',lambda *a:('e'*64,{}))
    class Transport:
        binding={'EXAMPLE':'owned'}
        process_observation_origin='EXAMPLE'
        def __init__(self,*a,**kw):pass
        def report(self):return {'cleanup_errors':[],'collection_gap':False}
    monkeypatch.setattr(product,'KubernetesHTTP',Transport)
    monkeypatch.setattr(product,'verify_sources',lambda *a,**kw:{'binding_sha256':sha256_hex(canonical_json(Transport.binding))})
    real_provider=product.get_provider(env.engine.name)
    def contract(key,*args):
        return read_product_normal if key=='stored_response_saved_normal' else real_provider.evidence_contract(key,*args)
    monkeypatch.setattr(product,'get_provider',lambda _:SimpleNamespace(evidence_contract=contract))
    draft=executor.run(check,env,values,None,tmp_path/'product')
    assert draft.observations['stored_effects'].value[0]['original_HTTP_bytes_reverified']
    assert draft.observations['stored_cleanup'].value[0]['separate_post_cleanup_originals']['source_originals']
    assert not draft.normal_control.attempted and draft.data_origin.value=='EXAMPLE'
    evd=evidence(check_id=check.id,observations=draft.observations,attempted=False,normal=draft.normal_control.model_dump())
    result=judge_evidence(check,evd,policy(values={check.id:values}),utcnow(),binary_security=True)
    assert result.verdicts.security.value=='FAIL'
    assert 'INSUFFICIENT_EVIDENCE' in {tag.value for tag in result.security_failure_tags}
    assert 'CONFIRMED_VIOLATION' not in {tag.value for tag in result.security_failure_tags}
    assert not {'pid','start_ticks','container_id','cgroup_path'} & set(post['source_originals'])
    with pytest.raises(ValueError,match='ORDER_INVALID'):
        obj.save_product_capture(tmp_path/'duplicate',owned_pod_generation={})


def test_cli_creates_new_staged_input_without_overwriting_originals(tmp_path):
    _,_,inputs,_=trial_inputs(tmp_path,'0.5.23')
    raw=canonical_json(inputs);path=tmp_path/'inputs.json';path.write_bytes(raw)
    args=['--inputs',str(path),'--inputs-sha256',sha256_hex(raw),'--out-dir',str(tmp_path/'cli')]
    result=staging.main(args)
    assert result['normal_originals']['sha256']==sha256_hex(Path(result['normal_originals']['path']).read_bytes())
    assert path.read_bytes()==raw and not result['actual_cleanup_verified']
    with pytest.raises(FileExistsError):staging.main(args)


def test_missing_post_cleanup_is_not_replaced_with_summary_flags(tmp_path):
    _,_,inputs,_=trial_inputs(tmp_path,'0.5.23')
    inputs['post_cleanup']=None
    with pytest.raises(ValueError,match='ORIGINAL_PIN_REQUIRED'):
        staging.stage(inputs,output_dir=tmp_path/'not-ready')
    assert not (tmp_path/'not-ready').exists()


@pytest.mark.parametrize('binding_case',['missing_model_mapping','other_api_model','unknown_policy_key'])
def test_offline_product_binding_errors_are_rejected_before_writing(tmp_path,binding_case):
    # Fresh CPU-only configuration mistakes, not operational requests or probes.
    _,_,inputs,_=trial_inputs(tmp_path,'0.5.23',binding_case=binding_case)
    with pytest.raises(ValueError,match='PRODUCT_BINDING_UNVERIFIED'):
        staging.stage(inputs,output_dir=tmp_path/'not-ready')
    assert not (tmp_path/'not-ready').exists()
