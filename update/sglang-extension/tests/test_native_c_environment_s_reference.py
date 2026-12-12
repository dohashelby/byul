"""EXAMPLE configuration provenance only, never a current engine or request."""
from copy import deepcopy
import json
import pytest
from guard.models import Evidence,canonical_json,sha256_hex,load_pack
from guard.executors.base import EvidenceDraft
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT,T0,environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.catalog import CHECKS
from guard_sglang.native_c.environment_s_reference import prepare_environment_s_reference,attach_environment_s_reference,review_environment_s_reference_report,ARTIFACT


def documents():
    ids=sorted(CHECKS)
    rows=[{'check_id':c,'version':v,'whole_check_verified':False} for v in ['0.5.22','0.5.23'] for c in ids]
    matrix={'schema':'EXAMPLE-source-matrix/1','rows':rows,'counts':{'rows':88,'checks':44,'whole_check_verified_rows':0}}
    bundles={};history={}
    for version,side,pin in [('0.5.22','baseline','2'),('0.5.23','candidate','3')]:
        bundle={'bundle_sha256':pin*64,'policy_sha256':'a'*64,'target_sha256':('b' if side=='baseline' else 'c')*64,
            'target_image_digest':'sha256:'+pin*64,'loaded_now':side=='baseline'}
        bundles[version]=bundle
        history[version]={'side':side,'observed_version':version,'model_mapping':{'api_model':'EXAMPLE-model',
            'repository_id':MODEL_ID,'revision':MODEL_REVISION},'engine_image_id':'example/sglang@'+bundle['target_image_digest'],
            'bundle':{'bundle_id':'EXAMPLE-'+side,'bundle_sha256':bundle['bundle_sha256'],
                'runtime_policy_sha256':bundle['policy_sha256'],'target_sha256':bundle['target_sha256'],
                'image_digest':bundle['target_image_digest']},'selected_target_source_sha256':'d'*64}
    common={'schema':'guard-sglang-env-s-common-reference/1','captured_utc':'2026-12-07T04:11:24Z',
        'expected':{'versions':['0.5.23','0.5.22'],'model_repository':MODEL_ID,'model_revision':MODEL_REVISION,
            'gpu_count':1,'tp':1,'policy_mode':'strict EXAMPLE','input_mode':'text chat'},
        'observed_current':{'bundle_files':bundles,'engine_deployment':{'desired':0,'ready':0,'actual_engine_pod':None},
            'gateway_deployment':{'current_symlink':'EXAMPLE-baseline'}},
        'historical_two_release_observations':history,'secrets_or_raw_requests_included':False,
        'ec2_final':{'EXAMPLE-controller':'stopped','EXAMPLE-worker':'stopped'}}
    reference={'schema':'guard-sglang-env-s-common-reference-88/1','common_record':'EXAMPLE/common.json',
        'common_record_sha256':sha256_hex(canonical_json(common)),'source_matrix_sha256':sha256_hex(canonical_json(matrix)),
        'counts_unchanged':matrix['counts'],'rows':[{'check_id':r['check_id'],'version':r['version'],
            'configuration_ref':'EXAMPLE/common.json','configuration_only':True,'current_engine_running':False,
            'whole_check_verified_unchanged':False} for r in rows]}
    return common,reference,matrix


def selected(version,common,image=None):
    pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['REQ-06']
    env=environment(engine={'name':'sglang','version':version,'image_digest':image or 'example/sglang@'+common['observed_current']['bundle_files'][version]['target_image_digest']},
        model={'id':MODEL_ID,'revision':MODEL_REVISION},runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(pack.ref(),scope={'include':['REQ-06']},values={'REQ-06':{'stored_origins':['direct'],
        'stored_operations':['read'],'stored_retention':'retain-owned-lab-objects'}})
    plan=select(pack,[env],pol)
    return pack,dict(check=check,env=env,policy=pol,plan=plan,attempt_id='EXAMPLE-common-configuration',target_sha256='f'*64)


def source_args(common,reference,matrix):
    raw=canonical_json(common);ref=canonical_json(reference)
    return dict(common_raw=raw,common_sha256=sha256_hex(raw),reference_raw=ref,reference_sha256=sha256_hex(ref),matrix_raw=canonical_json(matrix))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','record_bytes','reference_link','matrix_bytes','duplicate_row','changed_expectation','wrong_env_image','upgraded_row'])
def test_historical_common_reference_cannot_admit_current_request_or_change_fixed_expectation(version,state):
    common,reference,matrix=documents();pack,scope=selected(version,common,
        image='example/sglang@sha256:'+'9'*64 if state=='wrong_env_image' else None)
    if state=='changed_expectation':
        common['expected']['model_repository']='EXAMPLE-other-model';reference['common_record_sha256']=sha256_hex(canonical_json(common))
    if state=='reference_link':reference['common_record_sha256']='0'*64
    if state=='duplicate_row':reference['rows'][-1]=deepcopy(reference['rows'][0])
    if state=='upgraded_row':reference['rows'][0]['whole_check_verified_unchanged']=True
    args=source_args(common,reference,matrix)
    if state=='record_bytes':args['common_raw']+=b' '
    if state=='matrix_bytes':args['matrix_raw']+=b' '
    if state!='normal':
        with pytest.raises(ValueError):prepare_environment_s_reference(**scope,**args)
    else:
        value=prepare_environment_s_reference(**scope,**args)
        assert value['recorded_loaded_bundle_version']=='0.5.22'
        assert value['selected_version_bundle_reported_loaded'] is (version=='0.5.22')
        assert not value['recorded_engine_pod_present'] and value['configuration_only']
        assert not value['dispatch_admitted'] and not value['actual_actor_or_receiver_verified']
        assert not value['actual_settings_or_source_authenticated'] and not value['whole_check_verified']
        assert value['selected_scope']['declared_request_binding_target_sha256']=='f'*64
        assert value['reference_hash_domains']['saved_runtime_target_file_sha256']!=value['selected_scope']['declared_request_binding_target_sha256']
        assert not value['runtime_policy_is_product_field_policy']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing','different_attempt','promoted'])
def test_same_configuration_original_replays_on_existing_Guard_graph_without_qualifying_original_case(tmp_path,version,state):
    common,reference,matrix=documents();pack,scope=selected(version,common);args=source_args(common,reference,matrix)
    prepared=prepare_environment_s_reference(**scope,**args);check=scope['check'];env=scope['env'];pol=scope['policy'];plan=scope['plan']
    draft=EvidenceDraft(status='COMPLETED',data_origin='EXAMPLE',normal_control={'attempted':False,'succeeded':None},
        challenges=[{'step':step,'attempted':False} for step in check.challenge_steps],
        observations={o.key:{'value':None,'collected':False} for o in check.required_observations})
    before=deepcopy(draft.observations);attach_environment_s_reference(draft,prepared=prepared,workdir=tmp_path/'capture')
    assert draft.observations==before
    with pytest.raises(ValueError):attach_environment_s_reference(draft,prepared=prepared,workdir=tmp_path/'capture')
    artifact=draft.artifacts[0];saved=json.loads(artifact.path.read_bytes())
    if state=='different_attempt':saved['selected_scope']['attempt_id']='EXAMPLE-other-attempt'
    if state=='promoted':saved['actual_actor_or_receiver_verified']=True
    artifact.path.write_bytes(canonical_json(saved))
    store=Store(tmp_path/'store');put_pack(store,pack.path)
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    if state!='missing':
        blob=store.put_artifact(artifact.path.read_bytes());artifacts=[{'name':ARTIFACT,'path':blob.path,'sha256':blob.sha256,
            'bytes':blob.bytes,'collected_at':T0,'collector':artifact.collector}]
    evd=Evidence(id='EVD-EXAMPLE-common-configuration',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),
        check_id=check.id,side='single',environment=env.ref(),execution={'status':'COMPLETED','attempt_id':scope['attempt_id']},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=scope['attempt_id'])
    report=build_report(store,pack,plan,as_of=T0,attempt_id=scope['attempt_id']);store.put(report)
    if state!='normal':
        with pytest.raises(ValueError):review_environment_s_reference_report(store,report.ref(),evd.ref(),**args)
    else:
        replay=review_environment_s_reference_report(store,report.ref(),evd.ref(),**args)
        assert replay['same_selected_configuration_graph_replayed']
        assert replay['original_security_verdict']==result.verdicts.security.value!='PASS'
        assert replay['original_observations_and_verdict_preserved'] and not replay['whole_check_verified']
