"""One CPU normal attempt through four real product drafts and binary judgements."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters.sglang_audit_auth_gateway_originals import read_shared_normal, project_shared_normal
from guard.core.judge import judge_evidence
from guard.executors import kubernetes_gateway_observation as product
from guard.models import canonical_json, sha256_hex, load_pack, utcnow
from tests.builders import evidence, policy
from tests.test_sglang_reuse_c_runtime_originals import originals, journal
from tests.test_sglang_startup_target import inputs


def saved_attempt(tmp_path, version):
    env,target=inputs(version)
    target['model_mapping']['environment_ref']=env.ref().model_dump(mode='json')
    model=target['model_mapping']['served_model_name']
    start,final,expected,response_id=originals()
    runtime_policy={'schema_version':'runtime-mvp/1.1','target_id':expected['target_id']}
    runtime_raw=canonical_json(runtime_policy)
    expected.pop('request_sha256');expected.pop('model_sha256')
    expected['policy_sha256']=sha256_hex(runtime_raw)
    engine=target['kubernetes']['engine']
    current={k:engine[k] for k in ('pod_uid','container_id','restart_count')}
    current.update(image_digest='sha256:'+'9'*64,instance_id='EXAMPLE-engine-instance')
    for row in (start,final):
        row['policy']['sha256']=expected['policy_sha256']
        row['request']['model']=model
        row['target'].update(current)
    body=canonical_json({'id':response_id,'model':model,'object':'chat.completion',
        'choices':[{'message':{'role':'assistant','content':'EXAMPLE-PRIVATE-BODY'},'finish_reason':'length'}],
        'usage':{'prompt_tokens':1,'completion_tokens':2,'total_tokens':3}})
    receipt={'gateway_request_ids':[start['request_id']],'observed_at':utcnow().isoformat(),
        'response_body_bytes':len(body),'response_body_sha256':sha256_hex(body),'status':200}
    ready={'http_status':200,'body':{**{k:expected[k] for k in ('environment','run_id','observation_session_id')},
        'policy':{'sha256':expected['policy_sha256'],'approval':{'state':'verified'}},
        'auth':{'route_roles':{'POST /v1/chat/completions':['inference']}},
        'target':{'target_id':expected['target_id'],'instance':{'current':current}}}}
    values={'REQ-01':{'require_gateway':True},'REQ-03':{'admin_roles':['admin']},
        'REQ-13':{'allowed_response_fields':['id','model','object','choices','usage'],
            'allowed_error_fields':[],'allowed_response_options':[],'private_context_allowed':False},
        'OBS-01':{'observation_max_delay_ms':500}}
    pol={'kind':'POL','status':'DRAFT','data_origin':'EXAMPLE','values':values}
    def saved(name,obj):
        raw=obj if type(obj) is bytes else canonical_json(obj)
        p=tmp_path/name;p.write_bytes(raw)
        return {'path':str(p),'sha256':sha256_hex(raw)}
    bundle={'schema':'guard-saved-gateway-normal-originals/1','environment_sha256':env.ref().sha256,
        'target_sha256':sha256_hex(canonical_json(target)),'expected_runtime':expected,
        **{k:saved(k,v) for k,v in {'wire':body,'receipt':receipt,'journal':journal(start,final),
            'ready':ready,'runtime_policy':runtime_raw,'product_policy':pol}.items()}}
    return env,target,values,saved('target',target),saved('bundle',bundle)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_saved_normal_originals_reach_four_final_product_views(tmp_path,monkeypatch,version):
    env,target,values,target_ref,bundle=saved_attempt(tmp_path,version)
    calls=[]
    def read(*a,**kw):calls.append(1);return read_shared_normal(*a,**kw)
    monkeypatch.setattr(product,'get_provider',lambda _:SimpleNamespace(
        evidence_contract=lambda key,*a:{'read':read,'project':project_shared_normal} if key=='gateway_saved_normal' else None))
    pack=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE')
    refs=[]
    for cid in ('REQ-01','REQ-03','REQ-13','OBS-01'):
        check=pack.checks[cid]
        cfg={'target':target_ref['path'],'gateway_saved_originals':bundle['path'],
            'gateway_saved_originals_sha256':bundle['sha256']}
        draft=product.KubernetesSavedGatewayOriginalsExecutor(check.executor,cfg,
            expected_target_sha256=target_ref['sha256']).run(check,env,values[cid],None,tmp_path/cid)
        assert not draft.normal_control.attempted and draft.data_origin.value=='EXAMPLE'
        assert all(not step.attempted for step in draft.challenges)
        report=json.loads(draft.artifacts[0].path.read_bytes())
        refs.append(report['shared_normal_reference_sha256'])
        assert report['attempt']['same_gateway_attempt_correlated']
        assert not report['native_handler_execution_verified']
        assert not report['effective_principal_verified'] and not report['independent_arrival_time_verified']
        assert report['product_policy_reported_status']=='DRAFT'
        assert not report['runtime_response_leaf_allowlist_present']
        assert b'EXAMPLE-PRIVATE-BODY' not in draft.artifacts[0].path.read_bytes()
        evd=evidence(check_id=cid,observations=draft.observations,attempted=False,normal=draft.normal_control.model_dump())
        final=judge_evidence(check,evd,policy(values={cid:values[cid]}),utcnow(),binary_security=True)
        assert final.verdicts.security.value=='FAIL' and final.data_origin.value=='EXAMPLE'
        if cid!='REQ-13':
            assert 'CONFIRMED_VIOLATION' not in {tag.value for tag in final.security_failure_tags}
        if cid=='REQ-03':assert not draft.observations['nonadmin_outcomes'].collected
        if cid=='OBS-01':assert not draft.observations['required_event_records'].collected
    assert len(set(refs))==1 and len(calls)==4  # four saved reads, zero requests


def test_product_policy_input_must_be_the_exact_saved_values(tmp_path):
    env,target,values,target_ref,bundle=saved_attempt(tmp_path,'0.5.23')
    report=read_shared_normal(bundle['path'],bundle['sha256'],env=env,target=target,
        target_sha256=target_ref['sha256'],api_model=target['model_mapping']['served_model_name'])
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-13']
    with pytest.raises(ValueError,match='PRODUCT_POLICY_MISMATCH'):
        project_shared_normal(report,check=check,values={'allowed_response_fields':[]})
