"""Owned EXAMPLE retained sources, real unchanged Guard analyzer/judge/report."""
from copy import deepcopy
import json
import pytest
from guard.models import Evidence,canonical_json,sha256_hex
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import environment,policy,baseline_pack,T0
from tests.test_log_analysis import VALUES
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.log_collection import collect_log_originals,prepare_log_collection,ARTIFACT
from guard_sglang.native_c.log_collection_report import review_collected_log_report


def original_graph(tmp_path,version,state='complete'):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pack=baseline_pack();pol=policy(pack.ref(),scope={'include':['OBS-03']},values={'OBS-03':deepcopy(VALUES)})
    plan=select(pack,[env],pol);sources=[{'id':'engine','kind':'system_journal' if state=='unsupported_source' else 'kubernetes_pod_logs','role':'engine','container':'EXAMPLE-engine'}]
    marks={'caller_input':'EXAMPLE-private-owned-caller','private_system':'EXAMPLE-private-owned-system','error_input':'EXAMPLE-private-owned-error'}
    corr={'normal':'EXAMPLE-owned-normal','error':'EXAMPLE-owned-error'}
    trial={'markers':marks,'correlation':corr,'window':{'since':'2026-12-06T00:00:00Z','until':'2026-12-06T00:00:03Z'},
        'controls':{'before':'pass','after':'pass'},'source_target':'EXAMPLE-engine',
        'requests':[{'case':case,'trial':branch,'request_fixture_sha256':sha256_hex(case.encode()),
            'request_id_sha256':sha256_hex(corr[branch].encode()),'outcome':400 if branch=='error' else 200}
            for case,branch in [('normal','normal'),('safe_error','error'),('after','normal')]]}
    calls=[]
    def reader(source,window,*,timeout):
        assert 0<timeout<=30
        calls.append((source,window))
        if state=='read_error':raise PermissionError('EXAMPLE-private-credential-diagnostic')
        normal={'request_id':corr['normal'],'event':'normal'};error={'request_id':corr['error'],'event':'error'}
        if state!='no_dump':error['exception']='EXAMPLE-private-dump-value'
        if state=='marker':normal['prompt']=marks['caller_input']
        text='\n'.join(json.dumps(x) for x in (normal,error))
        if state=='plain':text='EXAMPLE-private-unstructured-line'
        if state=='empty':text=''
        if state=='wrong_source':source['container']='EXAMPLE-other-engine'
        return {'source':source,'window':window,'returncode':0,'identity_stable':state!='changed_identity',
            'source_complete':True,'truncated':state=='truncated','timed_out':False,'text':text,
            'identity':{'container_id':'EXAMPLE-container','image_id':'sha256:EXAMPLE','started_at':window['since']}}
    readers={} if state=='missing_reader' else {'engine':reader}
    args=dict(check=pack.checks['OBS-03'],env=env,policy=pol,plan=plan,attempt_id='EXAMPLE-existing-log-trial',sources=sources,trial=trial,
        target={'environment_ref':env.ref().model_dump(mode='json'),'engine':{'container':'EXAMPLE-engine'}})
    prepared=prepare_log_collection(**args);assert not calls
    draft=collect_log_originals(**args,readers=readers,workdir=tmp_path/'capture')
    store=Store(tmp_path/'store');put_pack(store,pack.path)
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for a in draft.artifacts:
        if state=='missing_receipt' and a.name==ARTIFACT:continue
        b=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':b.path,'sha256':b.sha256,
            'bytes':b.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-read-only-log',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),check_id='OBS-03',side='single',
        environment=env.ref(),execution={'status':draft.status,'attempt_id':args['attempt_id']},normal_control=draft.normal_control,
        challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=args['attempt_id']);report=build_report(store,pack,plan,as_of=T0,attempt_id=args['attempt_id']);store.put(report)
    return store,evd,result,report,calls,prepared,args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['complete','marker','no_dump','plain','empty','read_error','missing_reader','wrong_source','truncated','changed_identity','unsupported_source'])
def test_existing_original_sources_flow_to_original_typed_EVD_RES_RPT_with_missing_and_unsupported_kept(tmp_path,version,state):
    store,evd,result,report,calls,prepared,args=original_graph(tmp_path,version,state)
    review=review_collected_log_report(store,report.ref(),evd.ref())
    assert review['same_trial_source_reads_and_projection_verified']
    assert review['original_security_verdict']==result.verdicts.security.value
    assert review['projection_review']['analysis']['log_coverage_complete']==(state in {'complete','marker'})
    if state=='marker':assert result.verdicts.security.value=='FAIL'
    if state!='complete':assert result.verdicts.security.value!='PASS'
    assert len(calls)==(0 if state in {'missing_reader','unsupported_source'} else 1)
    assert not review['whole_check_verified'] and not review['actual_source_authority_verified']
    assert not review['independent_clock_verified'] and not review['actual_trial_requester_authenticated']
    for artifact in evd.artifacts:
        raw=(store.root/artifact.path).read_bytes()
        if artifact.name=='log_samples.json' and state in {'complete','marker','no_dump','plain','empty','truncated','changed_identity'}:
            packet=json.loads(raw)
            assert packet['capture']['captures'][0]['source']['kind']=='kubernetes_pod_logs'
            assert packet['redaction']=='guard-sglang-kubernetes-log-predicate-projection/1'
        for secret in [*args['trial']['markers'].values(),*args['trial']['correlation'].values(),
                'EXAMPLE-private-dump-value','EXAMPLE-private-credential-diagnostic','EXAMPLE-private-unstructured-line']:
            assert secret.encode() not in raw
    assert not prepared['requests_sent'] and not prepared['whole_check_verified']


def test_missing_receipt_and_changed_scope_do_not_qualify(tmp_path):
    store,evd,result,report,calls,prepared,args=original_graph(tmp_path,'0.5.23','missing_receipt')
    with pytest.raises(ValueError,match='ORIGINAL_NOT_UNIQUE'):review_collected_log_report(store,report.ref(),evd.ref())
    args['attempt_id']='contains whitespace'
    with pytest.raises(ValueError,match='SCOPE_REQUIRED'):prepare_log_collection(**args)
    args['attempt_id']='EXAMPLE-existing-log-trial';args['trial']['requests'][0]['request_id_sha256']='0'*64
    with pytest.raises(ValueError,match='EXISTING_TRIAL_REQUIRED'):prepare_log_collection(**args)
    assert len(calls)==1


def test_kubernetes_kind_stays_explicit_and_extra_stream_or_profile_downgrade_is_rejected(tmp_path):
    from guard_sglang.native_c.log_source_projection import validate_source_projection
    from guard.executors.log_projection import PROFILE,validate_projection
    store,evd,*_=original_graph(tmp_path,'0.5.23')
    a=next(a for a in evd.artifacts if a.name=='log_samples.json');sample=json.loads((store.root/a.path).read_bytes())['capture']
    validate_source_projection(sample,VALUES)
    with pytest.raises(ValueError):validate_projection(sample,VALUES)
    changed=deepcopy(sample);changed['captures'][0]['stderr_text']=''
    with pytest.raises(ValueError,match='SINGLE_STREAM_REQUIRED'):validate_source_projection(changed,VALUES)
    changed=deepcopy(sample);changed['projection_profile']=PROFILE
    for c in changed['captures']:c['projection_profile']=PROFILE
    with pytest.raises(ValueError):validate_source_projection(changed,VALUES)
