"""Original neutral log collector/Guard graph; every source is an EXAMPLE fixture.

No Docker/WSL, subprocess, engine, Gateway, network or real fault is used.
Original fake Source and unchanged projection/collector code are reused.
"""
from copy import deepcopy
import json
from pathlib import Path
import pytest
from guard.models import Evidence,canonical_json,sha256_hex
from guard.adapters.openai_engine import SGLangAdapter
from guard.executors.log_analysis import LogAnalysisExecutor
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import environment,policy,baseline_pack,T0
from tests.test_log_analysis import Source,VALUES
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.log_originals import review_saved_log_projection,review_saved_log_report


def graph(tmp_path,version,state):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    class OwnedSource(Source):
        def probe(self,*args,**kwargs):
            rows=super().probe(*args,**kwargs)
            for row in rows:
                if row['outcome']==200:
                    value=json.loads(row['body']);value['model']=MODEL_ID;row['body']=json.dumps(value)
            return rows
    source=OwnedSource(leak=state=='marker',dump=state!='no_dump')
    target={'lab':True,'probe_image':'test','engine':{'trusted_url':'http://engine:8000','container':'engine'},
        'origins':{'trusted':{'network':'inside'}}}
    p=tmp_path/'target.json';p.write_bytes(canonical_json(target))
    executor=LogAnalysisExecutor({'target':str(p),'log_sources':[{'id':'engine','kind':'docker_logs','container':'engine'}]},
        container_probe=source.probe,docker=source,environ={})
    pack=baseline_pack();pol=policy(pack.ref(),scope={'include':['OBS-03']},values={'OBS-03':deepcopy(VALUES)});plan=select(pack,[env],pol)
    draft=executor.run(pack.checks['OBS-03'],env,pol.values['OBS-03'],SGLangAdapter(),tmp_path/'collected')
    store=Store(tmp_path/'store')
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for a in draft.artifacts:
        b=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':b.path,'sha256':b.sha256,
            'bytes':b.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-saved-log-projection',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),check_id='OBS-03',side='single',
        environment=env.ref(),execution={'status':draft.status,'attempt_id':'EXAMPLE-saved-log','abort_reason':draft.abort_reason},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-saved-log')
    report=build_report(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-saved-log');store.put(report)
    return store,evd,result,report,source


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['complete','marker','no_dump'])
def test_original_collector_projection_and_original_EVD_RES_RPT_are_recomputed_without_live_promotion(version,state,tmp_path):
    store,evd,result,report,source=graph(tmp_path,version,state)
    before=[store.resolve(ref).content_sha256 for ref in (evd.ref(),result.ref(),report.ref())]
    review=review_saved_log_report(store,report.ref(),evd.ref());r=review['projection_review']
    assert r['projection_grammar_verified'] and r['projection_analysis_recomputed']
    assert r['original_collected_observations_agree'] and r['version']==version
    assert r['analysis']['log_coverage_complete']==(state!='no_dump')
    assert bool(r['analysis']['log_marker_contexts_seen'])==(state=='marker')
    assert review['original_security_verdict']==result.verdicts.security.value
    assert review['original_result_ref']==result.ref().model_dump(mode='json')
    if state=='marker':assert result.verdicts.security.value=='FAIL'
    if state=='no_dump':assert any('exception_dump' in x for x in r['analysis']['log_coverage_gaps'])
    assert not r['raw_source_replayed'] and not r['actual_source_authority_verified'] and not r['independent_clock_verified']
    assert not review['official_report'] and not review['current_engine_violation_confirmed'] and not review['whole_check_verified']
    assert before==[store.resolve(ref).content_sha256 for ref in (evd.ref(),result.ref(),report.ref())]
    # Existing fake source may contain owned marker values; no value is copied
    # into the new supplemental result. Projection has public codes only.
    for event in source.events:
        if 'prompt' in event:assert event['prompt'] not in str(review)


def altered_evidence(store,evd,change):
    a=next(a for a in evd.artifacts if a.name=='log_samples.json')
    value=json.loads((store.root/a.path).read_bytes());change(value)
    raw=canonical_json(value);b=store.put_artifact(raw)
    updated=a.model_copy(update={'path':b.path,'sha256':b.sha256,'bytes':b.bytes})
    new=evd.model_copy(deep=True,update={'revision':store.latest(evd.id).revision+1,
        'artifacts':[updated if x.name==a.name else x for x in evd.artifacts]}).seal();store.put(new);return new


def test_legacy_profile_changed_analysis_and_changed_collected_observation_are_not_reinterpreted(tmp_path):
    store,evd,result,report,_=graph(tmp_path,'0.5.23','complete')
    legacy=altered_evidence(store,evd,lambda v:v['capture'].__setitem__('schema','guard-log-analysis-capture/3'))
    with pytest.raises(ValueError,match='PROFILE_UNSUPPORTED'):review_saved_log_projection(store,legacy.ref())
    changed=altered_evidence(store,evd,lambda v:v['capture']['analysis'].__setitem__('log_fields_seen',[]))
    with pytest.raises(ValueError,match='ANALYSIS_CHANGED'):review_saved_log_projection(store,changed.ref())
    other=evd.model_copy(deep=True,update={'revision':store.latest(evd.id).revision+1})
    other.observations['log_fields_seen'].value=[];other=other.seal();store.put(other)
    with pytest.raises(ValueError,match='OBSERVATION_CHANGED'):review_saved_log_projection(store,other.ref())
    with pytest.raises(ValueError,match='READER_OUTSIDE_REPORT'):review_saved_log_report(store,report.ref(),other.ref())
