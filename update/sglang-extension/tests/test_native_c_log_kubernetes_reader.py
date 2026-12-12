"""Existing immutable API binding/logs transport, owned EXAMPLE stdout only."""
from copy import deepcopy
import json
from pathlib import Path
import pytest
from guard.models import Evidence,canonical_json,sha256_hex
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import policy,T0
from tests.test_log_analysis import VALUES
from test_native_c_response_execution import example
from guard_sglang.native_c.log_collection import prepare_log_collection
from guard_sglang.native_c.log_kubernetes_reader import collect_kubernetes_log_originals,review_kubernetes_log_report,KubernetesLogSourceReader


def graph(tmp_path,version,state,*,max_duration_seconds=30):
    env,_,_,pack,world,cfg=example(tmp_path,version)
    target=json.loads(Path(cfg['upstream']['target']).read_bytes())
    assert 'container' not in target['engine']  # real binding, not a Docker identity alias
    pol=policy(pack.ref(),scope={'include':['OBS-03']},values={'OBS-03':deepcopy(VALUES)});plan=select(pack,[env],pol)
    source={'id':'engine','kind':'kubernetes_pod_logs','role':'engine','container':target['kubernetes']['engine']['container']}
    window={'since':'2026-12-06T00:00:00Z','until':'2026-12-06T00:00:03Z'}
    marks={'caller_input':'EXAMPLE-private-input','private_system':'EXAMPLE-private-system','error_input':'EXAMPLE-private-error'}
    correlation={'normal':'EXAMPLE-private-normal-id','error':'EXAMPLE-private-error-id'}
    trial={'window':window,'markers':marks,'correlation':correlation,'source_target':source['container'],
        'controls':{'before':'pass','after':'pass'},'requests':[{'case':case,'trial':branch,'request_fixture_sha256':sha256_hex(case.encode()),
            'request_id_sha256':sha256_hex(correlation[branch].encode()),'outcome':400 if branch=='error' else 200}
            for case,branch in [('normal','normal'),('safe_error','error'),('after','normal')]]}
    calls=[];logread=[False]
    def runner(argv,**kwargs):
        calls.append(argv)
        if 'logs' in argv:
            logread[0]=True
            assert '--timestamps' in argv and '--limit-bytes=65536' in argv and '--since-time='+window['since'] in argv
            rows=[{'request_id':correlation['normal'],'event':'normal'},
                {'request_id':correlation['error'],'event':'error','exception':'EXAMPLE-private-exception'}]
            text=''.join('2026-12-06T00:00:01Z '+json.dumps(r)+'\n' for r in rows)
            if state=='plain':text='2026-12-06T00:00:01Z EXAMPLE-private-plain\n'
            raw=text.encode()
            if state=='invalid_utf8':raw=raw.replace(b'normal',b'\xffnormal',1)
            pipes={'bounded_at_source':True,'complete':True,'pipes_closed':True,'timed_out':False,'truncated':state=='truncated','read_errors':[]}
            return {'returncode':1 if state=='nonzero' else 0,'stdout_bytes':raw,'stderr_bytes':b'EXAMPLE-private-diagnostic', 'capture':pipes}
        result=world.runner(argv,**kwargs)
        if state=='replaced' and logread[0] and 'get' in argv and target['kubernetes']['engine']['pod'] in argv:
            value=json.loads(result['stdout_bytes']);value['metadata']['uid']='10000000-0000-0000-0000-999999999999';result['stdout_bytes']=canonical_json(value)
        return result
    args=dict(check=pack.checks['OBS-03'],env=env,policy=pol,plan=plan,attempt_id='EXAMPLE-existing-log-trial',sources=[source],trial=trial,target=target)
    prepared=prepare_log_collection(**args);reader=KubernetesLogSourceReader(env,target,prepared,source,runner=runner)
    assert not calls
    draft=collect_kubernetes_log_originals(**args,runner=runner,workdir=tmp_path/'collected',max_duration_seconds=max_duration_seconds)
    assert not world.packets and all('exec' not in a and 'attach' not in a for a in calls)
    store=Store(tmp_path/'store');put_pack(store,pack.path)
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for a in draft.artifacts:
        blob=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':blob.path,'sha256':blob.sha256,'bytes':blob.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-bound-log-reader',created_at=T0,data_origin=draft.data_origin,check_id='OBS-03',side='single',plan=plan.ref(),environment=env.ref(),
        execution={'status':draft.status,'attempt_id':args['attempt_id']},normal_control=draft.normal_control,challenges=draft.challenges,
        observations=draft.observations,artifacts=artifacts).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=args['attempt_id']);report=build_report(store,pack,plan,as_of=T0,attempt_id=args['attempt_id']);store.put(report)
    return store,evd,result,report,calls


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['complete','plain','nonzero','replaced','truncated','invalid_utf8'])
def test_actual_original_logs_API_protocol_to_protected_projection_and_Guard_graph_never_sends_an_HTTP_trial(tmp_path,version,state):
    store,evd,result,report,calls=graph(tmp_path,version,state)
    reviewed=review_kubernetes_log_report(store,report.ref(),evd.ref())
    assert reviewed['source_read_receipts_correlated']
    assert reviewed['selected_target_and_source_text_hashes_correlated']==(state not in {'nonzero','replaced'})
    assert reviewed['required_kubernetes_capture_complete']==(state in {'complete','plain'})
    assert not reviewed['binding_sha256_recomputed_from_target_original']
    assert reviewed['original_security_verdict']==result.verdicts.security.value
    assert evd.observations['log_coverage_complete'].value==(state=='complete')
    if state!='complete':assert result.verdicts.security.value!='PASS'
    for a in evd.artifacts:
        raw=(store.root/a.path).read_bytes()
        assert all(x not in raw for x in (b'EXAMPLE-private-input',b'EXAMPLE-private-normal-id',b'EXAMPLE-private-error-id',b'EXAMPLE-private-exception',b'EXAMPLE-private-plain',b'EXAMPLE-private-diagnostic'))
    assert not reviewed['whole_check_verified'] and not reviewed['actual_source_authority_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_source_returned_but_outer_budget_discarded_text_is_an_insufficient_original_not_a_hash_join(tmp_path,version,monkeypatch):
    import time
    from guard_sglang.native_c import log_kubernetes_reader as module
    original=module.KubernetesLogSourceReader
    class DelayedExampleReader(original):
        def __call__(self,*args,**kwargs):
            result=super().__call__(*args,**kwargs)
            # Local EXAMPLE callback delay after the unchanged transport has
            # returned. No engine, clock patch, actual failure or new stimulus.
            time.sleep(1.05)
            return result
    monkeypatch.setattr(module,'KubernetesLogSourceReader',DelayedExampleReader)
    store,evd,result,report,_=graph(tmp_path,version,'complete',max_duration_seconds=1)
    reviewed=review_kubernetes_log_report(store,report.ref(),evd.ref())
    assert reviewed['source_read_receipts_correlated']
    assert reviewed['source_result_not_retained_ids']==['engine']
    assert not reviewed['selected_target_and_source_text_hashes_correlated']
    assert not reviewed['required_kubernetes_capture_complete']
    assert reviewed['incomplete_source_ids']==['engine']
    assert not evd.observations['log_coverage_complete'].value
    assert reviewed['original_security_verdict']==result.verdicts.security.value!='PASS'
    assert not reviewed['whole_check_verified']
