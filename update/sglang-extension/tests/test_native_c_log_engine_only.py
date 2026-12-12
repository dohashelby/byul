"""Explicit engine-only source selection; policy and real producer stay separate."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import Evidence,canonical_json,sha256_hex,load_pack
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT,T0,policy
import test_native_c_log_collection as logs
from test_native_c_response_execution import example
from test_native_c_log_installed_execution import source_capture
from guard_sglang.native_c.log_collection import prepare_log_collection
from guard_sglang.native_c.log_installed_factory import prepare_selected_log_inputs,selected_log_analysis_factory
from guard_sglang.native_c.log_installed_execution import review_installed_file_log_report,CAPTURE

ENGINE_ONLY='sglang-installed-kubernetes-log-collection/1'
LEGACY='sglang-existing-file-and-kubernetes-log-collection/1'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','read_error','missing_capture','policy_requires_copy','legacy_requires_copy',
    'empty_source','normal_only','missing_dump','other_request'])
def test_selected_engine_only_source_reaches_original_Guard_without_invented_copy(tmp_path,version,state,monkeypatch):
    pack=load_pack(ROOT/'packs/PACK-BASELINE');monkeypatch.setattr(logs,'baseline_pack',lambda:pack)
    old=logs.original_graph(tmp_path/'seed',version)[-1]
    root=tmp_path/'kube';root.mkdir();env,_,_,_,world,cfg=example(root,version)
    target=json.loads(Path(cfg['upstream']['target']).read_bytes());values=deepcopy(old['policy'].values)
    if state=='policy_requires_copy':values['OBS-03']['required_sources'].append('retained')
    pol=policy(pack.ref(),scope={'include':['OBS-03']},values=values);plan=select(pack,[env],pol)
    args={**old,'env':env,'policy':pol,'plan':plan,'target':target,
        'sources':[{'id':'engine','kind':'kubernetes_pod_logs','role':'engine','container':target['kubernetes']['engine']['container']}]}
    if state=='policy_requires_copy':
        with pytest.raises(ValueError,match='EXACT_SOURCE_INVENTORY'):prepare_log_collection(**args)
        assert not world.calls
        return
    prepared=prepare_log_collection(**args);capture=source_capture(env,target,prepared,'complete')
    config={'profile':LEGACY if state=='legacy_requires_copy' else ENGINE_ONLY,'attempt_id':args['attempt_id']}
    docs={'policy':pol.to_dict(),'plan':plan.to_dict(),'target':target,
        'inputs':{'schema':'guard-sglang-existing-log-file-inputs/1','sources':args['sources'],'trial':args['trial'],'originals':[]}}
    for name,value in docs.items():
        raw=canonical_json(value);path=tmp_path/(name+'.json');path.write_bytes(raw)
        config[name]=str(path);config[name+'_sha256']=sha256_hex(raw)
    corr=args['trial']['correlation'];events=[
        {'request_id':corr['normal'],'event':'normal'},
        {'request_id':corr['error'],'event':'error','exception':'EXAMPLE-owned-private-dump'}]
    if state=='empty_source':events=[]
    elif state=='normal_only':events=events[:1]
    elif state=='missing_dump':events[1].pop('exception')
    elif state=='other_request':events[1]['request_id']='EXAMPLE-other-owned-trial'
    text=''.join('2026-12-06T00:00:01Z '+json.dumps(e)+'\n' for e in events)
    calls=[]
    def runner(argv,**kwargs):
        if 'logs' in argv:
            calls.append(True);return {'returncode':1 if state=='read_error' else 0,
                'stdout_bytes':text.encode(),'stderr_bytes':b'',
                'capture':{'bounded_at_source':True,'complete':True,'pipes_closed':True,
                    'timed_out':False,'truncated':False,'read_errors':[]}}
        assert 'exec' not in argv and 'attach' not in argv
        return world.runner(argv,**kwargs)
    kwargs=dict(source_capture=capture,check=pack.checks['OBS-03'],env=env,values=pol.values['OBS-03'],
        workdir=tmp_path/'selected',runner=runner)
    if state=='legacy_requires_copy':
        with pytest.raises(ValueError,match='EXACT_EXISTING_READERS'):prepare_selected_log_inputs(config,**kwargs)
        assert not calls and not (tmp_path/'selected').exists()
        return
    selected=prepare_selected_log_inputs(config,**kwargs)
    assert not calls
    executor=selected_log_analysis_factory({'log_analysis':selected['selection']});executor.runner=runner
    draft=executor.run(pack.checks['OBS-03'],env,pol.values['OBS-03'],None,tmp_path/'capture')
    if state=='missing_capture':draft.artifacts=[a for a in draft.artifacts if a.name!=CAPTURE]
    assert len(calls)==1 and all(a.name!='sglang-existing-log-file-read-receipts.json' for a in draft.artifacts)
    store=Store(tmp_path/'store');put_pack(store,pack.path)
    for obj in [env,pol,plan]:store.put(obj)
    artifacts=[]
    for a in draft.artifacts:
        b=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':b.path,
            'sha256':b.sha256,'bytes':b.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-engine-only-log',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),check_id='OBS-03',
        side='single',environment=env.ref(),execution={'status':draft.status,'attempt_id':args['attempt_id']},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=args['attempt_id'])
    report=build_report(store,pack,plan,as_of=T0,attempt_id=args['attempt_id']);store.put(report)
    if state=='missing_capture':
        with pytest.raises(ValueError):review_installed_file_log_report(store,report.ref(),evd.ref())
        return
    review=review_installed_file_log_report(store,report.ref(),evd.ref())
    assert review['original_security_verdict']==result.verdicts.security.value
    if state in {'read_error','empty_source','normal_only','missing_dump','other_request'}:
        assert result.verdicts.security.value!='PASS'
        assert not review['projection_review']['analysis']['log_coverage_complete']
    else:assert review['projection_review']['analysis']['log_coverage_complete']
    assert not review['actual_loaded_log_emitters_verified'] and not review['actual_source_authority_verified']
    assert not review['whole_check_verified'] and not review['independent_clock_verified']
