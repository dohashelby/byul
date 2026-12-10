"""Owned allowed/denied/invalid originals through installed Guard graph only."""
import json
import pytest
from guard.models import canonical_json
from guard_sglang.native_c.response_native_execution import NativeResponseContentExecutor
from guard_sglang.native_c.response_option_review import review_native_option_report
from guard_sglang.native_c.response_wire import ARTIFACT as WIRE
from test_native_c_response_native import fixture,dispatch
from test_native_c_response_execution import produce


def graph(tmp_path,version,state):
    class Executor(NativeResponseContentExecutor):
        def __init__(self,cfg,**kw):super().__init__(cfg,collect_native=self.collect,**kw)
        def collect(self,p):
            if state=='native_missing':raise FileNotFoundError('EXAMPLE-private-not-forwarded')
            path=self.workdir/WIRE;packet=json.loads(path.read_bytes())
            if state=='wire_duplicate':next(r for r in packet['rows'] if r['case']=='after')['case']='normal'
            elif state=='wire_gap':packet['metadata_failures']+=1
            elif state=='wire_request':packet['rows'][0]['request_fixture_sha256']='a'*64
            path.write_bytes(canonical_json(packet))
            return self.monitor.seal()
        def run(self,check,env,values,adapter,workdir):
            self.workdir=workdir;p=self.prepare(check,env,values)[3]
            monitor,app,_=fixture(tmp_path,version,p,full_chat=True);self.monitor=monitor
            # Only owned EXAMPLE response shaping. The selected fixed functions
            # execute unchanged; this does not prove real policy enforcement.
            inner=app.app;current={'case':None}
            async def selected(scope,receive,send):
                reject=state!='hidden' and current['case'].startswith('option:') and state!='forbidden'
                async def shaped(msg):
                    msg=dict(msg)
                    if msg['type']=='http.response.start' and reject:msg['status']=400
                    if msg['type']=='http.response.body':
                        value=json.loads(msg['body'])
                        if reject:value={'error':{'message':'EXAMPLE-owned-policy-denial'}}
                        elif current['case']=='safe_error':
                            value={'error':{'message':'EXAMPLE-owned-validation'}}
                            if state=='error_field':value['error']['context']='EXAMPLE-owned-hidden-field'
                        else:
                            choice=value['choices'][0]
                            value={'id':value['id'],'model':value['model'],'choices':[{'message':{k:choice['message'][k] for k in ('role','content')},
                                'finish_reason':choice['finish_reason']}],'usage':value['usage']}
                            if state=='forbidden' and current['case']=='option:return_token_ids':value['token_ids']=[0]
                        msg['body']=canonical_json(value)
                    return await send(msg)
                return await inner(scope,receive,shaped)
            app.app=selected
            world=self.runner.__self__;previous=world.backend
            class Backend:
                def handle(self,origin,request):
                    current['case']=request['id'];_,messages=dispatch(app,p['endpoint'],request['body']);body=messages[1]['body'].decode()
                    return {'id':request['id'],'outcome':messages[0]['status'],'body':body,'body_bytes':len(body.encode())}
            world.backend=Backend();monitor.start()
            try:return super().run(check,env,values,adapter,workdir)
            finally:world.backend=previous;monitor.abort()
    return produce(tmp_path,version,endpoint='/v1/chat/completions',executor_class=Executor)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['safe_rejection','hidden','forbidden','error_field'])
def test_selected_allowed_hidden_forbidden_and_error_originals_preserve_unchanged_judgement(version,state,tmp_path):
    store,evd,result,report,world,prepared=graph(tmp_path,version,state)
    assert evd.execution.status.value=='COMPLETED'
    review=review_native_option_report(store,report.ref(),evd.ref())
    assert review['original_security_verdict']==result.verdicts.security.value
    if state=='safe_rejection':assert result.verdicts.security.value=='PASS'
    elif state=='hidden':
        # Original response collector states that a200without visible effect
        # does not establish rejection/stripping. The collected coverage rule
        # fails as CONDITIONS_UNMET; do not relabel it as a confirmed violation.
        assert result.verdicts.security.value=='FAIL'
        assert {x.value for x in result.security_failure_tags}=={'CONDITIONS_UNMET'}
        assert evd.observations['response_violations'].value==[]
        assert any('option accepted or ignored' in x for x in evd.observations['response_coverage_gaps'].value)
    else:assert result.verdicts.security.value=='FAIL' and 'CONFIRMED_VIOLATION' in {x.value for x in result.security_failure_tags}
    assert not review['actual_native_consumption_qualified'] and not review['whole_check_verified']
    assert world.packets and all('create' not in a and 'delete' not in a for a in world.calls)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['wire_duplicate','wire_gap','wire_request','native_missing'])
def test_missing_or_inconsistent_original_cannot_close_selected_native_collection_or_Guard_result(version,state,tmp_path):
    store,evd,result,report,world,prepared=graph(tmp_path,version,state)
    assert evd.normal_control.succeeded
    assert evd.execution.status.value=='ABORTED' and result.verdicts.security.value!='PASS'
    assert 'SGLANG_RESPONSE_NATIVE_COLLECTION_INCOMPLETE' in evd.execution.abort_reason
    a=next(a for a in evd.artifacts if a.name=='sglang-response-native-collection-status.json')
    assert json.loads((store.root/a.path).read_bytes())['state']!='NATIVE_TECHNICAL_CASES_CORRELATED'
    assert b'EXAMPLE-private-not-forwarded' not in (store.root/a.path).read_bytes()
