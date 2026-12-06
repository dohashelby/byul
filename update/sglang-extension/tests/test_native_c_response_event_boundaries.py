"""Closed owned metadata consistency; no engine/request/actor qualification."""
from copy import deepcopy
import json
import pytest
from guard.models import canonical_json
from guard_sglang.native_c.response_native_review import review_native_response_recording
from guard_sglang.native_c.response_option_review import review_native_option_application
from test_native_c_response_native import prepared,fixture,dispatch,wire


@pytest.fixture(params=['0.5.22','0.5.23'])
def originals(request,tmp_path):
    version=request.param;p=prepared(tmp_path,version);m,app,_=fixture(tmp_path,version,p);m.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-owned-private-boundary','max_tokens':1,'return_token_ids':True})
        raw=m.seal()
    finally:m.abort()
    packet=json.loads(raw)
    return p,packet,wire(p,packet)


@pytest.mark.parametrize('boundary',['outside_handler','builder_before_conversion','nested_conversion','reversed_clock'])
def test_disjoint_or_reversed_events_cannot_prove_same_handler_option_application(originals,boundary):
    p,packet,w=originals;changed=deepcopy(packet);row=changed['rows'][0];e=row['events']
    assert [(x['point'],x['phase']) for x in e]==[('http','ENTRY'),('convert','ENTRY'),('convert','RETURN'),('builder','ENTRY'),('builder','RETURN'),('http','RETURN')]
    if boundary=='outside_handler':e[:]=[e[i] for i in (0,5,1,2,3,4)]
    elif boundary=='builder_before_conversion':e[:]=[e[i] for i in (0,3,4,1,2,5)]
    elif boundary=='nested_conversion':e[:]=[e[i] for i in (0,1,3,4,2,5)]
    else:
        # Windows monotonic_ns can report equal adjacent ticks. Construct a
        # strict reversal within the bounded metadata interval explicitly.
        row['finished_ns']=max(row['finished_ns'],row['started_ns']+1)
        changed['finished_ns']=max(changed['finished_ns'],row['finished_ns'])
        for event in e:event['monotonic_ns']=row['started_ns']
        e[2]['monotonic_ns']=row['started_ns']+1
        assert e[2]['monotonic_ns']>e[3]['monotonic_ns']
    if boundary!='reversed_clock':
        # Preserve valid monotone times to isolate the handler/order defect.
        for event,stamp in zip(e,sorted(x['monotonic_ns'] for x in e)):event['monotonic_ns']=stamp
    raw=canonical_json(changed)
    case,=review_native_response_recording(raw,prepared=p,wire_packet=w)['cases']
    assert not case['native_handler_conversion_builder_complete']
    assert not case['scoped_internal_option_application_observed']
    review=review_native_option_application(raw,prepared=p,wire_packet=w);case,=review['cases']
    assert not case['native_option_internal_and_output_correlated']
    assert not review['whole_check_verified'] and not review['actual_native_consumption_qualified']
    assert b'EXAMPLE-owned-private-boundary' not in raw


def test_monotone_equal_ticks_are_not_a_new_clock_precision_requirement(originals):
    p,packet,w=originals;changed=deepcopy(packet);row=changed['rows'][0]
    for event in row['events']:event['monotonic_ns']=row['started_ns']
    case,=review_native_response_recording(canonical_json(changed),prepared=p,wire_packet=w)['cases']
    assert case['native_handler_conversion_builder_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_fixed_chat_nonstream_handler_keeps_conversion_then_builder_nested_in_handler(version,tmp_path):
    p=prepared(tmp_path,version,'/v1/chat/completions');m,app,_=fixture(tmp_path,version,p,full_chat=True);m.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','messages':[{'role':'user','content':'EXAMPLE-owned-private-chat-boundary'}],'max_tokens':1,'return_token_ids':True})
        raw=m.seal()
    finally:m.abort()
    packet=json.loads(raw);review=review_native_option_application(raw,prepared=p,wire_packet=wire(p,packet))
    case,=review['cases'];assert case['native_handler_conversion_builder_complete'] and case['native_option_internal_and_output_correlated']
    assert not review['whole_check_verified'] and b'EXAMPLE-owned-private-chat-boundary' not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_inconsistent_recording_survives_as_original_but_report_cannot_claim_native_consumption(version,tmp_path):
    from guard_sglang.native_c.response_native_execution import NativeResponseContentExecutor
    from guard_sglang.native_c.response_option_review import review_native_option_report
    from test_native_c_response_execution import produce
    class Executor(NativeResponseContentExecutor):
        def __init__(self,config,**kwargs):super().__init__(config,collect_native=self.collect,**kwargs)
        def collect(self,p):
            packet=json.loads(self.monitor.seal())
            for row in packet['rows']:
                if len(row['events'])==6:
                    events=row['events'];ticks=sorted(e['monotonic_ns'] for e in events)
                    events[:]=[events[i] for i in (0,5,1,2,3,4)]
                    for e,t in zip(events,ticks):e['monotonic_ns']=t
            return canonical_json(packet)
        def run(self,check,env,values,adapter,workdir):
            p=self.prepare(check,env,values)[3];m,app,_=fixture(tmp_path,version,p);self.monitor=m
            world=self.runner.__self__;previous=world.backend
            class Backend:
                def handle(self,origin,request):
                    _,messages=dispatch(app,p['endpoint'],request['body']);body=messages[1]['body'].decode()
                    return {'id':request['id'],'outcome':messages[0]['status'],'body':body,'body_bytes':len(body.encode())}
            world.backend=Backend();m.start()
            try:return super().run(check,env,values,adapter,workdir)
            finally:world.backend=previous;m.abort()
    store,evd,result,report,_,_=produce(tmp_path,version,endpoint='/v1/completions',executor_class=Executor)
    reviewed=review_native_option_report(store,report.ref(),evd.ref())
    case=next(x for x in reviewed['option_application_review']['cases'] if x['case']=='option:return_token_ids')
    assert not case['native_handler_conversion_builder_complete'] and not case['native_option_internal_and_output_correlated']
    assert reviewed['original_security_verdict']==result.verdicts.security.value
    assert not reviewed['actual_native_consumption_qualified'] and not reviewed['whole_check_verified']
