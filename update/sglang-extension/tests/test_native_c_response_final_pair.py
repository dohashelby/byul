"""Native body hashes/counts are required, not a new socket/actor proof."""
from copy import deepcopy
import json
import pytest
from guard.models import canonical_json
from guard_sglang.native_c.response_native_review import review_native_response_recording
from guard_sglang.native_c.response_option_review import review_native_option_application
from test_native_c_response_native import prepared,fixture,dispatch,wire


@pytest.fixture(params=['0.5.22','0.5.23'])
def original(request,tmp_path):
    version=request.param;p=prepared(tmp_path,version);m,app,_=fixture(tmp_path,version,p);m.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-final-pair-private','max_tokens':1,'return_token_ids':True})
        raw=m.seal()
    finally:m.abort()
    packet=json.loads(raw);w=wire(p,packet)
    # This field is produced by the unchanged actual C225 receipt runner.
    w['rows'][0]['probe_body_utf8_bytes']=packet['rows'][0]['response_bytes']
    return p,packet,w


@pytest.mark.parametrize('change',['missing_native_digest','other_native_digest','other_native_count',
    'missing_probe_count','boolean_probe_count','empty_request_count'])
def test_same_normalized_hash_pair_is_insufficient_when_native_original_is_missing_or_inconsistent(original,change):
    p,packet,w=original;packet=deepcopy(packet);w=deepcopy(w);row=packet['rows'][0]
    if change=='missing_native_digest':row['response_bytes_sha256']=None
    elif change=='other_native_digest':row['response_bytes_sha256']='e'*64
    elif change=='other_native_count':row['response_bytes']+=1
    elif change=='missing_probe_count':w['rows'][0].pop('probe_body_utf8_bytes')
    elif change=='boolean_probe_count':w['rows'][0]['probe_body_utf8_bytes']=True
    else:row['request_bytes']=0
    raw=canonical_json(packet);review=review_native_option_application(raw,prepared=p,wire_packet=w);case,=review['cases']
    assert case['pair_state']=='UNIQUE_HASH_PAIR'
    assert not case['native_handler_conversion_builder_complete']
    assert not case['native_option_internal_and_output_correlated']
    assert not review['whole_check_verified'] and not review['actual_native_consumption_qualified']
    assert b'EXAMPLE-final-pair-private' not in raw


def test_same_native_bytes_and_probe_utf8_bytes_remain_bounded_correlation_without_socket_or_actor_proof(original):
    p,packet,w=original;case,=review_native_response_recording(canonical_json(packet),prepared=p,wire_packet=w)['cases']
    assert case['native_handler_conversion_builder_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_final_body_count_mismatch_is_retained_in_EVD_but_cannot_become_native_report_completion(version,tmp_path):
    from guard_sglang.native_c.response_native_execution import NativeResponseContentExecutor
    from guard_sglang.native_c.response_option_review import review_native_option_report
    from test_native_c_response_execution import produce
    class Executor(NativeResponseContentExecutor):
        def __init__(self,config,**kwargs):super().__init__(config,collect_native=self.collect,**kwargs)
        def collect(self,p):
            packet=json.loads(self.monitor.seal())
            for row in packet['rows']:row['response_bytes']+=1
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
    assert not case['native_body_and_probe_utf8_bytes_correlated']
    assert not case['native_handler_conversion_builder_complete'] and not case['native_option_internal_and_output_correlated']
    assert reviewed['original_security_verdict']==result.verdicts.security.value
    assert not reviewed['whole_check_verified'] and not reviewed['actual_native_consumption_qualified']
