"""Owned fixed-body option calibration; no engine/network/actor qualification."""
import json
import pytest
from guard_sglang.native_c.response_native_review import review_native_response_recording
from guard_sglang.native_c.response_option_review import review_native_option_application
from test_native_c_response_native import prepared,fixture,dispatch,wire


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_completions_zero_logprobs_is_observed_as_applied_not_disabled(version,tmp_path):
    p=prepared(tmp_path,version,extra_forbidden=('logprobs',));monitor,app,_=fixture(tmp_path,version,p);monitor.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-zero','max_tokens':1,'logprobs':0})
        raw=monitor.seal()
    finally:monitor.abort()
    packet=json.loads(raw);review=review_native_response_recording(raw,prepared=p,wire_packet=wire(p,packet,case='option:logprobs'))
    case,=review['cases']
    assert case['native_handler_conversion_builder_complete'] and case['option_present_in_parsed_request']
    assert case['scoped_internal_option_application_observed'] and case['native_option_output_field_observed']
    assert b'EXAMPLE-private-zero' not in raw and not review['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('option',['echo','logprobs','return_token_ids'])
def test_actual_fixed_option_boundaries_require_stable_category_and_builder_and_wire_output(version,tmp_path,option):
    p=prepared(tmp_path,version,extra_forbidden=(option,));monitor,app,_=fixture(tmp_path,version,p);monitor.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-option','max_tokens':1,option:1 if option=='logprobs' else True})
        raw=monitor.seal()
    finally:monitor.abort()
    packet=json.loads(raw);review=review_native_option_application(raw,prepared=p,wire_packet=wire(p,packet,case='option:'+option));case,=review['cases']
    assert case['parsed_option_category_stable_across_native_boundaries'] and case['native_option_enabled_at_builder_return']
    assert case['native_option_internal_and_output_correlated']
    assert not review['category_equality_is_exact_value_equality'] and not review['whole_check_verified']
    assert b'EXAMPLE-private-option' not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_parsed_object_can_change_after_conversion_without_claiming_builder_effect(version,tmp_path):
    p=prepared(tmp_path,version);monitor,app,_=fixture(tmp_path,version,p)
    # Only the existing explicit EXAMPLE dependency is changed. Selected fixed
    # HTTP/conversion/builder functions and their source/code gates stay intact.
    closure=dict(zip(app.app.__code__.co_freevars,(x.cell_contents for x in app.app.__closure__)))
    instance=closure['instance']
    async def handle(request,raw_request):
        converted,same=instance._convert_to_internal_request(request,raw_request)
        assert same is request and converted.return_prompt_token_ids is True
        request.return_token_ids=False
        return instance._build_completion_response(request,[{'text':'EXAMPLE-owned-output','output_ids':[0],'prompt_token_ids':[0],
            'meta_info':{'id':'EXAMPLE-mutation','finish_reason':{'type':'length'},'input_token_logprobs':[]}}],1)
    instance.handle_request=handle;monitor.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-category-change','max_tokens':1,'return_token_ids':True})
        raw=monitor.seal()
    finally:monitor.abort()
    packet=json.loads(raw);review=review_native_option_application(raw,prepared=p,wire_packet=wire(p,packet));case,=review['cases']
    assert case['native_handler_conversion_builder_complete'] and case['scoped_internal_option_application_observed']
    assert not case['parsed_option_category_stable_across_native_boundaries']
    assert not case['native_option_enabled_at_builder_return'] and not case['native_option_internal_and_output_correlated']
    assert not review['actual_native_consumption_qualified'] and not review['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_option_supplement_consumes_same_original_Guard_report_without_changing_verdict(version,tmp_path):
    from guard_sglang.native_c.response_native_execution import NativeResponseContentExecutor
    from guard_sglang.native_c.response_option_review import review_native_option_report
    from test_native_c_response_execution import produce
    class Executor(NativeResponseContentExecutor):
        def __init__(self,config,**kwargs):super().__init__(config,collect_native=lambda p:self.monitor.seal(),**kwargs)
        def run(self,check,env,values,adapter,workdir):
            p=self.prepare(check,env,values)[3];monitor,app,_=fixture(tmp_path,version,p);self.monitor=monitor
            world=self.runner.__self__;previous=world.backend
            class Backend:
                def handle(self,origin,request):
                    _,messages=dispatch(app,p['endpoint'],request['body']);body=messages[1]['body'].decode()
                    return {'id':request['id'],'outcome':messages[0]['status'],'body':body,'body_bytes':len(body.encode())}
            world.backend=Backend();monitor.start()
            try:return super().run(check,env,values,adapter,workdir)
            finally:world.backend=previous;monitor.abort()
    store,evd,result,report,_,_=produce(tmp_path,version,endpoint='/v1/completions',executor_class=Executor)
    reviewed=review_native_option_report(store,report.ref(),evd.ref())
    case=next(x for x in reviewed['option_application_review']['cases'] if x['case']=='option:return_token_ids')
    assert case['native_option_internal_and_output_correlated']
    assert reviewed['original_security_verdict']==result.verdicts.security.value
    assert not reviewed['actual_native_consumption_qualified'] and not reviewed['whole_check_verified']
