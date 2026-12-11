"""Converter metadata categories, fixed public bodies, no numeric/engine proof."""
import json,types
import pytest
from guard_sglang.native_c.response_native import _points
from guard_sglang.native_c.response_option_review import review_native_option_application
from test_native_c_response_native import prepared,fixture,dispatch,wire


def collect(tmp_path,version,requested,internal):
    p=prepared(tmp_path,version,extra_forbidden=('logprobs',));m,app,table=fixture(tmp_path,version,p)
    serving=table[_points(version,p['endpoint'])['convert'][0]];original=serving.GenerateReqInput
    def dependency(**kw):
        # Only the existing explicit inert EXAMPLE constructor is varied.
        # Fixed HTTP/converter/builder bodies and source gates remain intact.
        kw['top_logprobs_num']=internal
        return original(**kw)
    serving.GenerateReqInput=dependency;m.start()
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-owned-private-logprob-count','max_tokens':1,'logprobs':requested})
        raw=m.seal()
    finally:m.abort()
    packet=json.loads(raw)
    return raw,review_native_option_application(raw,prepared=p,wire_packet=wire(p,packet,case='option:logprobs'))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('requested,internal',[(0,1),(1,0),(1,None)])
def test_mismatched_converter_count_category_cannot_claim_correlated_option_application(tmp_path,version,requested,internal):
    raw,review=collect(tmp_path,version,requested,internal);case,=review['cases']
    assert case['native_handler_conversion_builder_complete'] and case['scoped_internal_option_application_observed']
    assert not case['native_option_internal_and_output_correlated']
    assert case['completion_logprobs_count_category_correlated'] is False
    assert not case['exact_logprobs_count_verified']
    assert not review['whole_check_verified'] and not review['actual_native_consumption_qualified']
    assert b'EXAMPLE-owned-private-logprob-count' not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('requested,internal',[(0,0),(1,1),(1,2)])
def test_equal_coarse_count_category_preserves_metadata_fact_without_exact_value_claim(tmp_path,version,requested,internal):
    raw,review=collect(tmp_path,version,requested,internal);case,=review['cases']
    assert case['native_option_internal_and_output_correlated']
    assert case['completion_logprobs_count_category_correlated'] is True
    # Even1and2share a category. No raw numeric value was collected by this
    # existing producer, so metadata cannot certify exact parameter equality.
    assert not case['exact_logprobs_count_verified'] and not review['category_equality_is_exact_value_equality']
    assert not review['whole_check_verified'] and not review['actual_native_consumption_qualified']
    assert b'EXAMPLE-owned-private-logprob-count' not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_Guard_report_keeps_converter_flag_but_not_a_mismatched_option_correlation(version,tmp_path,monkeypatch):
    from guard_sglang.native_c.response_native_execution import NativeResponseContentExecutor
    from guard_sglang.native_c.response_option_review import review_native_option_report
    import test_native_c_response_execution as examples
    from copy import deepcopy
    from guard.models import canonical_json,sha256_hex
    from guard.core.select import select
    original_example=examples.example
    def selected_example(tmp,release,state='complete',endpoint='/v1/chat/completions'):
        env,pol,plan,pack,world,cfg=original_example(tmp,release,state,endpoint)
        # Existing prepared(...extra_forbidden=...) uses the same stronger
        # EXAMPLE-only option fixture. No allowed field/operating policy expands.
        values=deepcopy(pol.values)
        values['REQ-13']['forbidden_return_options']=sorted(set(values['REQ-13']['forbidden_return_options'])|{'logprobs'})
        pol=pol.model_copy(deep=True,update={'values':values}).seal();plan=select(pack,[env],pol)
        policy_raw=canonical_json(pol.to_dict());plan_raw=canonical_json(plan.to_dict())
        (tmp/'policy.json').write_bytes(policy_raw);(tmp/'plan.json').write_bytes(plan_raw)
        cfg['policy_sha256']=sha256_hex(policy_raw);cfg['selected_plan_raw_sha256']=sha256_hex(plan_raw)
        return env,pol,plan,pack,world,cfg
    monkeypatch.setattr(examples,'example',selected_example)
    produce=examples.produce
    class Executor(NativeResponseContentExecutor):
        def __init__(self,config,**kw):super().__init__(config,collect_native=lambda p:self.monitor.seal(),**kw)
        def run(self,check,env,values,adapter,workdir):
            p=self.prepare(check,env,values)[3];m,app,table=fixture(tmp_path,version,p);self.monitor=m
            serving=table[_points(version,p['endpoint'])['convert'][0]];original=serving.GenerateReqInput
            def dependency(**kw):kw['top_logprobs_num']=0;return original(**kw)
            serving.GenerateReqInput=dependency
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
    case=next(c for c in reviewed['option_application_review']['cases'] if c['case']=='option:logprobs')
    assert case['scoped_internal_option_application_observed']
    assert case['completion_logprobs_count_category_correlated'] is False
    assert not case['native_option_internal_and_output_correlated'] and not case['exact_logprobs_count_verified']
    assert reviewed['original_security_verdict']==result.verdicts.security.value
    assert not reviewed['actual_native_consumption_qualified'] and not reviewed['whole_check_verified']
