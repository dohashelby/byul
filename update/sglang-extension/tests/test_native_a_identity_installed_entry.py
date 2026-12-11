"""Installed selected diagnostic path: missing receiver never becomes PASS."""
import pytest
from guard_sglang.provider import SGLangProvider
from test_native_a_identity_gateway_trials import setup


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_identity_selector_uses_existing_finite_plan_and_never_grants_delivery(version,tmp_path):
    check,_,env,_,_,collector,sent,cuts,values=setup(tmp_path,version)
    factory = SGLangProvider().executor('request_binding', 'sglang-owned-identity-Gateway', version)
    assert callable(factory)
    ex=factory({'sglang_owned_identity_gateway_live':dict(collector=collector,local_example=True)})
    assert not sent and not cuts
    draft=ex.run(check,env,values,None,tmp_path/'selected')
    assert draft.status=='ABORTED' and draft.data_origin=='EXAMPLE'
    assert len(sent)==8 and len(cuts)==1 and not draft.observations['collection_complete'].value
    assert not draft.observations['output_binding_verified'].collected
    assert not collector.snapshot()['pair_callback_is_concurrency_evidence']
    assert not collector.snapshot()['independent_arrival_verified']
