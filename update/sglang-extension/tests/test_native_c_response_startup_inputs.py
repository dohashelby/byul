"""Pure startup request/pre-I/O scope validation; no deployment or engine."""
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c import response_startup as startup,response_startup_agent as agent
from test_native_c_response_execution import example
from test_native_c_response_native import prepared


def request_for(tmp_path,version):
    env,*_=example(tmp_path,version);p=prepared(tmp_path,version)
    _,request=startup.prepare_native_response_startup(env,endpoint=p['endpoint'],
        output_directory='/guard-lifecycle/data/'+'a'*32,startup_output_directory='/guard-lifecycle/data/'+'b'*32)
    return p,request


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['directory','window','count','qualification','extra','reference','version_type'])
def test_invalid_nested_bootstrap_is_rejected_before_any_protected_IO(tmp_path,version,damage):
    p,request=request_for(tmp_path,version);request=deepcopy(request);inner=request['native_bootstrap']
    if damage=='directory':inner['output_directory']='/tmp/EXAMPLE-outside-approved-scope'
    elif damage=='window':inner['window_seconds']=301
    elif damage=='count':inner['max_requests']=True
    elif damage=='qualification':inner['producer_authenticated']=True
    elif damage=='extra':inner['unselected_key']=False
    elif damage=='reference':inner['environment_ref']['kind']='POL'
    else:inner['version']=[]
    request['native_bootstrap_sha256']=sha256_hex(canonical_json(inner))
    calls=[]
    def no_IO(*args,**kwargs):calls.append(True);raise AssertionError('must not reach protected I/O')
    with pytest.raises(ValueError,match='STARTUP_SCOPE_REQUIRED'):
        with startup.open_native_startup_session(p,request=request,read_startup=no_IO,read=no_IO,write=no_IO):
            raise AssertionError('must not enter request context')
    assert not calls


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_native_budget_limits_and_opaque_ENV_id_are_not_redefined(tmp_path,version):
    env,*_=example(tmp_path,version)
    env=env.model_copy(update={'id':'ENV-EXAMPLE-'+('x'*160)}).seal()
    _,request=startup.prepare_native_response_startup(env,endpoint='/v1/completions',
        output_directory='/guard-lifecycle/data/'+'c'*32,startup_output_directory='/guard-lifecycle/data/'+'d'*32,
        window_seconds=300,bootstrap_wait_seconds=600,max_requests=64)
    assert agent.validate_request(request)==request['native_bootstrap']
    request=deepcopy(request);inner=request['native_bootstrap'];inner.update(window_seconds=1,bootstrap_wait_seconds=1,max_requests=1)
    request['native_bootstrap_sha256']=sha256_hex(canonical_json(inner))
    assert agent.validate_request(request)==inner
