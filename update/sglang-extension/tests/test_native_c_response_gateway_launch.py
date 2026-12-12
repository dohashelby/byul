"""Deployment-source preparation only; no process, socket or recording starts."""
from pathlib import Path
from copy import deepcopy
import ast,json
import pytest
from guard.models import Environment,Policy,Plan,CheckDef,canonical_json,sha256_hex
from guard_sglang.native_c.response_gateway_launch import prepare_response_gateway_launch
from guard_sglang.native_c.gateway_auth_launch import REQUEST,prepare_launch,_checked
from guard_sglang.native_c.gateway_auth import prepare_gateway_auth
from guard_sglang.native_c.gateway_auth_collection import gateway_reader
from test_native_c_response_gateway_probe import selection


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing_subject','same_subject','wrong_target','bound_too_small'])
def test_explicit_REQ13_bootstrap_uses_original_source_closed_replay_without_dispatch(tmp_path,version,state):
    args,world=selection(tmp_path,version)
    subjects={'general':{'principal_sha256':'a'*64,'roles':['viewer']},
        'admin':{'principal_sha256':'b'*64,'roles':['admin']}}
    kw=dict(selection=args,session='6'*32,approved_auth_config_sha256='c'*64,
        subjects=subjects,window_duration_ns=30*10**9,max_calls=32)
    if state=='missing_subject':subjects.pop('admin')
    if state=='same_subject':subjects['admin']['principal_sha256']='a'*64
    if state=='wrong_target':args['route_target']['kubernetes']['engine']['pod_uid']='EXAMPLE-other'
    if state=='bound_too_small':kw['max_calls']=1
    if state!='normal':
        with pytest.raises(ValueError):prepare_response_gateway_launch(**kw)
        assert not world.calls
        return
    assets,meta=prepare_response_gateway_launch(**kw);value=json.loads(assets[REQUEST])
    assert value['check']['id']=='REQ-13' and value['target']==args['route_target']
    assert value['runtime_source']==dict(sorted(value['runtime_source'].items()))
    assert list(value['runtime_source'])==sorted(value['runtime_source'])
    assert not meta['entrypoint_dispatched'] and not meta['target_generation_verified']
    assert not meta['actual_actor_authority_verified'] and not meta['producer_authenticated']
    assert not world.calls and not meta['guard_REQ03_begin_launch_compatible']
    source=assets['gateway-auth-launch-bootstrap.py'];tree=ast.parse(source)
    imports={a.name for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
    assert imports=={'hashlib','os','stat','types'} and b'guard_sglang' not in source and b'from guard' not in source
    # The private process ABI remains produced by the original agent at actual
    # begin(). This context is explicitly a structural test input, no live PID.
    context={'pid':1,'start_ticks':1,'uid':1,'pid_namespace':1,'time_namespace':1,
        'boot_sha256':'d'*64,'time_offsets_sha256':'e'*64}
    _,prepared=prepare_gateway_auth(env=args['env'],policy=args['policy'],session=kw['session'],
        plan_sha256=args['plan'].content_sha256,target_sha256=meta['response_descriptor']['scope']['target_sha256'],
        attempt_sha256=meta['response_descriptor']['scope']['attempt_sha256'],context=context,
        approved_auth_config_sha256=kw['approved_auth_config_sha256'],subjects=subjects,
        window_ns={'start_ns':1,'end_ns':kw['window_duration_ns']+1},max_calls=kw['max_calls'],
        runtime_source=value['runtime_source'])
    # Actual agent publication is canonical JSON; the source recipe must be
    # byte-stable after that round trip without relaxing the strict reader.
    replay=json.loads(canonical_json(prepared))
    assert gateway_reader(replay,env=args['env'],policy=args['policy'])
    with pytest.raises(ValueError):_checked(assets[REQUEST],meta['request_sha256'])
    assert not prepared['producer_authenticated']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_REQ03_launch_assets_keep_exact_golden_bytes(version):
    root=Path(__file__).parent/'fixtures/native_c_launch_golden'/version
    kw=json.loads((root/'inputs.json').read_bytes())
    for key,model in [('env',Environment),('policy',Policy),('plan',Plan),('check',CheckDef)]:
        kw[key]=model.model_validate(kw[key])
    assets,meta=prepare_launch(**kw)
    assert {k:sha256_hex(v) for k,v in assets.items()}==json.loads((root/'asset-pins.json').read_bytes())
    assert not meta['entrypoint_dispatched'] and not meta['producer_authenticated']
