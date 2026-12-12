"""Original selected transport preparation, no Gateway/network/engine startup."""
from copy import deepcopy
from pathlib import Path
import json,ast
import pytest
from guard.models import canonical_json,sha256_hex,load_pack
from guard.core.select import select
from tests.builders import ROOT,policy
from test_native_c_response_execution import example
from guard_sglang.native_c.response_gateway_probe import (
    prepare_response_gateway_observer,create_response_gateway_transport)
from guard_sglang.native_c.role_probe import CapturingBase,original_probe_bytes


def selection(tmp_path,version,*,gateway_only=False):
    env,old,_,_,world,cfg=example(tmp_path,version)
    pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['REQ-13']
    values=deepcopy(old.values);values['REQ-13']['required_targets']=['gateway'] if gateway_only else ['engine','gateway']
    pol=policy(pack.ref(),scope={'include':['REQ-13']},values=values);plan=select(pack,[env],pol)
    target=json.loads(Path(cfg['upstream']['target']).read_bytes())
    routes={k:deepcopy(v) for k,v in world.t.items() if k!='gateway_known_routes'}
    return dict(check=check,env=env,policy=pol,plan=plan,target=target,route_target=routes,
        attempt_id='EXAMPLE-response-gateway-actor',endpoint='/v1/chat/completions',
        protocol_raw=Path(cfg['protocol_source']).read_bytes()),world


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','other_engine','unsealed_plan','gateway_not_selected','non_example_policy'])
def test_reused_header_program_and_actual_transport_pin_are_selected_without_dispatch(tmp_path,version,state):
    args,world=selection(tmp_path,version)
    if state=='other_engine':args['route_target']['kubernetes']['engine']['pod_uid']='EXAMPLE-wrong-engine'
    if state=='unsealed_plan':args['plan']=args['plan'].model_copy(update={'content_sha256':'0'*64})
    if state=='non_example_policy':
        args['policy']=policy(args['policy'].pack,data_origin='MEASURED',scope={'include':['REQ-13']},values=args['policy'].values)
        args['plan']=select(load_pack(ROOT/'packs/PACK-BASELINE'),[args['env']],args['policy'])
    if state=='gateway_not_selected':
        values=deepcopy(args['policy'].values);values['REQ-13']['required_targets']=['engine']
        args['policy']=policy(args['policy'].pack,scope={'include':['REQ-13']},values=values)
        args['plan']=select(load_pack(ROOT/'packs/PACK-BASELINE'),[args['env']],args['policy'])
    before=deepcopy(args['route_target'])
    if state!='normal':
        with pytest.raises(ValueError):create_response_gateway_transport(selection=args,runner=world.runner)
    else:
        transport,descriptor=create_response_gateway_transport(selection=args,runner=world.runner)
        assert descriptor==prepare_response_gateway_observer(**args)
        assert isinstance(transport.base,CapturingBase) and not transport.base.receipts
        assert transport.source_sha256==sha256_hex(transport.source.encode())
        assert any(isinstance(n,ast.Constant) and n.value==original_probe_bytes() for n in ast.walk(ast.parse(transport.source)))
        assert descriptor['scope']['target_sha256']==sha256_hex(canonical_json(args['route_target']))
        assert descriptor['response_target_sha256']==sha256_hex(canonical_json(args['target']))
        assert 'safe_error' in descriptor['gateway_cases']
        assert not descriptor['request_count_or_body_changed'] and not descriptor['actual_actor_authority_verified']
    assert args['route_target']==before and not world.calls
