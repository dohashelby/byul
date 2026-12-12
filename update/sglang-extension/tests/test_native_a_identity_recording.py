"""Current private source/session/wire contracts, never image/GPU qualification."""
import asyncio
from copy import deepcopy
import hashlib
import time
import pytest
from guard.models import sha256_hex,canonical_json
from guard_sglang.native_a import sglang_reuse_a_identity_sensor as sensor
from guard_sglang.native_a.sglang_reuse_a_identity_preparation import candidate_session,validate_session,bind_exact_selection,source_profile
from guard_sglang.native_a.sglang_reuse_a_identity_recording import parse_recording,canonical
from guard_sglang.native_a.sglang_reuse_a_send_wait import SglangReuseASendBinding,wrap_send
from test_native_a_exact_asgi import fixture,context,fingerprint


def world(version):
    assets,private,prepared=candidate_session(version,slot='lif10',include_flow=False,include_scheduler=False)
    registry,_,_=fixture(version);selection=deepcopy(registry.scope)
    selection['identity_session_sha256']=prepared['private_files'][sensor.session_paths('lif10')[1]]['sha256']
    prepared=bind_exact_selection(prepared,selection,observe_send_wait=True)
    return assets,private,prepared


def wire(version):
    assets,private,prepared=world(version);scope=prepared['exact_selection_scope'];release=source_profile(version)
    ctx=context();request='a'*64;invocation='b'*64;events=[]
    binding=SglangReuseASendBinding(sha256_hex(canonical_json(scope)),request,invocation,None,sha256_hex(canonical_json(ctx)))
    async def send(message):return message
    observed=wrap_send(send,binding=binding,fingerprint=fingerprint,
        emit=lambda e,p:events.append((e,p,time.monotonic_ns())),context_provider=context,
        app_closed=lambda:False,window_ns=scope['window_ns'])
    asyncio.run(observed({'type':'http.response.body'}))
    start=events[0][2]-1_000_000
    entries=[('START',{'schema':sensor.SCHEMA,'profile':prepared['profile'],'commit':release['source_commit'],
        'session':prepared['session'],'settings_sha256':prepared['assets']['request-identity-lif10-settings.json']['sha256'],
        'sensor_sha256':prepared['assets']['owned_a/sglang_reuse_a_identity_sensor.py']['sha256'],
        'request_key_sha256':prepared['private_files'][sensor.session_paths('lif10')[1]]['sha256'],
        'context':ctx,'producer_authenticated':False},start)]
    for module in (sensor.SOURCE_MODULE,sensor.IO_MODULE):
        entries.append(('MODULE',{'module':module,'verified':True,
            'source_sha256':release['sources'][module.replace('.','/')+'.py']['sha256'],
            'code_sha256':'c'*64},start+len(entries)))
    def app(phase):return {'phase':phase,'asgi_request_hmac_sha256':request,'asgi_invocation_hmac_sha256':invocation,
        'more_body':None,'output_delivery_verified':False}
    entries.append(('SG_IDENTITY_ASGI',app('APP_ENTER'),start+len(entries)))
    for phase,present in [('CALL',False),('RETURN',True)]:
        entries.append(('SG_ASSIGNMENT',{'phase':phase,'point':sensor.POINT,'source_module':sensor.SOURCE_MODULE,
            'source_verified':True,'operation':1,'scope_identity_matched':True,'asgi_request_hmac_sha256':request,
            'asgi_invocation_hmac_sha256':invocation,'native_owner_hmac_sha256':'d'*64,
            'worker_connection_verified':False,'output_delivery_verified':False,'gpu_resource_release_verified':False,
            'requests':[{'native_request_hmac_sha256':'e'*64,'state_present':present}]},start+len(entries)))
    entries+=events
    entries+=[('SG_IDENTITY_ASGI',app('APP_RETURN'),events[-1][2]+1),('END',{'reason':'SEALED'},events[-1][2]+2)]
    rows=[];previous='0'*64
    for seq,(event,payload,stamp) in enumerate(entries):
        row=canonical({'seq':seq,'event':event,'monotonic_ns':stamp,'previous_sha256':previous,'payload':payload})
        rows.append(row);previous=hashlib.sha256(row).hexdigest()
    return b''.join(rows),prepared,private,assets


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_separate_private_key_and_exact_bound_send_wire_reaches_private_parser(version):
    raw,prepared,private,assets=wire(version)
    assert 'guard_request_identity_sensor.py' not in assets
    assert 'owned_a/sglang_reuse_a_identity_sensor.py' in assets
    assert validate_session(prepared)==assets
    assert all(name not in prepared['assets'] for name in private)
    assert all(sha256_hex(value)==prepared['private_files'][name]['sha256'] for name,value in private.items())
    _,result=parse_recording(raw,prepared)
    assert result['schema']=='guard-sglang-owned-a-request-identity-summary/1'
    assert result['observed_assignment_count']==1 and result['recording_closed'] is True
    assert result['physical_process_binding_verified'] is result['producer_authenticated'] is False
    parsed,=result['asgi_send_wait'].values();pair,=parsed['pairs']
    assert pair['phase']=='RETURN' and parsed['output_delivery_verified'] is parsed['whole_scope_complete'] is False
    assert len(result['asgi_send_wait_events'])==2
    assert result['gaps']==[]


def test_unbound_send_events_and_private_receipt_mutation_are_rejected():
    raw,prepared,_,_=wire('0.5.23')
    unbound=deepcopy(prepared);unbound['exact_selection_scope']=None;unbound['asgi_send_wait_enabled']=False
    validate_session(unbound)
    with pytest.raises(ValueError,match='SGLANG_A_ASGI_SEND_WAIT_NOT_BOUND'):parse_recording(raw,unbound)
    changed=deepcopy(prepared);changed['native_producer_registered']=True
    with pytest.raises(ValueError,match='SGLANG_A_IDENTITY_SESSION_UNVERIFIED'):validate_session(changed)


def test_original_hash_chain_cannot_be_replaced_by_summary_flags():
    raw,prepared,_,_=wire('0.5.22')
    with pytest.raises(ValueError):parse_recording(raw[:-1],prepared)
    lines=raw.splitlines(keepends=True);lines[1]=lines[1].replace(b'"verified":true',b'"verified":false')
    with pytest.raises(ValueError):parse_recording(b''.join(lines),prepared)


def test_private_factory_session_parse_and_selection_binding_are_explicit():
    from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
    assets,private,prepared=evidence_contract('sglang_owned_identity_session','0.5.23',
        slot='lif10',include_flow=False,include_scheduler=False)
    assert 'guard_request_identity_sensor.py' not in assets
    assert 'owned_a/sglang_reuse_a_identity_sensor.py' in assets
    assert validate_session(prepared)==assets
    assert len(private)==1 and prepared['native_producer_registered'] is False
    raw,bound,_,_=wire('0.5.23')
    rows,summary=evidence_contract('sglang_owned_identity_parse',raw,bound)
    assert rows and len(summary['asgi_send_wait_events'])==2


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_A_private_bundle_preserves_all_B_fixed_root_helpers(version):
    from guard_sglang.native_b.supply import prepare_supply_session,PINS
    a_assets,_,_=candidate_session(version,slot='lif10',include_flow=False,include_scheduler=False)
    b_assets,_,_=prepare_supply_session(version,'sup12')
    shared=set(a_assets)&set(b_assets)
    assert shared=={'guard_lifecycle_base.py','guard_sealed_session.py'}
    assert all(a_assets[name]==b_assets[name] for name in shared)
    assert 'guard_request_identity_sensor.py' not in a_assets
    merged={**b_assets,**a_assets}
    assert sha256_hex(merged['guard_request_identity_sensor.py'])==PINS['sglang_request_identity_sensor.py.txt']
