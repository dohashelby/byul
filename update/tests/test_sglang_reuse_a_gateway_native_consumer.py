"""Owned EXAMPLE originals; no Gateway request, selection arm or live issuer."""
import base64
from copy import deepcopy
import os
from pathlib import Path
import types

import pytest

from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_request_identity_collection import parse_packet
from guard.adapters.sglang_request_identity_control import (
    SglangReuseAGatewayNativeCapture, sglang_reuse_a_review_gateway_native_originals,
)
from guard.adapters.sglang_request_identity_sensor import decode_key, fingerprint, session_paths
from guard.adapters.sglang_scheduler_flow_sources import release
from guard.models import canonical_json, sha256_hex
from tests.test_sglang_request_identity_collection import packet
from tests.test_sglang_request_identity_recording import events, wire
from tests.test_sglang_scheduler_flow import scheduler_events

PROJECTOR_SHA = '25d7f7d8df0d69f79fc284c43c784c4961d60f700c5d5a7c6814268d41a5206a'


def example(version):
    configured = os.environ.get('BYUL_A_GATEWAY_PROJECTOR_SOURCE')
    if not configured: pytest.skip('requires exact existing C Gateway projector source')
    path = Path(configured); raw = path.read_bytes(); assert sha256_hex(raw) == PROJECTOR_SHA
    module = types.ModuleType('guard.adapters.sglang_audit_auth_runtime_records')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(module))
    _, private, prepared = candidate_session(version, include_request_flow=True, include_scheduler_flow=True)
    key_raw = private[session_paths('req12')[1]]; session, key, key_sha = decode_key(key_raw)
    identity = prepared['request_identity']['req12']; original = events(identity)
    frontend = deepcopy(original[0][1]['context'])
    contexts = {role:{**frontend,'pid':frontend['pid']+offset,'start_ticks':frontend['start_ticks']+offset}
                for role,offset in [('native',0),('selection',0),('client',300),('gateway',400)]}
    expected = {'environment':'EXAMPLE-env','run_id':'EXAMPLE-run','observation_session_id':'EXAMPLE-observer',
        'target_id':'EXAMPLE-target','policy_sha256':'1'*64,
        'actor_sha256':sha256_hex(b'principal:EXAMPLE-actor'),'model_sha256':sha256_hex(b'EXAMPLE-model')}
    scope = {'schema':'guard-sglang-gateway-native-scope/1','cycle_id':'R46-EXAMPLE','version':version,
        'side':'baseline' if version=='0.5.22' else 'candidate',
        **{k:{'kind':kind,'id':kind+'-EXAMPLE','revision':1,'sha256':h*64}
           for k,kind,h in [('plan_ref','PLAN','2'),('policy_ref','POL','3'),('environment_ref','ENV','4')]},
        'attempt_id':'EXAMPLE-one-normal','target_sha256':'5'*64,'binding_sha256':'6'*64,
        'source_manifest_sha256':'7'*64,'slot':'req12','session':session,'method':'POST',
        'path':'/v1/chat/completions','gateway_expected':expected,'producer_contexts':contexts,
        'target_instance':{'pod_uid':'EXAMPLE-pod','container_id':'EXAMPLE-container',
                           'image_digest':'sha256:'+'8'*64,'restart_count':0}}
    scope_sha = sha256_hex(canonical_json(scope)); rid = '9'*32
    external = fingerprint(key,'asgi-header',rid.encode()); inv = 'a'*64
    native_id = fingerprint(key,'native-request',b'EXAMPLE-native')
    entry = {**original[3][1],'asgi_request_hmac_sha256':external,'asgi_invocation_hmac_sha256':inv}
    assignment = deepcopy(original[4][1]); assignment.update(asgi_request_hmac_sha256=external,
        asgi_invocation_hmac_sha256=inv,requests=[{'native_request_hmac_sha256':native_id,'state_present':False}])
    front = original[:3]+[('SG_IDENTITY_ASGI',entry),('SG_ASSIGNMENT',assignment),
        ('SG_ASSIGNMENT',{**assignment,'phase':'RETURN','requests':[{'native_request_hmac_sha256':native_id,'state_present':True}]}),
        ('SG_IDENTITY_ASGI',{**entry,'phase':'RESPONSE_START_SEND_RETURN','http_status':200}),
        ('SG_IDENTITY_ASGI',{**entry,'phase':'BODY_SEND_RETURN','more_body':False}),
        ('SG_IDENTITY_ASGI',{**entry,'phase':'APP_RETURN'}),original[-1]]

    def timed(values, times):
        previous, lines = '0'*64, []
        for seq,((event,payload),stamp) in enumerate(zip(values,times,strict=True)):
            line = canonical_json({'seq':seq,'event':event,'payload':payload,
                                   'previous_sha256':previous,'monotonic_ns':stamp})+b'\n'
            lines.append(line);previous=sha256_hex(line)
        return b''.join(lines)

    doc = packet(prepared,'req12','seal')
    front_raw = timed(front,[100,101,102,1000,1010,1020,1090,1095,1100,1110])
    doc['files'][0].update(wire_b64=base64.b64encode(front_raw).decode(),bytes=len(front_raw),sha256=sha256_hex(front_raw))
    doc['files'][0]['identity'][4]=len(front_raw)
    child_start = deepcopy(original[0][1]);child_start['context'].update(pid=frontend['pid']+100,start_ticks=frontend['start_ticks']+100)
    worker = [('START',child_start)]+[('MODULE',{'module':n.removesuffix('.py').replace('/','.'),'verified':True,
        'source_sha256':v['sha256'],'code_sha256':'b'*64}) for n,v in release(version)['sources'].items()]
    count=len(worker);worker+=scheduler_events(native_id)[:4]+original[-1:]
    worker_raw=timed(worker,list(range(100,100+count))+[1030,1040,1050,1060,1070])
    child=deepcopy(doc['files'][0]);ctx=child_start['context'];child.update(name=f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",
        wire_b64=base64.b64encode(worker_raw).decode(),bytes=len(worker_raw),sha256=sha256_hex(worker_raw),
        context_before=ctx,context_after=deepcopy(ctx));child['identity'][1]+=1;child['identity'][4]=len(worker_raw);doc['files'].append(child)
    projection=parse_packet(doc,prepared,slot='req12',action='seal')
    packet_raw=canonical_json(doc)
    native={'schema':'guard-bound-candidate-request-identity-collection/1','projection':projection,
        **{k:scope[k] for k in ('target_sha256','binding_sha256','environment_ref')},
        'container_identity_stable':True,'packet_sha256':sha256_hex(packet_raw),'producer_authenticated':False}
    row={'schema_version':'runtime-mvp-record/1.0','request_id':rid,'upstream_request_id':rid,
        **{k:expected[k] for k in ('environment','run_id','observation_session_id','target_id')},
        'policy':{'sha256':expected['policy_sha256']},'auth':{'principal_id':'EXAMPLE-actor','roles':['user'],'state':'authenticated'},
        'request':{'model':'EXAMPLE-model'},'backend_kind':'sglang','data_origin':'external_backend',
        'route':'POST /v1/chat/completions','stream':False,'decision':{'result':'ALLOWED','http_status':200},'target':scope['target_instance']}
    start={**row,'phase':'started','recorded_at':'2026-12-04T00:00:00+00:00','delivery':{'attempted':False,'response':'none'}}
    end={**row,'phase':'final','recorded_at':'2026-12-04T00:00:01+00:00','delivery':{'attempted':True,'response':'completed','backend_receipt':'engine_response_id_mismatch'},
        'final_outcome':'completed','http_start_status':200,'response_started':True}
    pins={'runtime/src/serving_runtime/gateway/'+name:'c'*64 for name in ('http_handler.py','backend.py','relay.py','engine_client.py','request_flow.py')}
    client={'schema':'guard-sglang-owned-gateway-normal-receipt/1','scope_sha256':scope_sha,'method':'POST','path':scope['path'],
        'status':200,'capture_complete':True,'response_headers':[['X-Request-ID',rid]],
        'response_body_sha256':'d'*64,'response_body_bytes':16,'context':contexts['client'],'started_ns':100,'finished_ns':200}
    selection={'schema':'guard-sglang-gateway-one-request-selection-receipt/1','scope_sha256':scope_sha,'session':session,
        'selected_request_hmac_sha256':external,'selected_invocation_hmac_sha256':inv,'context':contexts['native'],
        'permit_nonce':'e'*32,'eligible_post_count':1,'valid_from_ns':900,'consumed_ns':999,'valid_through_ns':1200}
    source={'schema':'guard-sglang-gateway-runtime-source-binding/1','scope_sha256':scope_sha,'backend_kind':'sglang',
        'sources':pins,'context':contexts['gateway'],'target_instance':scope['target_instance']}
    originals={k:canonical_json(v) for k,v in [('client',client),('native',native),('selection',selection),('runtime_source',source)]}
    originals.update(packet=packet_raw,journal=canonical_json(start)+b'\n'+canonical_json(end)+b'\n')
    hashes={k:sha256_hex(v) for k,v in originals.items()};trusted={role:sha256_hex(role.encode()) for role in contexts}

    def example_issuer(role, requested_scope, requested_originals):
        assert requested_scope==scope_sha
        return SglangReuseAGatewayNativeCapture(role,scope_sha,requested_originals,
            sha256_hex(canonical_json(contexts[role])),contexts[role]['boot_sha256'],trusted[role],sha256_hex(('EXAMPLE-'+role).encode()))

    args=dict(original_sha256=hashes,scope=scope,prepared=prepared,private_raw=key_raw,expected_key_sha256=key_sha,
        gateway_projector=module.project_attempt,gateway_projector_sha256=PROJECTOR_SHA,runtime_source_pins=pins,
        verify_live_capture=example_issuer,trusted_source_pins=trusted)
    return originals,args,rid,key


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('available',['all','no-live-issuer','no-selection-original','no-private-key'])
def test_owned_normal_original_consumer_preserves_trust_and_missing_inputs(version,available):
    originals,args,rid,key=example(version)
    if available=='no-live-issuer':args['verify_live_capture']=None
    if available=='no-selection-original':
        originals.pop('selection');args['original_sha256'].pop('selection')
    if available=='no-private-key':args['private_raw']=None
    before=deepcopy(originals)
    result=sglang_reuse_a_review_gateway_native_originals(originals,**args)
    assert originals==before and result['request_selection_armed'] is False
    assert result['data_origin']=='EXAMPLE' and result['producer_authenticated'] is False
    assert result['principal_identity_verified'] is result['actual_client_receipt_verified'] is False
    assert result['device_completion_verified'] is result['policy_or_result_record_produced'] is result['whole_scope_complete'] is False
    if available=='all':
        assert result['gaps']==[] and len(result['verified_capture_receipts'])==4
        for record in ('request','execution'):
            witness=result['record_witnesses'][record]
            assert witness['live_source_correspondence_verified'] is True
            assert witness['managed_audit_record_arrival_verified'] is False
            assert witness['python_worker_pair_count']==1
            assert len(witness['asgi_source_references'])==4 and len(witness['worker_source_references'])==2
        assert result['native_collection_gaps']  # Candidate/source limitations are retained.
    else:
        assert result['gaps'] and result['record_witnesses']=={'request':None,'execution':None}
    assert rid not in repr(result) and key.hex() not in repr(result)
