"""Separate selected-wrapper corroboration; never rewrite native decisions."""
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from guard.adapters.vllm_lifecycle_sensor import code_digest
from .gateway_auth import read_gateway_auth
from . import gateway_wrapper_origin as source

LIMIT=2*1024**2

# Exact descriptor reproduced with CPython 3.12.14 from the reviewed wrapper.
# The source is still pinned, and the whole descriptor must match one build.
_REVIEWED_CPYTHON_3_12_14={
    '_BoundFlow.__getattr__':'6f8d5660dee8df922d237c0fb7ae79924b9e5a9472232ed1d47439a92302fcce',
    '_BoundFlow.__init__':'de9b549d7052a655a02dab7d4d80b7977ee21aa5e1257a6301573a65b1b3b75e',
    '_BoundFlow.chat':'9267e245b34ba0bdd7fe817ce88cfa9a13099d15bbf73d1524ec47e0da7e0e8c',
    '_BoundFlow.completions':'9fe1380193c22b7bb5234e603f29032e9084c457548f0ef0aad26000e596d0a8',
    '_BoundIO.__getattr__':'6bc4a30d079a319a66dcaf78684993febd992d5d927d78ea8f9ddf9c7b1c3389',
    '_BoundIO.__init__':'dabda3d326f8522f101f797d8e02e96e7f0b9b18802e20c46cd83a614bad8fce',
    '_BoundIO.send_error_decision':'5c761166d4e275130e5a3da371ce687f27a3bcdddf046726d08655114bd46f53',
    'original_selected_handler':'8880dfac93cadbe534b22e9cf05521866fb6788f1072e3e4dc2bbe20b61cc456',
}

def read_wrapper_origin(raw,native_raw,prepared,*,env,policy,wrapper_raw):
    native=read_gateway_auth(native_raw,prepared,env=env,policy=policy)
    descriptor=source.wrapper_descriptor(wrapper_raw,code_digest)
    reviewed_descriptor={**descriptor,'code_sha256':_REVIEWED_CPYTHON_3_12_14}
    value=strict_json(raw,limit=LIMIT)
    fields={'schema','scope_sha256','context','wrapper_source','witness_source_sha256','native_original_sha256',
        'closed','metadata_failures','rows','producer_authenticated','actual_actor_authority_verified',
        'independent_clock_verified','whole_check_verified'}
    if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-sglang-gateway-wrapper-origin/1'
            or value['scope_sha256']!=native['scope_sha256'] or value['context']!=native['context']
            or value['wrapper_source'] not in (descriptor,reviewed_descriptor)
            or value['witness_source_sha256']!=sha256_hex(Path(source.__file__).read_bytes())
            or value['native_original_sha256']!=sha256_hex(native_raw) or value['closed'] is not True
            or type(value['metadata_failures']) is not int or not 0<=value['metadata_failures']<2**63
            or type(value['rows']) is not list or len(value['rows'])>2*prepared['scope']['max_calls']
            or any(value[k] is not False for k in ('producer_authenticated','actual_actor_authority_verified',
                'independent_clock_verified','whole_check_verified'))):
        raise ValueError('C_WRAPPER_ORIGIN_SCOPE_OR_SOURCE_CHANGED')
    native_events=[strict_json(line,limit=16384)['payload'] for line in native_raw.splitlines()
        if strict_json(line,limit=16384)['event']=='GATEWAY_AUTH_DECISION']
    seen=set();pairs={};digest=lambda v:type(v) is str and len(v)==64 and all(c in '0123456789abcdef' for c in v)
    keys={'operation','phase','point','request_sha256','gate_payload_sha256','native_monotonic_ns','observed_monotonic_ns',
        'local_endpoint_sha256','peer_address_sha256','connection_kind','original_handler_frames_verified'}
    for row in value['rows']:
        if (type(row) is not dict or set(row)!=keys or type(row['operation']) is not int
                or not 1<=row['operation']<=prepared['scope']['max_calls'] or row['phase'] not in ('CALL','RETURN')
                or row['point']!='role_gate' or row['original_handler_frames_verified'] is not True
                or row['connection_kind'] not in ('TCP','TLS')
                or any(not digest(row[k]) for k in ('request_sha256','gate_payload_sha256','local_endpoint_sha256','peer_address_sha256'))
                or type(row['native_monotonic_ns']) is not int or type(row['observed_monotonic_ns']) is not int
                or not prepared['scope']['window_ns']['start_ns']<=row['native_monotonic_ns']<=row['observed_monotonic_ns']<=prepared['scope']['window_ns']['end_ns']):
            raise ValueError('C_WRAPPER_ORIGIN_EVENT_INVALID')
        key=(row['operation'],row['phase'])
        matches=[e for e in native_events if e['operation']==key[0] and e['phase']==key[1]]
        if (key in seen or len(matches)!=1 or sha256_hex(canonical_json(matches[0]))!=row['gate_payload_sha256']
                or matches[0]['request_sha256']!=row['request_sha256'] or matches[0]['point']!='role_gate'
                or matches[0]['monotonic_ns']!=row['native_monotonic_ns']):
            raise ValueError('C_WRAPPER_ORIGIN_NATIVE_EVENT_CHANGED')
        seen.add(key);pairs.setdefault(row['operation'],{})[row['phase']]=row
    joined=[]
    for op,rows in pairs.items():
        if set(rows)!={'CALL','RETURN'}:continue
        first,last=rows['CALL'],rows['RETURN'];decisions=[d for d in native['decisions'] if d['operation']==op]
        if (any(first[k]!=last[k] for k in ('request_sha256','local_endpoint_sha256','peer_address_sha256','connection_kind'))
                or first['observed_monotonic_ns']>last['observed_monotonic_ns'] or len(decisions)!=1):
            raise ValueError('C_WRAPPER_ORIGIN_PAIR_CHANGED')
        joined.append({'operation':op,'request_sha256':last['request_sha256'],'local_endpoint_sha256':last['local_endpoint_sha256'],
            'peer_address_sha256':last['peer_address_sha256'],'connection_kind':last['connection_kind'],
            'native_decision':decisions[0],'selected_wrapper_original_handler_socket_correlated':True})
    return {'schema':'guard-sglang-gateway-wrapper-origin-review/1','scope_sha256':native['scope_sha256'],
        'native_original_sha256':native['original_sha256'],'wrapper_original_sha256':sha256_hex(raw),
        'source_descriptor':value['wrapper_source'],'bounded_native_recording_complete':native['bounded_accounting_consistent'],
        'wrapper_metadata_failures':value['metadata_failures'],'pairs':joined,
        'all_recorded_pairs_correlated':bool(value['metadata_failures']==0 and joined and 2*len(joined)==len(value['rows'])
            and native['bounded_accounting_consistent']),
        'native_decisions_unmodified':True,'producer_authenticated':False,'actual_actor_authority_verified':False,
        'independent_clock_verified':False,'whole_check_verified':False}

def join_wrapper_client_receipt(raw,native_raw,prepared,client_raw,*,env,policy,wrapper_raw):
    from .gateway_auth import join_gateway_auth_receipt
    original=join_gateway_auth_receipt(native_raw,prepared,client_raw,env=env,policy=policy)
    review=read_wrapper_origin(raw,native_raw,prepared,env=env,policy=policy,wrapper_raw=wrapper_raw)
    decision=original['decision'];matches=[] if decision is None else [r for r in review['pairs']
        if r['request_sha256']==decision['request_sha256'] and r['operation']==decision['operation']]
    return {'schema':'guard-sglang-gateway-wrapper-client-join/1','native_client_join':original,
        'wrapper_review':review,'selected_wrapper_original_handler_socket_correlated':bool(
            original['single_source_decision_correlated'] and review['all_recorded_pairs_correlated'] and len(matches)==1),
        'producer_authenticated':False,'actual_actor_authority_verified':False,'independent_clock_verified':False,'whole_check_verified':False}

def recipe_files():
    from .gateway_req13_inference import recipe_files as parent
    return parent()|{Path(__file__)}
