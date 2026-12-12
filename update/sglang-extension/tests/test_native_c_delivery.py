"""Actual Runtime pure build/persist methods, EXAMPLE objects, no requests."""
from copy import deepcopy
from types import SimpleNamespace
import threading
import pytest
from guard.models import canonical_json,sha256_hex,utcnow
from guard_sglang.native_c.delivery import project_delivery


def originals(version='0.5.23'):
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.gateway.validator import Decision
    from serving_runtime.gateway.relay import response_id_receipt
    from serving_runtime.observation.native_receipts import NativeReceiptFeed
    policy=SimpleNamespace(target_id='owned-target',schema_version='runtime-mvp/1.2',profile='default',
        policy_id='owned-policy',policy_version='1',cache_isolation=None)
    state=SimpleNamespace(policy=policy,sha256='a'*64,path='EXAMPLE-private-policy-path')
    writer=object.__new__(RequestRecords);writer._policy_state=lambda:state;writer._policy_bundle=None
    writer._backend_kind,writer._environment,writer._run_id='sglang','owned-env','owned-run'
    writer._observation_session_id='2'*32;writer._target_context=lambda:{'target_id':'owned-target','registration':'ok'}
    writer._request_local=threading.local();writer.clear_context('POST /v1/chat/completions');writer.bind_context(state)
    writer.set_auth({'state':'authenticated','principal_id':'EXAMPLE-owner','roles':['inference']})
    writer.set_context({'private':'EXAMPLE-no-network'});rid='1'*32
    d=Decision('ALLOWED',200,'ALLOWED',None,'allowed','test-model',1)
    start=writer.build('started',rid,d,attempted=False,backend_receipt='not_queried',response='none',error_code=None)
    final=writer.build('final',rid,d,attempted=True,backend_receipt=response_id_receipt(rid,'chatcmpl-'+rid,backend_kind='sglang'),
        response='completed',error_code=None,stream=False,http_start_status=200,final_outcome='completed',response_started=True)
    from serving_runtime.observation.native_receipts import select_request
    selected=select_request([start,final],rid);stamp=utcnow().isoformat();target=sha256_hex(('EXAMPLE-target-'+version).encode())
    proof={'schema':'byul-runtime-termination/1','request':selected,'native_projection':{
        'anchor':{},'binding_observed':True,'whole_scope_complete':False},'runtime_native_binding':{'state':'bound'},
        'native_termination_verified':False,'worker_gpu_release_verified':False,'source_data_origin':'EXAMPLE'}
    entry={'request_id':rid,'capture_state':'closed','capture_observed_at':stamp,'projection':proof,
        'projection_sha256':sha256_hex(canonical_json(proof)),'source_capture':{'sha256':'d'*64,'bytes':1,
        'target_sha256':target,'session':'3'*32},'selected_external_request_sha256':sha256_hex(rid.encode()),'session_sealed':True}
    entry['entry_sha256']=sha256_hex(canonical_json(entry))
    source={'schema':'byul-runtime-native-receipt-feed/1','producer_source_sha256':'c'*64,'state':'ok',
        'producer_authenticated':False,'source_data_origin':'EXAMPLE','capture_state':'closed',
        'capture_observed_at':stamp,'generated_at':stamp,'source_event_times':[],'entries':[entry]}
    class Store:
        def __init__(self):self.rows=[]
        def append(self,row):self.rows.append(deepcopy(row))
    store=Store();feed=NativeReceiptFeed('unused-no-file',reader_gid=10010,producer_source_sha256='c'*64,receipt_store=store)
    feed._validate_document(source);feed._persist_entry(source,entry)
    return source,store.rows[0],selected,{'request_sha256':sha256_hex(rid.encode()),
        'producer_sha256':'c'*64,'target_sha256':target,'source_session':'3'*32}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_Runtime_persistence_shape_is_a_copy_and_never_independent_arrival(version):
    source,row,selected,kw=originals(version)
    result=project_delivery(source,[(row,sha256_hex(canonical_json(row)))],selected,**kw)
    assert result['same_native_entry_in_sender_and_receiver']
    assert result['received_at_copied_from_source_generated_at']
    assert not result['independent_arrival_time_verified']
    assert not result['sender_authenticated'] and not result['handler_execution_verified']
    assert not result['whole_scope_complete'] and 'independent_receiver_clock_missing' in result['gaps']
    assert 'EXAMPLE-owner' not in str(result) and '1'*32 not in str(result)


@pytest.mark.parametrize('change',['duplicate-receipt','missing-receipt','wrong-copy','other-generation','promoted-authority'])
def test_missing_or_conflicting_specific_copy_is_never_a_verified_delivery(change):
    source,row,selected,kw=originals();rows=[(row,sha256_hex(canonical_json(row)))]
    if change=='duplicate-receipt':rows*=2
    elif change=='missing-receipt':rows=[]
    elif change=='wrong-copy':row['native_feed_document']['generated_at']='OTHER'
    elif change=='other-generation':kw['target_sha256']='0'*64
    else:source['producer_authenticated']=True
    with pytest.raises(ValueError):project_delivery(source,rows,selected,**kw)


def test_actual_protected_Runtime_reader_and_existing_SGLang_gateway_parser(tmp_path):
    import json,os
    if os.name!='posix':pytest.skip('Runtime protected read is POSIX only')
    from guard_sglang.native_c.delivery import collect_protected
    from guard_sglang.runtime_records import project_attempt
    source,row,selected,kw=originals()
    # The exact Runtime selected request contains its source started/final lines.
    # Construct the ordinary original journal with the same actual pure builder.
    from serving_runtime.gateway.request_records import RequestRecords
    from serving_runtime.gateway.validator import Decision
    from serving_runtime.gateway.relay import response_id_receipt
    policy=SimpleNamespace(target_id='owned-target',schema_version='runtime-mvp/1.2',profile='default',
        policy_id='owned-policy',policy_version='1',cache_isolation=None)
    state=SimpleNamespace(policy=policy,sha256='a'*64,path='EXAMPLE-private-policy-path')
    writer=object.__new__(RequestRecords);writer._policy_state=lambda:state;writer._policy_bundle=None
    writer._backend_kind,writer._environment,writer._run_id='sglang','owned-env','owned-run'
    writer._observation_session_id='2'*32;writer._target_context=lambda:{'target_id':'owned-target','registration':'ok'}
    writer._request_local=threading.local();writer.clear_context('POST /v1/chat/completions');writer.bind_context(state)
    writer.set_auth({'state':'authenticated','principal_id':'EXAMPLE-owner','roles':['inference']})
    writer.set_context({'private':'EXAMPLE-no-network'});rid='1'*32;d=Decision('ALLOWED',200,'ALLOWED',None,'allowed','test-model',1)
    start=writer.build('started',rid,d,attempted=False,backend_receipt='not_queried',response='none',error_code=None)
    final=writer.build('final',rid,d,attempted=True,backend_receipt=response_id_receipt(rid,'chatcmpl-'+rid,backend_kind='sglang'),
        response='completed',error_code=None,stream=False,http_start_status=200,final_outcome='completed',response_started=True)
    # Timestamp values are original metadata, not part of select_request's identity.
    from serving_runtime.observation.native_receipts import select_request
    proof=source['entries'][0]['projection'];proof['request']=select_request([start,final],rid)
    entry=source['entries'][0];entry['projection_sha256']=sha256_hex(canonical_json(proof))
    entry.pop('entry_sha256');entry['entry_sha256']=sha256_hex(canonical_json(entry))
    from serving_runtime.observation.native_receipts import NativeReceiptFeed
    class Store:
        def __init__(self):self.rows=[]
        def append(self,value):self.rows.append(deepcopy(value))
    store=Store();feed=NativeReceiptFeed('unused',reader_gid=os.getgid(),producer_source_sha256=kw['producer_sha256'],receipt_store=store)
    feed._validate_document(source);feed._persist_entry(source,entry)
    row=store.rows[0]
    raw={'gateway':b''.join((json.dumps(x,ensure_ascii=False)+'\n').encode() for x in (start,final)),
        'feed':canonical_json(source),'receipt':(json.dumps(row,ensure_ascii=False)+'\n').encode()}
    paths={}
    for name,value in raw.items():
        path=tmp_path/name;path.write_bytes(value);path.chmod(0o640);paths[name]=path
    from guard.models import canonical_json as canonical
    # The Gateway actor digest is the production normalized principal hash.
    from guard_sglang.runtime_records import _identity
    identity=_identity(start)
    expected={k:identity[k] for k in ('environment','run_id','observation_session_id','target_id','policy_sha256','request_sha256','actor_sha256','model_sha256')}
    result=collect_protected(gateway_path=str(paths['gateway']),gateway_sha256=sha256_hex(raw['gateway']),
        feed_path=str(paths['feed']),feed_sha256=sha256_hex(raw['feed']),receipt_path=str(paths['receipt']),
        receipt_sha256=sha256_hex(raw['receipt']),expected=expected,producer_sha256=kw['producer_sha256'],
        target_sha256=kw['target_sha256'],source_session=kw['source_session'],reader_gid=os.getgid(),
        gateway_owner_uid=os.getuid(),receipt_owner_uid=os.getuid())
    assert result['delivery']['same_native_entry_in_sender_and_receiver']
    assert not result['delivery']['independent_arrival_time_verified'] and not result['whole_scope_complete']
    assert all(paths[k].read_bytes()==v for k,v in raw.items())
