"""Actual Runtime producers -> saved/query-projected records -> platform HTTP API.

Only upstream HTTP transport is replaced. No AWS or listening sockets are used.
"""
import json
import time
from unittest.mock import Mock, patch

import httpx
import pytest

from byul_platform.sources.runtime import LiveRuntimeSource, RuntimeClient
from byul_platform.sources.checklist_evidence import supporting_evidence
from byul_platform.sources.checklist_links import checks_for_record, coverage
from serving_runtime.gateway.auth import CHAT_ROUTE, COMPLETIONS_ROUTE
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.gateway.relay import Relay
from serving_runtime.gateway.relay_protocol import engine_error, engine_rejection
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.gateway.request_flow import RequestFlow, ConcurrencyLimiter
from serving_runtime.gateway.route_rejections import RouteRejections
from serving_runtime.gateway.validator import validate_request
from serving_runtime.observation.query import QueryService
from serving_runtime.observation.incident_summary import request_view_summary
from serving_runtime.observation.store import JsonlStore
from serving_runtime.observation.observation_feed import ObservationFeed
from serving_runtime.observation.collectors import Collector
from serving_runtime.policy.policy import load_policy
from serving_runtime.policy.policy_state import load_revocations
from test_mvp_request_boundaries import BackendResponse, BackendConnection, RequestIO, POLICY, body

RID='a'*32
MARKER='SENSITIVE_NO_AUDIT_9274'


def page(records,tmp_path):
    query=QueryService(records.store,JsonlStore(tmp_path/'engine.jsonl'),records.status,'session')
    result=query.request_page()
    return {'detail_level':'summary','requests':[request_view_summary(r) for r in result['requests']],
            'window':result['window']}


def record_decision(tmp_path,decision,attempted):
    policy=load_policy(POLICY)
    records=RequestRecords(tmp_path,'session',lambda:policy,'mock')
    records.clear_context(COMPLETIONS_ROUTE)
    row=records.build('final',RID,decision,attempted=attempted,backend_receipt='not_queried',
                      response='completed' if decision.result=='ALLOWED' else 'failed',error_code=None)
    assert records.append(row)
    return records


def live(example_client,request_page=None,route_doc=None,collector_doc=None,status=200):
    calls=[]
    def respond(request):
        path=request.url.path;calls.append(path)
        if path=='/api/requests':return httpx.Response(200,json=request_page or {'requests':[]})
        if path=='/api/collectors':return httpx.Response(status,json=collector_doc or {'collectors':[]})
        if path=='/api/route-rejections':return httpx.Response(status,json=route_doc or {'items':[]})
        if path=='/api/observations':return httpx.Response(200,json={'observations':[],'counts':{'total':0}})
        return httpx.Response(404)
    client=RuntimeClient('http://runtime.test',None,transport=httpx.MockTransport(respond))
    example_client.app.state.byul.runtime=LiveRuntimeSource(client,'http://runtime.test')
    return client,calls


def counts(client):
    response=client.get('/api/runtime/checks')
    assert response.status_code==200,response.text
    return {row['update']['id']:row['observed_events'] for row in response.json()['items']}


@pytest.mark.parametrize('prompt,check',[([1,2],'REQ-08'),([[1],[2]],'REQ-08'),([], 'REQ-09'),
    (['first','second'],'REQ-09'),([True],'REQ-09'),([-1],'REQ-09'),({'text':MARKER},'REQ-09')])
def test_real_request_flow_token_ids_distinct_from_other_invalid_inputs(example_client,tmp_path,prompt,check):
    policy=load_policy(POLICY);records=RequestRecords(tmp_path,'session',lambda:policy,'mock')
    engine=Mock();engine.receipt_not_queried.return_value='not_queried';relay=Mock(request_deadline_s=5)
    flow=RequestFlow(BackendConfig.mock(('127.0.0.1',1)),lambda:policy,lambda:load_revocations(None),
                     records,engine,relay,ConcurrencyLimiter(1))
    response=RequestIO(json.dumps({'model':'test-model','prompt':prompt}).encode())
    flow.completions(response,RID)
    assert response.sent==(400,'INVALID_PROMPT_TYPE')
    relay.relay.assert_not_called()
    assert MARKER not in records.store.path.read_text()
    c,_=live(example_client,page(records,tmp_path))
    try:
        result=counts(example_client)
        assert result[check]==1
        assert result['REQ-09' if check=='REQ-08' else 'REQ-08']==0
    finally:c.close()


@pytest.mark.parametrize('field',['input_ids','prompt_token_ids'])
def test_explicit_token_id_entry_is_recorded_without_values(field):
    decision=validate_request(body(**{field:[984371]}),'application/json',load_policy(POLICY))
    assert decision.reason_code=='UNSUPPORTED_FIELD' and decision.rule_id=='token_id_input'
    assert '984371' not in decision.message


@pytest.mark.parametrize('route',[CHAT_ROUTE,COMPLETIONS_ROUTE])
@pytest.mark.parametrize('stream',[False,True])
@pytest.mark.parametrize('kind',['removed','clean','depth_failed','invalid_json'])
def test_actual_relay_privacy_proof_survives_summary_api(example_client,tmp_path,route,stream,kind):
    document=json.loads(body())
    if route==COMPLETIONS_ROUTE:document.pop('messages');document['prompt']='safe input'
    allowed=validate_request(json.dumps(document).encode(),'application/json',load_policy(POLICY),
                             request_kind='chat' if route==CHAT_ROUTE else 'completions')
    value={'id':'response1','object':'text_completion','choices':[{'message':{'content':'safe output'}} if route==CHAT_ROUTE else {'text':'safe output'}],
           'usage':{'prompt_tokens':1,'completion_tokens':1,'total_tokens':2}}
    if kind=='removed':value['private_debug']=MARKER
    if kind=='depth_failed':
        nested={'private_debug':MARKER}
        for _ in range(70):nested={'nested':nested}
        value['vendor']=nested
    payload=json.dumps(value).encode() if kind!='invalid_json' else b'{broken'
    wire=b'data: '+payload+b'\n\ndata: [DONE]\n\n' if stream else payload
    upstream=BackendConnection(BackendResponse([wire],stream=stream))
    response=RequestIO(body(stream=stream))
    with patch.object(BackendConfig,'connection',return_value=(upstream,'/engine')):
        relay=Relay(BackendConfig.mock(('127.0.0.1',1)),1,1,1)
        if stream:
            decision,_,_=relay.relay_stream(response,RID,document,allowed,time.monotonic(),lambda:None,route=route)
            result=b''.join(response.chunks)
        else:decision,result=relay.relay(RID,document,allowed,route=route)
    if kind in {'removed','depth_failed'}:assert MARKER.encode() not in (result or b'')
    records=record_decision(tmp_path,decision,True)
    assert MARKER not in records.store.path.read_text()
    row=page(records,tmp_path)['requests'][0]
    evidence=row['delivery'].get('response_evidence')
    if kind=='invalid_json':assert evidence is None
    else:
        assert evidence.get('failed' if kind=='depth_failed' else 'removed' if kind=='removed' else 'checked') is True
    c,_=live(example_client,page(records,tmp_path))
    try:assert counts(example_client)['REQ-13']==(0 if kind=='invalid_json' else 1)
    finally:c.close()


@pytest.mark.parametrize('status',[400,401,403,429])
def test_actual_error_projection_has_value_free_evidence(example_client,tmp_path,status):
    allowed=validate_request(body(),'application/json',load_policy(POLICY))
    decision=engine_rejection(status,MARKER.encode(),allowed,truncated=False)
    records=record_decision(tmp_path,decision,True)
    assert MARKER not in records.store.path.read_text()
    c,_=live(example_client,page(records,tmp_path))
    try:assert counts(example_client)['REQ-13']==1
    finally:c.close()


@pytest.mark.parametrize('code,expected',[('ENGINE_TIMEOUT',1),('ENGINE_DEADLINE',1),('STREAM_IDLE_TIMEOUT',1),
    ('STREAM_WRITE_TIMEOUT',1),('STREAM_DEADLINE',1),('CLIENT_DISCONNECTED',0),('ENGINE_UNREACHABLE',0),('ENGINE_BAD_RESPONSE',0)])
def test_timeout_classification_requires_actual_final_delivery(example_client,tmp_path,code,expected):
    allowed=validate_request(body(),'application/json',load_policy(POLICY))
    decision=engine_error(504,code,'safe',allowed)
    records=record_decision(tmp_path,decision,True)
    c,_=live(example_client,page(records,tmp_path))
    try:assert counts(example_client)['LIF-04']==expected
    finally:c.close()


def test_oversize_buffered_response_is_distinct_from_general_bad_response(example_client,tmp_path):
    allowed=validate_request(body(),'application/json',load_policy(POLICY))
    upstream=BackendConnection(BackendResponse([b'x'*257]))
    with patch.object(BackendConfig,'connection',return_value=(upstream,'/engine')),patch('serving_runtime.gateway.relay._COMPLETION_BODY_LIMIT',256):
        decision,result=Relay(BackendConfig.mock(('127.0.0.1',1)),1,1,1).relay(RID,json.loads(body()),allowed)
    assert decision.reason_code=='ENGINE_BAD_RESPONSE' and decision.rule_id=='response_size_limit' and result is None
    records=record_decision(tmp_path,decision,True)
    c,_=live(example_client,page(records,tmp_path))
    try:assert counts(example_client)['LIF-04']==1
    finally:c.close()


@pytest.mark.parametrize('rule',['input_validation','token_id_input','response_size_limit'])
def test_new_rules_do_not_count_started_or_incompatible_dispositions(rule):
    for phase,attempted,result in [('started',False,'INVALID'),('final',True,'ALLOWED')]:
        linked=checks_for_record({'phase':phase,'decision':{'rule_id':rule,'result':result},'delivery':{'attempted':attempted}},'gateway')
        assert not {'REQ-08','REQ-09','LIF-04'} & set(linked)


def test_response_proof_is_boolean_allowlisted_and_request_local(tmp_path):
    allowed=validate_request(body(),'application/json',load_policy(POLICY))
    allowed.response_evidence.update({'checked':True,'removed':MARKER,'other':MARKER})
    records=record_decision(tmp_path,allowed,True)
    assert page(records,tmp_path)['requests'][0]['delivery']['response_evidence']=={'checked':True}
    fresh=validate_request(body(),'application/json',load_policy(POLICY))
    assert fresh.response_evidence == {}
    assert MARKER not in records.store.path.read_text()


def test_actual_route_audit_is_separate_support_without_inference_event(example_client,tmp_path):
    audit=RouteRejections(tmp_path)
    audit.record(RID,'GET','/missing?token='+MARKER,404,'NOT_FOUND')
    doc=audit.query(limit=100)
    result=supporting_evidence(doc,{'collectors':[]})
    assert len(result)==1 and result[0]['check_id']=='REQ-02'
    assert MARKER not in json.dumps(result) and 'path' not in result[0]
    assert not any(row['observed_events'] for row in coverage([],supporting_evidence=result)['items'])
    c,calls=live(example_client,route_doc=doc)
    try:
        batch=example_client.app.state.byul.runtime.events()
        assert batch.candidates==[]
        evidence=example_client.app.state.byul.runtime.checklist_evidence(include_route_details=True)
        assert evidence==result and '/api/route-rejections' in calls
    finally:c.close()


def test_real_feed_loss_to_collector_is_support_not_fabricated_flow(example_client,tmp_path):
    from datetime import datetime,timezone
    now=datetime.now(timezone.utc).isoformat()
    path=tmp_path/'hubble.jsonl'
    path.write_text(json.dumps({'lost_events':{'source':'PERF_EVENT_RING_BUFFER','num_events_lost':'5','cpu':1},'time':now})+'\n')
    feed=ObservationFeed(kind='hubble',path=path,data_dir=tmp_path/'feeds',data_origin='synthetic',
                         environment='local',run_id='test',kube_context='kind-runtime-lab')
    collector=Collector('observation_feed_hubble',feed.collect,1,15)
    collector.collect()
    assert feed.store.read_all()==([],[])
    snap=collector.snapshot()
    assert snap['last_value']['lost_events_total']==5
    c,_=live(example_client,collector_doc={'collectors':[snap]})
    try:
        runtime=example_client.app.state.byul.runtime
        evidence=runtime.checklist_evidence()
        loss=next(x for x in evidence if x['check_id']=='OBS-11')
        assert loss['metrics']['lost_events_total']==5
        assert runtime.events().candidates==[]
        response=example_client.get('/api/runtime/checks')
        assert response.status_code==200,response.text
        doc=response.json()
        assert doc['supporting_evidence']==evidence
        assert next(r for r in doc['items'] if r['update']['id']=='OBS-11')['observed_events']==0
    finally:c.close()


@pytest.mark.parametrize('status,state',[(404,'unsupported'),(503,'unavailable')])
def test_missing_side_feeds_are_explicit(example_client,status,state):
    c,calls=live(example_client,status=status)
    try:
        evidence=example_client.app.state.byul.runtime.checklist_evidence()
        assert any(x['check_id']=='OBS-11' and x['state']==state for x in evidence)
        assert '/api/route-rejections' not in calls
    finally:c.close()


def test_support_feed_authorization_is_not_hidden(example_client):
    from byul_platform.sources.runtime import RuntimeUnauthorized
    c,_=live(example_client,status=403)
    try:
        with pytest.raises(RuntimeUnauthorized):example_client.app.state.byul.runtime.checklist_evidence()
    finally:c.close()


@pytest.mark.parametrize('value',[0,-1,True,'3',None])
def test_unknown_or_zero_loss_is_not_positive_missing_event_evidence(value):
    row={'source':'observation_feed_hubble','state':'ok','last_value':{'lost_events_total':value}}
    assert supporting_evidence(None,{'collectors':[row]})==[]


def test_stale_loss_is_marked_historical_and_errors_are_not_echoed():
    rows=[{'source':'observation_feed_hubble','state':'stale','last_error':MARKER,
           'last_value':{'lost_events_total':3,'last_storage_error_class':MARKER}}]
    doc=supporting_evidence(None,{'collectors':rows})
    assert doc[0]['state']=='stale' and doc[0]['historical'] is True
    assert MARKER not in json.dumps(doc)


def test_replace_preserves_evidence_and_relay_reuse_starts_clean():
    from dataclasses import replace
    from serving_runtime.gateway.response_evidence import note_response_evidence
    original=validate_request(body(),'application/json',load_policy(POLICY))
    note_response_evidence(original,'removed')
    copied=replace(original)
    assert copied.response_evidence=={'checked':True,'removed':True}
    assert 'response_evidence' not in repr(copied)
    upstream=BackendConnection(BackendResponse([b'{broken']))
    with patch.object(BackendConfig,'connection',return_value=(upstream,'/engine')):
        result,_=Relay(BackendConfig.mock(('127.0.0.1',1)),1,1,1).relay(RID,json.loads(body()),copied)
    assert result.response_evidence=={}
    assert original.response_evidence=={'checked':True,'removed':True}
    failure=engine_error(502,'ENGINE_BAD_RESPONSE','safe',copied)
    assert failure.response_evidence==copied.response_evidence
    assert failure.response_evidence is not copied.response_evidence


def test_current_first_collector_error_is_not_historical():
    collector=Collector('observation_feed_hubble',lambda: (_ for _ in ()).throw(FileNotFoundError(MARKER)),1,15)
    collector.collect()
    snap=collector.snapshot()
    result=supporting_evidence(None,{'collectors':[snap]})
    assert len(result)==1 and result[0]['current_state']=='error'
    assert result[0]['state']=='error' and result[0]['historical'] is False and result[0]['metrics']=={}
    assert MARKER not in json.dumps(result)


def test_current_collector_error_and_retained_loss_are_dated_separately():
    from serving_runtime.observation.collectors import CollectionFailure
    collector=Collector('observation_feed_hubble',lambda:{'lost_events_total':3},1,15)
    with patch('serving_runtime.observation.collectors._utc_now',return_value='2026-12-16T01:00:00Z'):
        collector.collect()
    collector.fetch=lambda: (_ for _ in ()).throw(OSError(MARKER))
    with patch('serving_runtime.observation.collectors._utc_now',return_value='2026-12-16T01:00:01Z'):
        collector.collect()
    result=supporting_evidence(None,{'collectors':[collector.snapshot()]})[0]
    assert result['current_state']=='error' and result['historical'] is True
    assert result['metrics']=={'lost_events_total':3}
    collector.fetch=lambda: (_ for _ in ()).throw(CollectionFailure(MARKER,last_value={'lost_events_total':4}))
    with patch('serving_runtime.observation.collectors._utc_now',return_value='2026-12-16T01:00:02Z'):
        collector.collect()
    result=supporting_evidence(None,{'collectors':[collector.snapshot()]})[0]
    assert result['current_state']=='error' and result['historical'] is False
    assert result['metrics']=={'lost_events_total':4}


def test_actual_expired_relay_deadline_is_linked_without_a_backend_call(example_client,tmp_path):
    allowed=validate_request(body(),'application/json',load_policy(POLICY))
    with patch.object(BackendConfig,'connection') as connect:
        decision,result=Relay(BackendConfig.mock(('127.0.0.1',1)),1,1,1).relay(
            RID,json.loads(body()),allowed,started_at=time.monotonic()-2)
    connect.assert_not_called()
    assert decision.reason_code=='ENGINE_DEADLINE' and result is None
    records=record_decision(tmp_path,decision,True)
    c,_=live(example_client,page(records,tmp_path))
    try:assert counts(example_client)['LIF-04']==1
    finally:c.close()


@pytest.mark.parametrize('route',[CHAT_ROUTE,COMPLETIONS_ROUTE])
def test_actual_stream_size_limit_records_exact_limit_rule(example_client,tmp_path,route):
    document=json.loads(body())
    if route==COMPLETIONS_ROUTE:document.pop('messages');document['prompt']='safe'
    allowed=validate_request(json.dumps(document).encode(),'application/json',load_policy(POLICY),
                             request_kind='chat' if route==CHAT_ROUTE else 'completions')
    value={'choices':[{'delta':{'content':'a'*1000}} if route==CHAT_ROUTE else {'text':'a'*1000}]}
    wire=b'data: '+json.dumps(value).encode()+b'\n\ndata: [DONE]\n\n'
    upstream=BackendConnection(BackendResponse([wire],stream=True));client=RequestIO(body(stream=True))
    target='serving_runtime.gateway.relay._CHAT_SSE_LINE_LIMIT' if route==CHAT_ROUTE else 'serving_runtime.gateway.relay._COMPLETION_STREAM_BODY_LIMIT'
    with patch.object(BackendConfig,'connection',return_value=(upstream,'/engine')),patch(target,128):
        decision,outcome,_=Relay(BackendConfig.mock(('127.0.0.1',1)),1,1,1).relay_stream(
            client,RID,document,allowed,time.monotonic(),lambda:None,route=route)
    assert outcome in {'oversized_chat_stream','oversized_completion_stream'}
    assert decision.rule_id=='response_size_limit'
    records=record_decision(tmp_path,decision,True)
    c,_=live(example_client,page(records,tmp_path))
    try:assert counts(example_client)['LIF-04']==1
    finally:c.close()


def test_route_support_details_follow_actual_platform_login_roles(tmp_path):
    from fastapi.testclient import TestClient
    from byul_platform.config import Settings
    from byul_platform.main import create_app
    from byul_platform.accounts import AccountStore
    app=create_app(Settings(platform_data_dir=tmp_path/'data',web_dist=tmp_path/'none',login_enabled=True))
    audit=RouteRejections(tmp_path/'audit');audit.record(RID,'GET','/missing?token='+MARKER,404,'NOT_FOUND')
    doc=audit.query()
    with TestClient(app) as client:
        backend,calls=live(client,route_doc=doc)
        try:
            response=client.get('/api/runtime/checks');assert response.status_code==401
            assert calls==[]
            assert client.post('/api/auth/login',json={'username':'admin','password':'admin'}).status_code==200
            response=client.get('/api/runtime/checks');assert response.status_code==200,response.text
            support=response.json()['supporting_evidence']
            assert not any(x['kind']=='route_rejection' for x in support)
            # Administrator is intentionally distinct from the existing evidence-export role.
            exporter_password=AccountStore(tmp_path/'data/accounts/accounts.json').create('review-exporter','evidence_exporter')
            assert client.post('/api/auth/login',json={'username':'review-exporter','password':exporter_password}).status_code==200
            response=client.get('/api/runtime/checks');assert response.status_code==200,response.text
            support=response.json()['supporting_evidence']
            assert any(x['kind']=='route_rejection' and x['reference']==doc['items'][0]['event_id'] for x in support)
            password=AccountStore(tmp_path/'data/accounts/accounts.json').create('review-viewer','viewer')
            assert client.post('/api/auth/login',json={'username':'review-viewer','password':password}).status_code==200
            calls.clear()
            response=client.get('/api/runtime/checks');assert response.status_code==200,response.text
            support=response.json()['supporting_evidence']
            assert not any(x['kind']=='route_rejection' for x in support)
            assert any(x['state']=='restricted' for x in support)
            assert '/api/route-rejections' not in calls
            assert MARKER not in response.text and doc['items'][0]['event_id'] not in response.text
        finally:backend.close()


def test_request_download_needs_matching_final_gateway_record():
    from copy import deepcopy
    from byul_platform.sources.checklist_links import coverage

    at = "2026-12-17T00:00:00Z"
    record = dict(request_id=RID, phase="final", recorded_at=at)
    event = dict(source="gateway", event_id="req:" + RID, scope=dict(request_id=RID),
                 recorded_at=at, native=dict(record=record))

    def request(events, authorized=True):
        docs = coverage(events, include_requests=authorized)
        return next(row for row in docs["items"] if row["update"]["id"] == "OBS-01").get("latest_request_id")

    assert request([event]) == RID
    assert request([event], False) is None
    assert request([event, event]) is None
    assert request([dict(event, scope={"request_id": "f"*32})]) is None
    assert request([dict(event, event_id="req:"+"f"*32)]) is None
    assert request([dict(event, recorded_at=None)]) is None
    assert request([dict(event, source="other", related_checks=["OBS-01"])]) is None
    incomplete = deepcopy(event)
    incomplete["native"]["record"]["phase"] = "started"
    assert request([incomplete]) is None
