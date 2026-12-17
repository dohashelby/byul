"""Exercise normalized Runtime records and the actual platform HTTP routes."""
import httpx
import pytest

from serving_runtime.enforcement.events import parse_hubble
from byul_platform.sources.checklist_data import CHECKS
from byul_platform.sources.checklist_links import checks_for_record, coverage
from byul_platform.sources.checklist_scope import engine_scope
from byul_platform.sources.runtime import LiveRuntimeSource, RuntimeClient
from byul_platform.sources.runtime_events import gateway_event, observation_event

TIME = '2026-12-16T01:00:05Z'


def target():
    current = dict(pod='engine-1', pod_uid='uid-1', container_id='containerd://1')
    return dict(registration=dict(state='ok', kubernetes=dict(namespace='serving')),
                verification=dict(state='ok'),
                kubernetes=dict(state='ok', last_value=dict(instance=current.copy())),
                instance=dict(state='ok', current=current, scope_started_at='2026-12-16T01:00:00Z',
                              observed_at='2026-12-16T01:00:10Z'))


def flow(direction='INGRESS'):
    return parse_hubble(dict(flow=dict(time=TIME, verdict='DROPPED',
        IP=dict(destination='192.0.2.1'), traffic_direction=direction,
        source=dict(namespace='serving', pod_name='engine-1' if direction=='EGRESS' else 'client-1'),
        destination=dict(namespace='serving', pod_name='engine-1' if direction=='INGRESS' else 'other-1'),
        l4=dict(TCP=dict(destination_port=8000)))), data_origin='synthetic')


@pytest.mark.parametrize('rule', next(row['rules'] for row in CHECKS if row['update']['id']=='REQ-10'))
def test_actual_tool_schema_rules_are_exact_and_source_specific(rule):
    assert checks_for_record(dict(decision=dict(rule_id=rule)), 'gateway') == ['REQ-10']
    assert checks_for_record(dict(rule_id=rule), 'tetragon') == []


def test_unknown_tool_rule_is_not_prefix_matched():
    assert checks_for_record(dict(rule_id='field_opening.tools.unimplemented'), 'gateway') == []


@pytest.mark.parametrize('direction,check', [('INGRESS','REQ-01'), ('EGRESS','PLT-07')])
def test_normalized_hubble_uses_direction_and_independent_engine(direction, check, contracts):
    record = flow(direction)
    scope = engine_scope(target())
    event = observation_event(record, engine_scope=scope)
    assert event['related_checks']==[check]
    assert event['native']['record']==record
    assert contracts.errors('runtime-event',event)==[]
    report = coverage([event],engine_scope=scope)
    assert report['mapping_issues']==[]
    row = next(r for r in report['items'] if r['update']['id']==check)
    assert row['observed_events']==1 and row['observation_state']=='observed'
    assert not {'verdict','pass','approved'} & row.keys()


@pytest.mark.parametrize('change,reason', [
    ({'traffic_direction': None}, 'direction_unavailable'),
    ({'traffic_direction': 'UNKNOWN'}, 'direction_unavailable'),
    ({'observed_at':'2026-12-16T00:59:59Z'}, 'event_outside_engine_generation'),
    ({'observed_at':'2026-12-16T01:00:11Z'}, 'event_outside_engine_generation'),
    ({'observed_at':'2026-12-16T01:00:05'}, 'event_outside_engine_generation'),
    ({'dst':{'namespace':'other','pod':'engine-1'}}, 'engine_endpoint_unconfirmed'),
    ({'dst':{'namespace':'serving','pod':'other-1'}}, 'engine_endpoint_unconfirmed'),
])
def test_ambiguous_hubble_remains_unlinked(change, reason):
    event = observation_event({**flow(), **change})
    report = coverage([event],engine_scope=engine_scope(target()))
    assert sum(row['observed_events'] for row in report['items'])==0
    assert report['mapping_issues'][0]['reason']==reason


@pytest.mark.parametrize('section,field,value', [
    ('registration','state','not_configured'), ('verification','state','blocked'),
    ('kubernetes','state','stale'), ('instance','state','stale'),
    ('instance','scope_started_at',None), ('instance','observed_at',None),
    ('instance','scope_started_at','2026-12-16T01:01:00Z'),
])
def test_unverified_or_stale_target_does_not_establish_engine(section,field,value):
    doc=target(); doc[section][field]=value
    assert engine_scope(doc) is None
    report=coverage([observation_event(flow())],engine_scope=engine_scope(doc))
    assert report['mapping_issues'][0]['reason']=='engine_scope_unavailable'
    assert not any(row['observed_events'] for row in report['items'])


def test_conflicting_pod_uid_does_not_bind_same_pod_name():
    doc=target();doc['kubernetes']['last_value']['instance']['pod_uid']='previous-uid'
    assert engine_scope(doc) is None


def test_common_observation_requires_actual_request_or_management_event():
    assert checks_for_record({},'gateway')==[]
    assert checks_for_record({},'management_listener')==[]
    assert checks_for_record(dict(phase='final',request_id='a'*32),'gateway')==['OBS-01']
    assert checks_for_record(dict(kind='management_access',event_id='b'*32),'management_listener')==['OBS-01']
    assert checks_for_record(dict(phase='final',request_id='not-an-id'),'gateway')==[]
    assert checks_for_record(dict(health_state='unknown'),'engine_health')==[]


def test_management_summary_requires_valid_feed_key_when_event_id_is_redacted():
    summary = dict(kind="management_access", event_key="c" * 64)
    assert checks_for_record(summary, "management_listener") == ["OBS-01"]
    assert checks_for_record(summary, "gateway") == []
    assert checks_for_record(dict(summary, kind="other"), "management_listener") == []
    assert checks_for_record(dict(summary, event_id="invalid"), "management_listener") == []
    for key in (None, 42, "c" * 63, "z" * 64):
        assert checks_for_record(dict(summary, event_key=key), "management_listener") == []


def test_declared_links_are_counted_separately_from_observation():
    raw=dict(request_id='a'*32, phase='final', recorded_at=TIME, data_origin='synthetic',
             decision=dict(rule_id='authentication', result='DENIED'),delivery=dict(attempted=False),
             related_checks=['CHK-REQ-004','REQ-10','CHK-SUP-001','REQ-10'])
    event=gateway_event(raw)
    report=coverage([event])
    rows={r['update']['id']:r for r in report['items']}
    assert rows['REQ-04']['observed_events']==rows['REQ-04']['declared_events']==1
    assert rows['REQ-04']['related_events']==1
    assert rows['REQ-10']['observed_events']==0 and rows['REQ-10']['declared_events']==1
    assert rows['REQ-10']['observation_state']=='declared'
    assert len(report['items'])==37 and report['excluded_count']==40


def install_live(example_client, target_status=200, doc=None, record=None):
    calls=[]
    def respond(request):
        calls.append(request.url.path)
        if request.url.path=='/api/target':return httpx.Response(target_status,json=doc if doc is not None else target())
        if request.url.path=='/api/requests':return httpx.Response(200,json={'requests':[]})
        if request.url.path=='/api/observations':
            rows=[record if record is not None else flow()] if request.url.params.get('source')=='hubble' else []
            return httpx.Response(200,json=dict(observations=rows,counts=dict(total=len(rows))))
        return httpx.Response(404)
    client=RuntimeClient('http://runtime.test',None,transport=httpx.MockTransport(respond))
    example_client.app.state.byul.runtime=LiveRuntimeSource(client,'http://runtime.test')
    return client,calls


@pytest.mark.parametrize('direction,check',[('INGRESS','REQ-01'),('EGRESS','PLT-07')])
def test_actual_api_events_and_checks_normalize_the_same_hubble(example_client,direction,check):
    client,calls=install_live(example_client,record=flow(direction))
    try:
        result=example_client.get('/api/runtime/events')
        assert result.status_code==200,result.text
        assert result.json()['items'][0]['related_checks']==[check]
        result=example_client.get('/api/runtime/checks')
        assert result.status_code==200,result.text
        doc=result.json();rows={r['update']['id']:r for r in doc['items']}
        assert rows[check]['observed_events']==1
        assert rows['PLT-07' if check=='REQ-01' else 'REQ-01']['observed_events']==0
        assert doc['mapping_issues']==[] and calls.count('/api/target')==1
    finally:client.close()


@pytest.mark.parametrize('status',[404,503])
def test_unavailable_target_returns_unconfirmed_api_mapping(example_client,status):
    client,_=install_live(example_client,target_status=status)
    try:
        response=example_client.get('/api/runtime/checks')
        assert response.status_code==200,response.text
        report=response.json()
        assert report['mapping_issues'][0]['reason']=='engine_scope_unavailable'
        assert not any(row['observed_events'] for row in report['items'])
    finally:client.close()


def test_target_permission_failure_is_explicit(example_client):
    client,_=install_live(example_client,target_status=403)
    try:
        result=example_client.get('/api/runtime/checks')
        assert result.status_code==502,result.text
        assert result.json()['detail']['code']=='RUNTIME_UNAUTHORIZED'
    finally:client.close()


def test_legacy_directionless_hubble_does_not_require_new_target_endpoint(example_client):
    old=flow();old.pop('traffic_direction')
    client,calls=install_live(example_client,target_status=403,record=old)
    try:
        result=example_client.get('/api/runtime/checks')
        assert result.status_code==200,result.text
        assert '/api/target' not in calls
        assert result.json()['mapping_issues'][0]['reason']=='direction_unavailable'
    finally:client.close()


def test_runtime_validator_decisions_reach_the_api_with_req10(example_client):
    from serving_runtime.gateway.agent_fields import validate_agent_fields
    from serving_runtime.policy.policy import FieldOpeningPolicy, ToolsOpeningPolicy, StructuredOutputPolicy
    from byul_platform.sources.runtime import EventBatch

    for document, policy in (
        ({"tools": []}, FieldOpeningPolicy(tools=ToolsOpeningPolicy(enabled=False))),
        ({"response_format": {"type": "json_schema", "json_schema": {"name": "example", "schema": {"type": "object"}}}},
         FieldOpeningPolicy(structured_output=StructuredOutputPolicy(enabled=False), legacy_agent=True)),
    ):
        result = validate_agent_fields(document, policy, principal_roles=frozenset(), auto_tool_choice_enabled=False)
        assert not result.ok and result.rule_id in next(r['rules'] for r in CHECKS if r['update']['id']=='REQ-10')
        record = dict(request_id='a'*32, phase='final', recorded_at=TIME, data_origin='synthetic',
                      decision=dict(result=result.result, rule_id=result.rule_id), delivery=dict(attempted=False))
        example_client.app.state.byul.runtime.events = lambda: EventBatch([gateway_event(record)])
        response = example_client.get('/api/runtime/checks')
        assert response.status_code == 200, response.text
        row = next(r for r in response.json()['items'] if r['update']['id']=='REQ-10')
        assert row['observed_events']==1 and row['declared_events']==0


def test_explicit_route_role_rule_is_req03_but_authentication_is_req04():
    assert checks_for_record({'decision': {'rule_id': 'route_roles'}}, 'gateway')==['REQ-03']
    assert checks_for_record({'rule_id': 'route_roles'}, 'hubble')==[]
    assert checks_for_record({'decision': {'rule_id': 'authentication'}}, 'gateway')==['REQ-04']


def test_checks_and_events_use_same_authorized_network_scope(example_client):
    from fastapi import Request
    from serving_runtime.observation.incident_summary import event_summary
    from byul_platform.routes.runtime import checks, events

    client, calls = install_live(example_client, record=event_summary(flow()))
    state = example_client.app.state.byul
    def evidence(request):
        calls.append(request.url.path)
        rows = [flow()] if request.url.params.get("source") == "hubble" else []
        return httpx.Response(200, json=dict(observations=rows, counts=dict(total=len(rows))))
    export_client = RuntimeClient("http://runtime.test", None, transport=httpx.MockTransport(evidence))
    state.runtime = LiveRuntimeSource(client, "http://runtime.test", evidence_client=export_client,
                                      protect_evidence_export=True)
    try:
        for role, count in (("viewer", 0), ("evidence_exporter", 1), ("viewer", 0)):
            calls.clear()
            request = Request({"type": "http", "query_string": b""})
            request.state.account = {"role": role}
            event, = events(request, state)["items"]
            assert ("REQ-01" in event["related_checks"]) == bool(count)
            row = next(item for item in checks(state, request)["items"] if item["update"]["id"] == "REQ-01")
            assert row["observed_events"] == count
            assert ("/api/observations/evidence" in calls) == bool(count)
    finally:
        export_client.close()
        client.close()
