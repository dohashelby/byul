"""Actual Runtime build format, EXAMPLE memory originals; no Gateway call."""
from copy import deepcopy
from dataclasses import replace
import json

import pytest

from guard.adapters import sglang_audit_auth_obs11_gateway_records as gateway
from guard.adapters.sglang_audit_auth_collection_event import scope_digest, review_notice_set
from guard.adapters.sglang_audit_auth_obs11_witness import VerifiedCapture
from guard.models import canonical_json as wire, sha256_hex as digest
from tests.test_sglang_reuse_c_runtime_originals import originals, journal
from tests.test_sglang_reuse_c_obs11_witness import example, clock, stamp, E, BOOT, epoch, mono


def inputs(version='0.5.23'):
    original=example(version);scope=original['scope'];start,final,expected,response_id=originals()
    policy={k:start['policy'][k] for k in ('schema_version','profile','policy_id','policy_version')}
    policy['target_id']=expected['target_id'];policy_raw=wire(policy);expected['policy_sha256']=digest(policy_raw)
    for row,at in ((start,10),(final,30)):
        row['recorded_at']=stamp(at);row['policy']['sha256']=expected['policy_sha256']
    scope.update(runtime_environment=expected['environment'],run_id=expected['run_id'],
        runtime_target_ref=expected['target_id'],runtime_policy_ref=policy['policy_id'])
    values={'required_records':['access','request','policy','execution','result']}
    for key,number in (('collection_deadline_ms',100),('detection_deadline_ms',200),('alert_deadline_ms',300),('max_clock_uncertainty_ms',1)):
        values[key]={r:number for r in values['required_records']}
    from tests.builders import policy as build_policy
    product_policy=build_policy(values={'OBS-11':values})
    scope['policy_ref']=product_policy.ref().model_dump(mode='json')
    body=wire({'model':'test-model','messages':[{'role':'user','content':'EXAMPLE-PRIVATE-INPUT'}]})
    response=wire({'id':response_id,'model':'test-model','choices':[{'message':{'content':'EXAMPLE-PRIVATE-OUTPUT'}}]})
    def process(n):return {'pid':n,'uid':1000,'start_ticks':n*100}
    common={'scope_sha256':scope_digest(scope),'request_sha256':expected['request_sha256'],
        'method':'POST','path':'/v1/chat/completions','status':200,'response_body_sha256':digest(response)}
    requester={**common,'schema':'guard-obs11-gateway-request-receipt/1','request_body_sha256':digest(body),
        'clock':clock(5,35),'process':process(2),'producer_source_sha256':'2'*64}
    receiver={**common,'schema':'guard-obs11-gateway-response-receipt/1','response_body_bytes':len(response),
        'observation':'http_response_body_received','clock':clock(25,34),'process':process(2),'producer_source_sha256':'3'*64}
    raw=journal(start,final)
    capture={'schema':'guard-obs11-gateway-journal-capture/1','scope_sha256':scope_digest(scope),
        'journal_sha256':digest(raw),'journal_bytes':len(raw),'generation_sha256':digest(wire(start['target'])),
        'clock':clock(40,41),'process':process(4),'producer_source_sha256':'4'*64}
    return dict(scope=scope,values=values,product_policy_raw=wire(product_policy.model_dump(mode='json')),
        expected=expected,journal_raw=raw,journal_capture_raw=wire(capture),
        runtime_policy_raw=policy_raw,request_body_raw=body,response_body_raw=response,
        requester_raw=wire(requester),response_receiver_raw=wire(receiver))


def add_sinks(args):
    report=gateway.review_gateway_records(**args);sinks={}
    for n,row in enumerate(report['records'],8):
        sinks[row['record']]=wire({'schema':'guard-obs11-native-record-receipt/1',
            'scope_sha256':scope_digest(args['scope']),'record':row['record'],'event_key':str(n)*64,
            'request_sha256':args['expected']['request_sha256'],
            'source_reference_sha256':row['source_reference_sha256'],
            'source_original_sha256':digest(args['journal_raw']),
            'source_projection_sha256':row['source_projection_sha256'],'clock':clock(50,51),
            'process':{'pid':8,'uid':1000,'start_ticks':800},'producer_source_sha256':str(n)*64})
    args['sink_receipts']=sinks
    return args


def api_stub(args):
    # This simulates ONLY the code capability API in memory. Neither a real
    # role issuer nor a policy/result native sink is supplied by this fixture.
    roles=['gateway_journal','gateway_requester','gateway_response_receiver','policy_sink','result_sink']
    raw={role:wire({'EXAMPLE_API_STUB':role}) for role in roles}
    pins={role:str(n)*64 for n,role in enumerate(roles,1)}
    pins.update(policy_sink='8'*64,result_sink='9'*64)
    processes={'gateway_journal':{'pid':1,'uid':1000,'start_ticks':100}}
    for role,key in (('gateway_requester','requester_raw'),('gateway_response_receiver','response_receiver_raw')):
        row=json.loads(args[key]);pins[role]=row['producer_source_sha256'];processes[role]=row['process']
    for role in ('policy_sink','result_sink'):
        row=json.loads(args['sink_receipts'][role[:-5]]);processes[role]=row['process']
    def verify(role,scope_sha,originals):
        return VerifiedCapture(scope_sha,role,originals,digest(wire(processes[role])),BOOT,pins[role],digest(raw[role]))
    return dict(verify_live_capture=verify,trusted_source_pins=pins,capture_receipts=raw)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_gateway_shape_correlates_policy_and_result_without_inventing_sinks(version):
    args=inputs(version);report=gateway.review_gateway_records(**args)
    assert report['normal_request_response_correlated'] and report['attempt']['same_gateway_attempt_correlated']
    assert {r['record'] for r in report['records']}=={'policy','result'}
    assert all(not r['normal_record_qualified'] and r['collector_event_key'] is None for r in report['records'])
    assert all(not r['record_scope_complete'] for r in report['records'])
    assert not report['policy_load_or_approval_event_verified'] and not report['all_required_records_collected']
    assert not report['source_and_client_authenticated'] and report['data_origin']=='EXAMPLE'
    assert 'EXAMPLE-PRIVATE' not in json.dumps(report) and '1'*32 not in json.dumps(report)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_sink_schema_and_live_api_contract_remain_normal_subset_only(version):
    args=add_sinks(inputs(version));without=gateway.review_gateway_records(**args)
    assert all(r['sink_receipt_present'] and not r['normal_record_qualified'] for r in without['records'])
    report=gateway.review_gateway_records(**args,**api_stub(args))
    assert report['source_and_client_authenticated'] and report['independent_client_verified']
    assert len(report['verified_producer_captures'])==5
    assert all(r['normal_record_qualified'] for r in report['records'])
    assert not report['collection_producer_authenticated'] and not report['notice_or_dependency_qualified']
    assert not report['whole_scope_complete'] and not report['all_required_records_collected']


@pytest.mark.parametrize('condition',['wire','request','request-id','scope','copied-time-kind','journal-pin','generation','duplicate-final','runtime-policy','policy-metadata','sink-relabel','sink-reference','reused-key'])
def test_mismatched_originals_cannot_be_repaired_by_declarations(condition):
    args=add_sinks(inputs())
    if condition=='wire':args['response_body_raw']+=b' '
    elif condition=='request':args['request_body_raw']+=b' '
    elif condition in {'request-id','scope','copied-time-kind'}:
        row=json.loads(args['response_receiver_raw'])
        row[{'request-id':'request_sha256','scope':'scope_sha256','copied-time-kind':'observation'}[condition]]='0'*64
        args['response_receiver_raw']=wire(row)
    elif condition in {'journal-pin','generation'}:
        row=json.loads(args['journal_capture_raw']);row['journal_sha256' if condition=='journal-pin' else 'generation_sha256']='0'*64
        args['journal_capture_raw']=wire(row)
    elif condition=='duplicate-final':args['journal_raw']+=args['journal_raw'].splitlines(keepends=True)[1]
    elif condition=='runtime-policy':args['runtime_policy_raw']+=b' '
    elif condition=='policy-metadata':
        rows=[json.loads(line) for line in args['journal_raw'].splitlines()];rows[1]['policy']['policy_version']='other'
        args['journal_raw']=journal(*rows)
    else:
        row=json.loads(args['sink_receipts']['policy'])
        row[{'sink-relabel':'record','sink-reference':'source_reference_sha256','reused-key':'event_key'}[condition]]= 'result' if condition=='sink-relabel' else '9'*64
        args['sink_receipts']['policy']=wire(row)
    with pytest.raises(ValueError):gateway.review_gateway_records(**args)


@pytest.mark.parametrize('condition',['no-issuer','fake-flag','same-writer-client','same-writer-sink','wrong-proof','cross-boot','clock-offset'])
def test_file_presence_or_unverified_clocks_do_not_qualify_normal_records(condition):
    args=add_sinks(inputs());options=api_stub(args)
    if condition=='no-issuer':options={}
    elif condition=='fake-flag':options['verify_live_capture']=True
    elif condition=='wrong-proof':options['capture_receipts']={}
    elif condition in {'same-writer-client','same-writer-sink'}:
        correct=options['verify_live_capture']
        role='gateway_requester' if condition=='same-writer-client' else 'policy_sink'
        process=json.loads(args['requester_raw'] if role=='gateway_requester' else args['sink_receipts']['policy'])['process']
        # Writer's actual role is made the same process as a purported independent observer.
        def same(r,s,o):return replace(correct(r,s,o),process_identity_sha256=digest(wire(process))) if r=='gateway_journal' else correct(r,s,o)
        options['verify_live_capture']=same
    else:
        row=json.loads(args['sink_receipts']['policy'])
        if condition=='cross-boot':row['clock']['boot_sha256']='0'*64
        else:row['clock']['epoch_ns'][1]+=5000000
        args['sink_receipts']['policy']=wire(row)
    report=gateway.review_gateway_records(**args,**options)
    assert not next(r for r in report['records'] if r['record']=='policy')['normal_record_qualified']
    assert not report['all_required_records_collected']


def test_final_record_may_be_written_after_client_received_response():
    args=inputs();rows=[json.loads(line) for line in args['journal_raw'].splitlines()]
    rows[1]['recorded_at']=stamp(36);args['journal_raw']=journal(*rows)
    capture=json.loads(args['journal_capture_raw']);capture.update(journal_sha256=digest(args['journal_raw']),journal_bytes=len(args['journal_raw']))
    args['journal_capture_raw']=wire(capture)
    assert gateway.review_gateway_records(**args)['normal_request_response_correlated']


@pytest.mark.parametrize('condition',['deadline-expanded','policy-ref-replay','scope-run-replay'])
def test_actual_product_policy_and_scope_are_bound_before_qualifying_normal_records(condition):
    args=inputs()
    if condition=='deadline-expanded':args['values']['collection_deadline_ms']['policy']=999999
    elif condition=='policy-ref-replay':args['scope']['policy_ref']['sha256']='0'*64
    else:args['scope']['run_id']='another-run'
    with pytest.raises(ValueError):gateway.review_gateway_records(**args)


def test_source_reference_is_not_an_event_key_and_missing_sink_cannot_supply_notices():
    args=inputs();report=gateway.review_gateway_records(**args)
    assert all(r['collector_event_key'] is None and r['source_reference_sha256'] for r in report['records'])
    with pytest.raises(ValueError):gateway.review_gateway_notices(scope=args['scope'],gateway_review=report,
        selections=[],notice_originals=[],reference_clocks=[clock(30,30)],base_error_ms=0)


def member(record,case,raw,index):
    return {'schema':'guard-obs11-record-original-member/1','scope_sha256':None,'record':record,'case':case,
        'source_kind':'example_unregistered_source','source_reference_sha256':digest(str(index).encode()),
        'originals':[{'name':'original','sha256':digest(raw),'bytes':len(raw)}]}


def test_original_set_retains_all_five_types_and_missing_outage_inputs():
    args=inputs();raw=b'EXAMPLE-private-original';members=[]
    for index,record in enumerate(('policy','result')):
        m=member(record,'normal',raw,index);m['scope_sha256']=scope_digest(args['scope']);members.append(m)
    report=gateway.review_original_set(scope=args['scope'],values=args['values'],product_policy_raw=args['product_policy_raw'],members=members,originals={'original':raw})
    assert report['required_records']==['access','request','policy','execution','result']
    assert len(report['missing_record_cases'])==8 and all(not m['collected'] for m in report['members'])


def test_even_full_declared_set_does_not_become_collected():
    args=inputs();raw=b'EXAMPLE-private-original';members=[]
    for record in args['values']['required_records']:
        for case in ('normal','outage'):
            m=member(record,case,raw,len(members));m['scope_sha256']=scope_digest(args['scope']);members.append(m)
    report=gateway.review_original_set(scope=args['scope'],values=args['values'],product_policy_raw=args['product_policy_raw'],members=members,originals={'original':raw})
    assert report['missing_record_cases']==[] and report['declaration_set_consistent']
    assert not report['all_required_records_collected'] and not report['producer_authenticated']


@pytest.mark.parametrize('condition',['alias','duplicate','extra-collected-flag','wrong-pin','extra-original','policy-shrink'])
def test_set_contract_rejects_aliases_replays_and_asserted_qualification(condition):
    args=inputs();raw=b'EXAMPLE-original';m=member('policy','normal',raw,0);m['scope_sha256']=scope_digest(args['scope'])
    members=[m];original={'original':raw}
    if condition=='alias':members.append({**deepcopy(m),'record':'result'})
    elif condition=='duplicate':members.append(deepcopy(m))
    elif condition=='extra-collected-flag':m['collected']=True
    elif condition=='wrong-pin':m['originals'][0]['sha256']='0'*64
    elif condition=='extra-original':original['unlisted']=b'EXAMPLE-unlisted'
    else:
        args['values']['required_records']=['policy','result']
        for k,v in args['values'].items():
            if type(v) is dict:args['values'][k]={r:v[r] for r in ('policy','result')}
    with pytest.raises(ValueError):gateway.review_original_set(scope=args['scope'],values=args['values'],product_policy_raw=args['product_policy_raw'],members=members,originals=original)


def test_policy_result_notices_reuse_reader_without_proving_outage_or_alert_authority():
    args=add_sinks(inputs())
    for record,raw in args['sink_receipts'].items():
        sink=json.loads(raw);sink['clock']=clock(500,501);args['sink_receipts'][record]=wire(sink)
    report=gateway.review_gateway_records(**args);selections=[];notices=[]
    for index,row in enumerate(report['records']):
        record=row['record'];key=row['collector_event_key']
        selection={'record':record,'event_key':key,'event_at_ms':row['projection']['event_at_ms'],'absence_confirmed_through_ms':E+300,
            'recovery_started_ms':E+340,'detection_deadline_ms':320,'alert_deadline_ms':340,'max_clock_uncertainty_ms':1}
        marker={'schema':'guard-env-s-obs11-gap-notice/1','record':record,'event_key':key,'run_id':args['scope']['run_id'],
            'target_sha256':args['scope']['target_sha256'],'policy_sha256':args['scope']['policy_ref']['sha256'],
            'boot_id_sha256':BOOT,'epoch_ns':epoch(310),'monotonic_ns':mono(310)}
        mr=wire(marker);ack={'schema':'guard-env-s-obs11-alert-ack/1','marker_sha256':digest(mr),'boot_id_sha256':BOOT,
            'epoch_ns':epoch(330),'monotonic_ns':mono(330)};ar=wire(ack)
        receiver={'schema':'guard-obs11-receiver-context/1','scope_sha256':scope_digest(args['scope']),
            'marker_sha256':digest(mr),'ack_sha256':digest(ar),'clock':clock(329,331),
            'process':{'pid':5,'uid':1000,'start_ticks':500},'producer_source_sha256':'5'*64}
        selections.append(selection);notices.append((mr,ar,wire(receiver)))
    result=gateway.review_gateway_notices(scope=args['scope'],gateway_review=report,selections=selections,
        notice_originals=notices,reference_clocks=[clock(30,30)],base_error_ms=0)
    assert {r['record'] for r in result['relations']}=={'policy','result'}
    assert not result['producer_authenticated'] and not result['whole_scope_complete']
    with pytest.raises(ValueError):review_notice_set(scope=args['scope'],selections=selections,
        notice_originals=notices,reference_clocks=[clock(30,30)],base_error_ms=0)
    receiver=json.loads(args['response_receiver_raw']);receiver['clock']['epoch_ns'][1]+=3000000
    args['response_receiver_raw']=wire(receiver);larger=gateway.review_gateway_records(**args)
    for row in selections:
        row['max_clock_uncertainty_ms']=4;row['alert_deadline_ms']=E+331-row['event_at_ms']
    result=gateway.review_gateway_notices(scope=args['scope'],gateway_review=larger,selections=selections,
        notice_originals=notices,reference_clocks=[clock(30,30)],base_error_ms=0)
    assert result['clock_uncertainty_ms']==3
    assert all(r['timing_state']=='DEADLINE_UNCERTAIN' for r in result['relations'])


@pytest.mark.parametrize('condition',['ordinary-arrival','different-event-time'])
def test_normal_arrival_or_changed_source_event_cannot_become_outage_notice_input(condition):
    args=add_sinks(inputs());report=gateway.review_gateway_records(**args);row=report['records'][0]
    selection={'record':row['record'],'event_key':row['collector_event_key'],
        'event_at_ms':row['projection']['event_at_ms']+(1 if condition=='different-event-time' else 0),
        'absence_confirmed_through_ms':E+300,'recovery_started_ms':E+340,
        'detection_deadline_ms':320,'alert_deadline_ms':340,'max_clock_uncertainty_ms':1}
    with pytest.raises(ValueError):gateway.review_gateway_notices(scope=args['scope'],gateway_review=report,
        selections=[selection],notice_originals=[],reference_clocks=[clock(30,30)],base_error_ms=0)
