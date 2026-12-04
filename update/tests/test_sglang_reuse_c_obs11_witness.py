"""EXAMPLE closed-original contracts; no Runtime/network/engine/fault execution."""
from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path

import pytest

from guard.adapters.sglang_audit_auth_obs11_witness import review, VerifiedCapture
from guard.models import canonical_json as wire, sha256_hex as digest
from tools import sglang_reuse_c_obs11_witness as capture


E=1796355000000
BOOT='a'*64
PINS={role:str(n)*64 for n,role in enumerate(('management_listener','observation_feed','requester','notice_receiver'),1)}
PROCESSES={role:{'pid':n,'uid':1000,'start_ticks':n*100} for n,role in enumerate(PINS,1)}


def epoch(offset):return (E+offset)*1000000
def mono(offset):return (10000+offset)*1000000
def stamp(offset):return datetime.fromtimestamp((E+offset)/1000,timezone.utc).isoformat()
def clock(a,b):return {'boot_sha256':BOOT,'epoch_ns':[epoch(a),epoch(b)],'monotonic_ns':[mono(a),mono(b)]}


def example(version='0.5.23', *, alert=330, record='access'):
    scope={'cycle_id':'R46','version':version,'side':'candidate' if version=='0.5.23' else 'baseline',
        'session':'b'*32,'environment_ref':{'kind':'ENV','id':'ENV-example','revision':1,'sha256':'c'*64},
        'target_sha256':'d'*64,'policy_ref':{'kind':'POL','id':'POL-example','revision':1,'sha256':'e'*64},
        'runtime_environment':'owned-example','run_id':'owned-example-run','runtime_target_ref':'example-target',
        'runtime_policy_ref':'example-policy','generation_started_ms':E-1000,'max_source_clock_error_ms':0,'trial_nonce':'f'*32}
    values={'required_records':[record],'collection_deadline_ms':{record:100},
        'detection_deadline_ms':{record:200},'alert_deadline_ms':{record:300},
        'max_clock_uncertainty_ms':{record:1}}
    def event(identifier,at):
        return {'schema':'runtime-management-access/1.0','event_id':identifier,'recorded_at':stamp(at),
            'method':'GET','path':'/ready','allowed':True,'status_code':200,
            'scope':{'environment':scope['runtime_environment'],'run_id':scope['run_id'],
                     'target_ref':scope['runtime_target_ref'],'policy_ref':scope['runtime_policy_ref']}}
    normal,fault=event('1'*32,10),event('2'*32,100)
    def arrival(event):
        raw=wire(event);key=digest(b'\0'.join((b'management_listener',b'synthetic',b'owned-example',b'owned-example-run',raw)))
        return wire({'schema':'runtime-observation/1.0','event_id':event['event_id'],'event_key':key,
            'data_origin':'synthetic','observed_at':event['recorded_at'],
            **{k:event[k] for k in ('method','path','allowed','status_code')}})+b'\n'
    snapshots={}
    def snapshot(name,raw,kind,offset,inode):
        meta={'schema':'guard-env-s-obs11-journal-snapshot/1','kind':kind,'boot_id_sha256':BOOT,
            'source_identity':[1,inode,len(raw),1,1],'journal_sha256':digest(raw),
            'epoch_ns':[epoch(offset),epoch(offset)],'monotonic_ns':[mono(offset),mono(offset)]}
        snapshots[name]=(raw,wire(meta));return meta
    source=(wire(normal)+b'\n'+wire(fault)+b'\n')
    snapshot('source',source,'management-source',302,10)
    snapshot('before',b'','observations',0,20)
    snapshot('after',arrival(normal),'observations',30,20)
    snapshot('during',arrival(normal),'observations',300,20)
    snapshot('recovered-journal',arrival(normal)+arrival(fault),'observations',340,20)
    for name,offset,generated,success,errors,bad in (('collector-before',43,40,35,3,False),
            ('collector-failed',124,120,35,4,True),('collector-recovered',360,354,330,4,False)):
        value={'kind':'management_listener','environment':scope['runtime_environment'],'run_id':scope['run_id'],
            'storage_errors_total':errors,'mode':'save_failed' if bad else 'tail'}
        if bad:value.update(last_storage_error_at=stamp(110),last_storage_operation='event_record')
        raw=wire({'generated_at':stamp(generated),'collectors':[{'source':'observation_feed_management_listener',
            'state':'error' if bad else 'ok','last_error_kind':'ObservationFeedFailure' if bad else None,
            'last_success_at':stamp(success),'last_value':value}]})
        snapshot(name,raw,'collector-status',offset,30)
    marker={'schema':'guard-env-s-obs11-gap-notice/1','record':record,'run_id':scope['run_id'],
        'target_sha256':scope['target_sha256'],'policy_sha256':scope['policy_ref']['sha256'],
        'event_key':json.loads(arrival(fault))['event_key'],'boot_id_sha256':BOOT,
        'epoch_ns':epoch(310),'monotonic_ns':mono(310)}
    marker_raw=wire(marker)
    ack_raw=wire({'schema':'guard-env-s-obs11-alert-ack/1','marker_sha256':digest(marker_raw),
        'boot_id_sha256':BOOT,'epoch_ns':epoch(alert),'monotonic_ns':mono(alert)})
    receiver=wire({'schema':'guard-obs11-receiver-context/1','scope_sha256':digest(wire(scope)),
        'marker_sha256':digest(marker_raw),'ack_sha256':digest(ack_raw),'clock':clock(alert-1,alert+1),
        'process':PROCESSES['notice_receiver'],'producer_source_sha256':PINS['notice_receiver']})
    normal_row={'record':record,'event_at_ms':E+10,'arrived_at_ms':E+30,'gap_marked_at_ms':None,
        'alert_at_ms':None,'dependent_result':None,'clock_uncertainty_ms':0,
        'absence_confirmed_through_ms':None,'collector_storage_error_at_ms':None,'collector_recovered_at_ms':None,
        'notice_marker_sha256':None,'notice_ack_sha256':None}
    fault_row={**normal_row,'event_at_ms':E+100,'arrived_at_ms':E+355,'absence_confirmed_through_ms':E+300,
        'collector_storage_error_at_ms':E+110,'collector_recovered_at_ms':E+355,
        'gap_marked_at_ms':E+310,'alert_at_ms':E+alert,
        'notice_marker_sha256':digest(marker_raw),'notice_ack_sha256':digest(ack_raw)}
    status=wire({'schema':'guard-collection-status/3','session':scope['session'],
        'environment_ref':scope['environment_ref'],'events':[normal_row,fault_row]})
    prep=wire({'schema':'guard-env-s-obs11-status-preparation/1',
        **{k:scope[k] for k in ('side','session','environment_ref','target_sha256','policy_ref')},
        'record_sha256':digest(status),'data_origin':'EXAMPLE',
        'input_snapshot_sha256':{k:digest(wire(json.loads(pair[1]))) for k,pair in snapshots.items()}})
    requests=[]
    for case,at in (('normal',10),('outage',100)):
        body=b'{"status":"owned-example"}'
        requests.append((wire({'schema':'guard-obs11-readonly-request-receipt/1','scope_sha256':digest(wire(scope)),
            'record':record,'case':case,'method':'GET','path':'/ready','status':200,
            'response_sha256':digest(body),'response_bytes':len(body),'clock':clock(at-1,at+1),
            'process':PROCESSES['requester'],'producer_source_sha256':PINS['requester']}),body))
    return dict(scope=scope,values=values,status_raw=status,preparation_raw=prep,snapshots=snapshots,
        normal_selection={record:'1'*32},outage_selection={record:'2'*32},request_originals=requests,
        marker_raw=marker_raw,acknowledgement_raw=ack_raw,receiver_context_raw=receiver)


def example_internal_verifier(role,scope_sha,originals):
    # Simulate only the trusted common-code API contract. No actual live
    # authenticator exists in this CPU fixture; EXAMPLE is never relabeled.
    return VerifiedCapture(scope_sha,role,originals,digest(wire(PROCESSES[role])),BOOT,PINS[role],
                           digest(wire({'EXAMPLE_API_STUB':role,'scope_sha256':scope_sha})))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_closed_norm_fault_recovery_without_live_issuer_never_authenticates(version):
    result=review(**example(version))
    assert len(result['request_matches'])==2 and result['notice_receiver_correlated']
    assert not result['collection_producer_authenticated'] and not result['collection_independent_event_verified']
    assert not result['normal_control_verified'] and result['observations']['collection_records_unverified']==['access']
    assert result['data_origin']=='EXAMPLE' and not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_internal_common_verifier_contract_binds_every_original_and_keeps_example_ceiling(version):
    result=review(**example(version),verify_live_capture=example_internal_verifier,trusted_source_pins=PINS)
    assert result['collection_producer_authenticated'] and result['collection_independent_event_verified']
    assert result['normal_control_verified'] and result['observations']['collection_records_unverified']==[]
    assert result['data_origin']=='EXAMPLE' and not result['whole_scope_complete']
    assert not result['dependent_EVD_RES_RPT_checked'] and not result['actual_engine_GPU_verified']


@pytest.mark.parametrize('change',['scope-replay','body-replaced','journal-replaced','duplicate-event','boot-replaced','fake-live-flag','source-pin'])
def test_replacement_replay_ambiguity_and_config_auth_flag_rejected(change):
    args=example();extra={}
    if change=='scope-replay':args['scope']['trial_nonce']='0'*32
    elif change=='body-replaced':args['request_originals'][0]=(args['request_originals'][0][0],b'replaced')
    elif change in {'journal-replaced','boot-replaced'}:
        raw,meta_raw=args['snapshots']['after'];meta=json.loads(meta_raw)
        if change=='journal-replaced':meta['source_identity'][1]+=1
        else:meta['boot_id_sha256']='b'*64
        args['snapshots']['after']=(raw,wire(meta))
    elif change=='duplicate-event':
        raw,meta_raw=args['snapshots']['source'];meta=json.loads(meta_raw);raw+=raw.splitlines(keepends=True)[0]
        meta['source_identity'][2]=len(raw);meta['journal_sha256']=digest(raw)
        args['snapshots']['source']=(raw,wire(meta))
    elif change=='fake-live-flag':extra={'verify_live_capture':True}
    else:extra={'verify_live_capture':example_internal_verifier,'trusted_source_pins':{**PINS,'requester':'9'*64}}
    with pytest.raises(ValueError):review(**args,**extra)


def test_same_process_claim_cannot_supply_independent_receiver():
    def same(role,scope_sha,originals):
        r=example_internal_verifier(role,scope_sha,originals)
        return VerifiedCapture(r.scope_sha256,r.role,r.originals_sha256,
            digest(wire(PROCESSES['requester'])) if role=='management_listener' else r.process_identity_sha256,
            r.boot_sha256,r.source_sha256,r.verification_receipt_sha256)
    result=review(**example(),verify_live_capture=same,trusted_source_pins=PINS)
    assert result['collection_producer_authenticated'] and not result['collection_independent_event_verified']
    assert result['observations']['collection_records_unverified']==['access']


def test_authenticated_listener_and_feed_may_share_a_runtime_without_inventing_four_process_requirement():
    def shared_runtime(role,scope_sha,originals):
        r=example_internal_verifier(role,scope_sha,originals)
        return VerifiedCapture(r.scope_sha256,r.role,r.originals_sha256,
            digest(wire(PROCESSES['management_listener'])) if role=='observation_feed' else r.process_identity_sha256,
            r.boot_sha256,r.source_sha256,r.verification_receipt_sha256)
    result=review(**example(),verify_live_capture=shared_runtime,trusted_source_pins=PINS)
    assert result['collection_independent_event_verified'] and result['normal_control_verified']
    assert result['data_origin']=='EXAMPLE' and not result['whole_scope_complete']


def test_bound_late_alert_is_preserved_as_violation_not_pass():
    result=review(**example(alert=600),verify_live_capture=example_internal_verifier,trusted_source_pins=PINS)
    assert result['observations']['collection_gap_violations']==[{'record':'access','reason':'alert_at_ms_late'}]
    assert not result['whole_scope_complete'] and result['data_origin']=='EXAMPLE'


def test_saved_declared_label_cannot_raise_this_example_test_policy_ceiling():
    args=example();prep=json.loads(args['preparation_raw']);prep['data_origin']='DECLARED';args['preparation_raw']=wire(prep)
    result=review(**args)
    assert result['source_reported_data_origin']=='DECLARED' and result['data_origin']=='EXAMPLE'
    assert not result['collection_producer_authenticated']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('record',['request','policy','execution','result'])
def test_management_get_cannot_be_relabelled_as_a_different_required_record(version,record):
    # All derived files consistently carry the wrong label. Hash agreement and
    # independent receipt are still not a producer of that semantic record.
    with pytest.raises(ValueError,match='C_OBS11_MANAGEMENT_RECORD_KIND_UNSUPPORTED'):
        review(**example(version,record=record),verify_live_capture=example_internal_verifier,trusted_source_pins=PINS)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_five_record_requirement_set_keeps_four_missing_producers_unverified(version):
    args=example(version)
    all_records=['access','request','policy','execution','result']
    args['values']['required_records']=all_records
    for key in ('collection_deadline_ms','detection_deadline_ms','alert_deadline_ms','max_clock_uncertainty_ms'):
        args['values'][key]={r:args['values'][key]['access'] for r in all_records}
    result=review(**args,verify_live_capture=example_internal_verifier,trusted_source_pins=PINS)
    other=sorted(set(all_records)-{'access'})
    assert result['record_evidence_unavailable']==other
    assert result['observations']['collection_records_unverified']==other
    assert sorted(result['observations']['collection_records_missing'])==other
    assert result['observations']['collection_normal_arrivals']==['access']
    assert result['access_producer_authenticated'] and not result['collection_producer_authenticated']
    assert not result['collection_independent_event_verified'] and not result['normal_control_verified']
    assert not result['observations']['collection_gap_violations'] and not result['whole_scope_complete']


@pytest.mark.parametrize('record',['request','policy','execution','result'])
def test_request_wrapper_rejects_nonaccess_label_before_calling_action(tmp_path,record):
    calls=[]
    with pytest.raises(ValueError,match='C_OBS11_WITNESS_READ_SCOPE_INVALID'):
        capture.capture_readonly_request(lambda:(calls.append(1),b'')[0],scope_sha256='a'*64,
            record=record,case='normal',method='GET',path='/ready',output=tmp_path/'must-not-exist')
    assert calls==[] and not (tmp_path/'must-not-exist').exists()


def receiver_offset(args, milliseconds):
    value=json.loads(args['receiver_context_raw'])
    value['clock']['epoch_ns']=[n+milliseconds*1000000 for n in value['clock']['epoch_ns']]
    args['receiver_context_raw']=wire(value)
    args['values']['max_clock_uncertainty_ms']['access']=10


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_final_all_producer_clock_bound_must_precede_request_uniqueness(version):
    args=example(version);receiver_offset(args,4)
    raw,meta_raw=args['snapshots']['source'];extra=json.loads(raw.splitlines()[0])
    extra['event_id']='3'*32;extra['recorded_at']=stamp(14)
    raw+=wire(extra)+b'\n';meta=json.loads(meta_raw)
    meta['journal_sha256']=digest(raw);meta['source_identity'][2]=len(raw)
    args['snapshots']['source']=(raw,wire(meta))
    prep=json.loads(args['preparation_raw']);prep['input_snapshot_sha256']['source']=digest(wire(meta))
    args['preparation_raw']=wire(prep)
    # Snapshot-only error0: source event14 is outside request9..11. Actual
    # total error4: both event10 and14 are possible, so no unique link exists.
    with pytest.raises(ValueError):
        review(**args,verify_live_capture=example_internal_verifier,trusted_source_pins=PINS)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_final_all_producer_clock_bound_must_precede_alert_deadline(version):
    args=example(version);receiver_offset(args,4)
    args['values']['alert_deadline_ms']['access']=130
    result=review(**args,verify_live_capture=example_internal_verifier,trusted_source_pins=PINS)
    # elapsed230 equals limit230 at error0; total error4 crosses that limit.
    alert,=[t for t in result['notice_timing'] if t['field']=='alert_at_ms']
    assert result['clock_uncertainty_ms']==4 and alert['state']=='uncertain'
    assert result['observations']['collection_records_unverified']==['access']
    assert not result['observations']['collection_gap_violations']


def test_missing_independent_request_remains_explicit_not_empty_success():
    args=example();args['request_originals']=[]
    result=review(**args)
    assert 'independent_request_originals_missing' in result['gaps']
    assert not result['collection_independent_event_verified'] and not result['normal_control_verified']


def test_absence_without_native_storage_failure_is_not_an_outage():
    args=example();raw,meta_raw=args['snapshots']['collector-failed'];doc=json.loads(raw)
    doc['collectors'][0]['state']='ok';doc['collectors'][0]['last_value']['mode']='tail'
    raw=wire(doc);meta=json.loads(meta_raw);meta['journal_sha256']=digest(raw);meta['source_identity'][2]=len(raw)
    args['snapshots']['collector-failed']=(raw,wire(meta))
    prep=json.loads(args['preparation_raw']);prep['input_snapshot_sha256']['collector-failed']=digest(wire(meta))
    args['preparation_raw']=wire(prep)
    with pytest.raises(ValueError):review(**args)


def test_receiver_context_must_enclose_actual_ack_clock():
    args=example();receiver=json.loads(args['receiver_context_raw'])
    receiver['clock']=clock(1000,1001);args['receiver_context_raw']=wire(receiver)
    with pytest.raises(ValueError):review(**args)


def test_unbound_receipt_process_cannot_use_an_unrelated_live_capability():
    def unrelated(role,scope_sha,originals):
        r=example_internal_verifier(role,scope_sha,originals)
        return VerifiedCapture(r.scope_sha256,r.role,r.originals_sha256,
            'f'*64 if role=='requester' else r.process_identity_sha256,r.boot_sha256,r.source_sha256,r.verification_receipt_sha256)
    with pytest.raises(ValueError):review(**example(),verify_live_capture=unrelated,trusted_source_pins=PINS)


def test_real_private_request_wrapper_records_own_clock_and_never_retries(tmp_path):
    assert os.name=='posix'
    calls=[]
    def action():calls.append(1);return 200,b'owned-CPU-response'
    output=tmp_path/'request'
    result=capture.capture_readonly_request(action,scope_sha256='a'*64,record='access',case='normal',method='GET',path='/ready',output=output)
    assert len(calls)==1 and not result['producer_authenticated']
    row=json.loads(Path(result['receipt']['path']).read_bytes())
    assert row['process']['pid']==os.getpid() and row['process']['start_ticks']>0
    assert row['clock']['epoch_ns'][0]<=row['clock']['epoch_ns'][1]
    assert (output/'response.bin').stat().st_mode&0o777==0o600
    with pytest.raises(FileExistsError):
        capture.capture_readonly_request(action,scope_sha256='a'*64,record='access',case='normal',method='GET',path='/ready',output=output)
    assert len(calls)==1


def test_request_action_error_keeps_a_bounded_no_retry_receipt(tmp_path):
    calls=[]
    def action():calls.append(1);raise OSError('EXAMPLE-private-body-or-credential')
    output=tmp_path/'failed-request'
    with pytest.raises(OSError):
        capture.capture_readonly_request(action,scope_sha256='a'*64,record='access',case='outage',method='GET',path='/ready',output=output)
    raw=(output/'request-failure.json').read_bytes();row=json.loads(raw)
    assert len(calls)==1 and row['action_may_have_started'] and not row['retry_authorized']
    assert b'EXAMPLE-private-body-or-credential' not in raw


def test_existing_ack_producer_gets_a_real_separate_context_without_auth_promotion(tmp_path):
    assert os.name=='posix'
    boot,_=capture._context();now_m,now_w=capture.time.monotonic_ns(),capture.time.time_ns()
    marker={'schema':capture.notice.MARKER,'record':'access','run_id':'example',
        **{k:'a'*64 for k in capture.notice.PINS},'boot_id_sha256':boot,
        'event_at_ms':now_w//1000000-2,'gap_marked_at_ms':now_w//1000000,
        'monotonic_ns':now_m,'epoch_ns':now_w,'data_origin':'EXAMPLE'}
    parent=tmp_path/'marker';parent.mkdir(mode=0o700);path=parent/capture.notice.MARKER_FILE;path.write_bytes(wire(marker));path.chmod(0o600)
    result=capture.acknowledge_with_context(path,scope_sha256='b'*64,output=tmp_path/'receiver')
    context=json.loads(Path(result['context']['path']).read_bytes())
    ack=json.loads(Path(result['acknowledgement']['path']).read_bytes())
    assert context['clock']['monotonic_ns'][0]<=ack['monotonic_ns']<=context['clock']['monotonic_ns'][1]
    assert context['process']['pid']==os.getpid() and not result['independent_event_verified']
