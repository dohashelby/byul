"""Retained OBS-11 EXAMPLE builders from 63537351 and fe333e22; test data only."""

from datetime import datetime, timezone
import json

from guard.models import canonical_json as wire, sha256_hex as digest
from guard_sglang.native_c import collection_event as event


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


def inputs(version='0.5.23'):
    original = example(version); scope = original['scope']
    raw = original['snapshots']['source'][0]; fault = raw.splitlines()[1]
    key = json.loads(original['marker_raw'])['event_key']
    selection = {'record': 'access', 'event_key': key, 'source_line_sha256': digest(fault),
        'origin': 'synthetic', 'event_at_ms': E+100, 'read_not_after_ms': E+320,
        'collection_deadline_ms': 100, 'max_clock_uncertainty_ms': 1, 'clock_uncertainty_ms': 0,
        'reference_clock': clock(30, 30), 'journal_device_inode': [1, 20]}
    def file_read(role, raw, inode):
        receipt = {'schema': 'guard-c-event-journal-read/1', 'scope_sha256': event.scope_digest(scope),
            'selection_sha256': digest(wire(selection)), 'role': role, 'read_state': 'READ_OK',
            'file_sha256': digest(raw), 'file_bytes': len(raw), 'source_identity': [1, inode, len(raw), 1, 1],
            'owner_uid': 1000, 'owner_gid': 1000, 'mode': 0o600, 'path_sha256': 'a'*64,
            'clock': clock(310, 311), 'process': {'pid': 20, 'uid': 1000, 'start_ticks': 300},
            'producer_source_sha256': 'b'*64}
        return event.FileRead('READ_OK', raw, wire(receipt))
    normal=json.loads(original['snapshots']['during'][0])
    normal.update(source='management_listener',kind='management_access',**json.loads(fault)['scope'])
    selection.update(journal_prefix_sha256=digest(wire(normal)+b'\n'),journal_prefix_bytes=len(wire(normal))+1)
    return dict(scope=scope, selection=selection,
        source_read=file_read('management_listener', raw, 10),
        journal_read=file_read('record_journal_reader', wire(normal)+b'\n', 20))
