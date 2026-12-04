"""Bound existing OBS-11 originals to independent requester/receiver witnesses.

No transport, fault injection or new Runtime producer. Authentication requires an
internal live-capture verifier supplied by the common executor, never JSON flags.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import re

from guard.executors import log_collection_gap as gap
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

HASH=re.compile('[0-9a-f]{64}')
ROLES=('management_listener','observation_feed','requester','notice_receiver')
MANAGEMENT_RECORD='access'
SNAPSHOTS={'source','before','after','collector-before','collector-failed','during',
           'recovered-journal','collector-recovered'}


@dataclass(frozen=True)
class VerifiedCapture:
    """Internal callback result, issued only after actual live capture checks.

    A source/file hash or a saved descriptor alone cannot issue this capability.
    Common code must verify current owner/process/source/channel before returning
    it. No document-to-capability constructor or configuration switch is exposed.
    """
    scope_sha256: str
    role: str
    originals_sha256: frozenset[str]
    process_identity_sha256: str
    boot_sha256: str
    source_sha256: str
    verification_receipt_sha256: str


def _fail(): raise ValueError('C_OBS11_WITNESS_BINDING_INVALID')
def _hash(v): return type(v) is str and HASH.fullmatch(v) is not None
def _int(v): return type(v) is int and v>=0
def _ms(ns): return (ns+999999)//1000000


def _json(raw,limit=262144):
    if type(raw) is not bytes or not 0<len(raw)<=limit:_fail()
    value=strict_json(raw,limit=limit)
    if type(value) is not dict:_fail()
    return value


def _lines(raw):
    if type(raw) is not bytes or len(raw)>8*1024**2 or raw and not raw.endswith(b'\n'):_fail()
    return [(line,_json(line)) for line in raw.splitlines() if line]


def _clock(value):
    if (type(value) is not dict or set(value)!={'boot_sha256','epoch_ns','monotonic_ns'}
            or not _hash(value['boot_sha256'])):_fail()
    for k in ('epoch_ns','monotonic_ns'):
        v=value[k]
        if type(v) is not list or len(v)!=2 or not all(_int(n) for n in v) or v[0]>v[1]:_fail()
    return value


def _stamp(value):
    try:
        date=datetime.fromisoformat(value.replace('Z','+00:00'))
        if date.tzinfo is None:_fail()
        elapsed=date-datetime(1970,1,1,tzinfo=timezone.utc)
        return elapsed.days*86400000+elapsed.seconds*1000+elapsed.microseconds//1000
    except (ValueError,TypeError,AttributeError,OverflowError):_fail()


def _process(value):
    if (type(value) is not dict or set(value)!={'pid','uid','start_ticks'}
            or not all(_int(v) for v in value.values()) or not value['pid']):_fail()
    return sha256_hex(canonical_json(value))


def _combined_clock_bounds(receipts, requests, marker_raw, ack_raw, receiver_raw, *, base_error, boot):
    """Establish final error before any causal/window/deadline comparison.

    The native package includes snapshot and marker/ack offsets. Its original
    bound remains distinct from the larger derived requester/receiver bound.
    """
    native=[w-m for r in receipts.values() for w,m in zip(r['epoch_ns'],r['monotonic_ns'],strict=True)]
    for raw in (marker_raw,ack_raw):
        if raw is None:continue
        value=_json(raw,16384)
        _clock({'boot_sha256':value['boot_id_sha256'],'epoch_ns':[value['epoch_ns']]*2,
                'monotonic_ns':[value['monotonic_ns']]*2})
        if value['boot_id_sha256']!=boot:_fail()
        native.append(value['epoch_ns']-value['monotonic_ns'])
    extra=[]
    for raw,_ in requests:
        clk=_clock(_json(raw,16384)['clock'])
        if clk['boot_sha256']!=boot:_fail()
        extra.extend(w-m for w,m in zip(clk['epoch_ns'],clk['monotonic_ns'],strict=True))
    if receiver_raw is not None:
        clk=_clock(_json(receiver_raw,16384)['clock'])
        if clk['boot_sha256']!=boot:_fail()
        extra.extend(w-m for w,m in zip(clk['epoch_ns'],clk['monotonic_ns'],strict=True))
    return (base_error+_ms(max(native)-min(native)),
            base_error+_ms(max(native+extra)-min(native+extra)))


def review(*, scope, values, status_raw, preparation_raw, snapshots,
           normal_selection, outage_selection, request_originals=(), marker_raw=None,
           acknowledgement_raw=None, receiver_context_raw=None,
           verify_live_capture=None, trusted_source_pins=None):
    """Return bounded facts/gaps. Missing authority always remains false.

    The trusted callback signature is (role, scope_sha256, frozenset(original
    SHA)) -> VerifiedCapture | None. It is code supplied by the common live
    collector, not a field read from the bundle. Originals and current scope
    must be authenticated there; this adapter checks its exact correspondence.
    """
    required={'cycle_id','version','side','session','environment_ref','target_sha256','policy_ref',
              'runtime_environment','run_id','runtime_target_ref','runtime_policy_ref',
              'generation_started_ms','max_source_clock_error_ms','trial_nonce'}
    if (type(scope) is not dict or set(scope)!=required or scope['version'] not in {'0.5.22','0.5.23'}
            or scope['side'] not in {'baseline','candidate'} or not _hash(scope['target_sha256'])
            or any(type(scope[k]) is not str or not re.fullmatch('[0-9a-f]{32}',scope[k]) for k in ('session','trial_nonce'))
            or not _int(scope['generation_started_ms']) or not _int(scope['max_source_clock_error_ms'])):_fail()
    scope_sha=sha256_hex(canonical_json(scope));gap.validate_policy_shape(values)
    if type(request_originals) not in (list,tuple) or len(request_originals)>64:_fail()
    packet=gap.validate_record(_json(status_raw,524288),environment_ref=scope['environment_ref'],session=scope['session'])
    preparation=_json(preparation_raw)
    if (preparation.get('schema')!='guard-env-s-obs11-status-preparation/1'
            or any(preparation.get(k)!=scope[k] for k in ('side','session','environment_ref','target_sha256','policy_ref'))
            or preparation.get('record_sha256')!=sha256_hex(status_raw)
            or preparation.get('data_origin') not in {'EXAMPLE','DECLARED'}
            or type(snapshots) is not dict or set(snapshots)!=SNAPSHOTS):_fail()
    records=set(values['required_records'])
    selected_records={MANAGEMENT_RECORD}
    if (set(normal_selection)!=selected_records or set(outage_selection)!=selected_records
            or not selected_records<=records):
        raise ValueError('C_OBS11_MANAGEMENT_RECORD_KIND_UNSUPPORTED')
    unavailable=records-selected_records
    if len(set(normal_selection.values())|set(outage_selection.values()))!=2:_fail()
    originals={r:set() for r in ROLES};receipts={};journals={}
    for name,(raw,receipt_raw) in snapshots.items():
        receipt=_json(receipt_raw,4096)
        expected_kind='management-source' if name=='source' else 'collector-status' if name.startswith('collector-') else 'observations'
        identity=receipt.get('source_identity')
        if (receipt.get('schema')!='guard-env-s-obs11-journal-snapshot/1' or receipt.get('kind')!=expected_kind
                or receipt.get('journal_sha256')!=sha256_hex(raw)
                or preparation['input_snapshot_sha256'].get(name)!=sha256_hex(canonical_json(receipt))
                or type(identity) is not list or len(identity)!=5 or not all(_int(v) for v in identity)
                or identity[2]!=len(raw)):_fail()
        _clock({'boot_sha256':receipt['boot_id_sha256'],'epoch_ns':receipt['epoch_ns'],'monotonic_ns':receipt['monotonic_ns']})
        receipts[name]=receipt;journals[name]=raw
        originals['management_listener' if name=='source' else 'observation_feed'].update((sha256_hex(raw),sha256_hex(receipt_raw)))
    if len({r['boot_id_sha256'] for r in receipts.values()})!=1:_fail()
    boot=receipts['source']['boot_id_sha256']
    before,after,during,recovered=(receipts[n] for n in ('before','after','during','recovered-journal'))
    if (receipts['source']['source_identity'][:2]==before['source_identity'][:2]
            or not before['source_identity'][:2]==after['source_identity'][:2]==during['source_identity'][:2]==recovered['source_identity'][:2]
            or not journals['after'].startswith(journals['before']) or not journals['during'].startswith(journals['after'])
            or not journals['recovered-journal'].startswith(journals['during'])):_fail()
    native_uncertainty,uncertainty=_combined_clock_bounds(receipts,request_originals,
        marker_raw,acknowledgement_raw,receiver_context_raw,
        base_error=scope['max_source_clock_error_ms'],boot=boot)
    gaps=[];request_matches=[];qualified=[];timing=[]
    sequence=[receipts[n] for n in ('after','collector-before','collector-failed','during','recovered-journal','collector-recovered')]
    if any(a['monotonic_ns'][1]>b['monotonic_ns'][0] for a,b in zip(sequence,sequence[1:])):_fail()
    collectors=[]
    for name in ('collector-before','collector-failed','collector-recovered'):
        doc=_json(journals[name]);generated=_stamp(doc.get('generated_at'))
        selected=[r for r in doc.get('collectors',[]) if r.get('source')=='observation_feed_management_listener']
        if len(selected)!=1:_fail()
        row,=selected;v=row.get('last_value',{})
        if (v.get('environment')!=scope['runtime_environment'] or v.get('run_id')!=scope['run_id']
                or v.get('kind')!='management_listener' or not _int(v.get('storage_errors_total'))
                or generated>_ms(receipts[name]['epoch_ns'][1])+uncertainty):_fail()
        collectors.append((row,v,generated))
    healthy,failed,restored=collectors
    failed_at=_stamp(failed[1].get('last_storage_error_at'))
    if (healthy[0].get('state')!='ok' or failed[0].get('state') not in {'error','stale'}
            or failed[0].get('last_error_kind')!='ObservationFeedFailure' or failed[1].get('mode')!='save_failed'
            or failed[1].get('last_storage_operation') not in {'event_record','checkpoint'}
            or restored[0].get('state')!='ok' or restored[1].get('mode')=='save_failed'
            or not healthy[1]['storage_errors_total']<failed[1]['storage_errors_total']<=restored[1]['storage_errors_total']
            or not healthy[2]<failed_at<=failed[2]<_stamp(restored[0].get('last_success_at'))<=restored[2]):_fail()
    if not request_originals:gaps.append('independent_request_originals_missing')
    requests=[]
    for raw,response_raw in request_originals:
        request=_json(raw,16384)
        if (set(request)!={'schema','scope_sha256','record','case','method','path','status','response_sha256',
                           'response_bytes','clock','process','producer_source_sha256'}
                or request['schema']!='guard-obs11-readonly-request-receipt/1'
                or request['scope_sha256']!=scope_sha or request['record'] not in selected_records
                or request['case'] not in {'normal','outage'} or request['method']!='GET'
                or request['path'] not in {'/ready','/metrics','/v1/models'} or request['status']!=200
                or not _hash(request['response_sha256']) or not _int(request['response_bytes'])
                or not _hash(request['producer_source_sha256']) or type(response_raw) is not bytes
                or len(response_raw)>262144 or sha256_hex(response_raw)!=request['response_sha256']
                or len(response_raw)!=request['response_bytes']):_fail()
        _clock(request['clock']);_process(request['process'])
        if request['clock']['boot_sha256']!=boot:_fail()
        requests.append(request);originals['requester'].update((sha256_hex(raw),sha256_hex(response_raw)))
    if len({(r['record'],r['case']) for r in requests})!=len(requests):_fail()
    source_lines=_lines(journals['source'])
    source_events={}
    for line,event in source_lines:
        identifier=event.get('event_id')
        if identifier in set(normal_selection.values())|set(outage_selection.values()):
            if identifier in source_events:_fail()
            source_events[identifier]=(line,event)
    previous_ids={e.get('event_id') for _,e in _lines(journals['before'])};native_fault_keys=set()
    for case,selection in (('normal',normal_selection),('outage',outage_selection)):
        for record,identifier in selection.items():
            if identifier not in source_events or identifier in previous_ids:_fail()
            line,event=source_events[identifier];occurred=_stamp(event.get('recorded_at'));s=event.get('scope')
            if (event.get('schema')!='runtime-management-access/1.0' or type(s) is not dict
                    or any(s.get(k)!=scope[v] for k,v in (('environment','runtime_environment'),('run_id','run_id'),
                        ('target_ref','runtime_target_ref'),('policy_ref','runtime_policy_ref')))
                    or event.get('method')!='GET' or event.get('path') not in {'/ready','/metrics','/v1/models'}
                    or event.get('status_code')!=200 or event.get('allowed') is not True
                    or occurred<scope['generation_started_ms'] or occurred<=_ms(before['epoch_ns'][1])+uncertainty):_fail()
            status_rows=[r for r in packet['events'] if r['record']==record and
                         (r.get('absence_confirmed_through_ms') is not None)==(case=='outage')]
            if len(status_rows)!=1 or status_rows[0]['event_at_ms']!=occurred:_fail()
            status_row,=status_rows
            if status_row['clock_uncertainty_ms']!=native_uncertainty:_fail()
            if case=='normal':
                if status_row['arrived_at_ms']!=_ms(after['epoch_ns'][1]):_fail()
            else:
                absence=during['epoch_ns'][0]//1000000
                if (status_row['absence_confirmed_through_ms']!=absence
                        or status_row['collector_storage_error_at_ms']!=failed_at
                        or status_row['arrived_at_ms']!=max(_ms(recovered['epoch_ns'][1]),restored[2]+1)
                        or status_row['collector_recovered_at_ms']!=status_row['arrived_at_ms']
                        or absence-occurred-uncertainty-1<=values['collection_deadline_ms'][record]
                        or any(e.get('event_id')==identifier for _,e in _lines(journals['during']))):_fail()
            found=[]
            arrival_raw=journals['after'][len(journals['before']):] if case=='normal' else journals['recovered-journal'][len(journals['during']):]
            for arrival_line,arrival in _lines(arrival_raw):
                if arrival.get('event_id')!=identifier:continue
                origin=arrival.get('data_origin')
                if origin not in {'real','synthetic'}:_fail()
                key=sha256_hex(b'\0'.join((b'management_listener',origin.encode(),scope['runtime_environment'].encode(),scope['run_id'].encode(),line)))
                if (arrival.get('event_key')!=key or arrival.get('observed_at')!=event['recorded_at']
                        or any(arrival.get(k)!=event[k] for k in ('method','path','status_code','allowed'))):_fail()
                found.append(key)
            if len(found)!=1:_fail()
            if case=='outage':native_fault_keys.add(found[0])
            candidates=[r for r in requests if r['record']==record and r['case']==case]
            if not candidates:
                gaps.append('independent_request_original_missing:'+record+':'+case);continue
            request,=candidates;clk=request['clock']
            if (request['path']!=event['path'] or clk['epoch_ns'][0]//1000000-uncertainty>occurred
                    or occurred>_ms(clk['epoch_ns'][1])+uncertainty):_fail()
            # The HTTP protocol returns no event UUID. Only one matching source
            # event in the independent request interval can establish this link.
            window=[e for _,e in source_lines if e.get('method')==request['method'] and e.get('path')==request['path']
                    and clk['epoch_ns'][0]//1000000-uncertainty<=_stamp(e.get('recorded_at'))<=_ms(clk['epoch_ns'][1])+uncertainty]
            if len(window)!=1:_fail()
            request_matches.append({'record':record,'case':case,'event_id_sha256':sha256_hex(identifier.encode()),
                'source_line_sha256':sha256_hex(line),'event_key':found[0],
                'request_original_sha256':sha256_hex(canonical_json(request)),'request_process_sha256':_process(request['process'])})
    notice_ok=False;receiver_process=None;receiver=None
    if all(v is not None for v in (marker_raw,acknowledgement_raw,receiver_context_raw)):
        marker=_json(marker_raw,16384);ack=_json(acknowledgement_raw,16384);receiver=_json(receiver_context_raw,16384)
        if (marker.get('schema')!='guard-env-s-obs11-gap-notice/1' or ack.get('schema')!='guard-env-s-obs11-alert-ack/1'
                or ack.get('marker_sha256')!=sha256_hex(marker_raw)
                or set(receiver)!={'schema','scope_sha256','marker_sha256','ack_sha256','clock','process','producer_source_sha256'}
                or receiver.get('schema')!='guard-obs11-receiver-context/1' or receiver.get('scope_sha256')!=scope_sha
                or not _hash(receiver['producer_source_sha256'])
                or receiver.get('marker_sha256')!=sha256_hex(marker_raw) or receiver.get('ack_sha256')!=sha256_hex(acknowledgement_raw)
                or marker.get('target_sha256')!=scope['target_sha256'] or marker.get('policy_sha256')!=scope['policy_ref']['sha256']
                or marker.get('run_id')!=scope['run_id'] or marker.get('boot_id_sha256')!=boot or ack.get('boot_id_sha256')!=boot):_fail()
        _clock(receiver['clock']);receiver_process=_process(receiver['process'])
        if (receiver['clock']['boot_sha256']!=boot
                or not receiver['clock']['monotonic_ns'][0]<=ack['monotonic_ns']<=receiver['clock']['monotonic_ns'][1]
                or not during['monotonic_ns'][1]<=marker['monotonic_ns']<ack['monotonic_ns']
                or marker['monotonic_ns']>recovered['monotonic_ns'][0]):_fail()
        fault=[r for r in packet['events'] if r.get('notice_marker_sha256')==sha256_hex(marker_raw)]
        if len(fault)!=1:_fail()
        row,=fault;record=row['record']
        if (row['notice_ack_sha256']!=sha256_hex(acknowledgement_raw) or row['gap_marked_at_ms']!=_ms(marker['epoch_ns'])
                or row['alert_at_ms']!=_ms(ack['epoch_ns']) or marker.get('event_key') not in native_fault_keys):_fail()
        for field,budget in (('gap_marked_at_ms','detection_deadline_ms'),('alert_at_ms','alert_deadline_ms')):
            elapsed=row[field]-row['event_at_ms'];limit=values['collection_deadline_ms'][record]+values[budget][record]
            timing.append({'record':record,'field':field,'state':'within_deadline' if 0<=elapsed-uncertainty and elapsed+uncertainty<=limit
                           else 'late' if elapsed-uncertainty>limit else 'uncertain'})
        originals['notice_receiver'].update(sha256_hex(r) for r in (marker_raw,acknowledgement_raw,receiver_context_raw))
        notice_ok=True
    else:gaps.append('independent_notice_receiver_context_missing')
    if verify_live_capture is not None and not callable(verify_live_capture):_fail()
    for role in ROLES:
        binding=verify_live_capture(role,scope_sha,frozenset(originals[role])) if verify_live_capture else None
        if binding is None:
            gaps.append('authenticated_live_capture_missing:'+role);continue
        if (type(binding) is not VerifiedCapture or binding.role!=role or binding.scope_sha256!=scope_sha
                or binding.originals_sha256!=frozenset(originals[role]) or not originals[role]
                or not _hash(binding.process_identity_sha256) or binding.boot_sha256!=boot
                or not _hash(binding.verification_receipt_sha256)
                or type(trusted_source_pins) is not dict or binding.source_sha256!=trusted_source_pins.get(role)):_fail()
        if role=='requester' and (set(_process(r['process']) for r in requests)!={binding.process_identity_sha256}
                or {r['producer_source_sha256'] for r in requests}!={binding.source_sha256}):_fail()
        if role=='notice_receiver' and (receiver_process!=binding.process_identity_sha256
                or receiver['producer_source_sha256']!=binding.source_sha256):_fail()
        qualified.append(binding)
    authenticated=len(qualified)==len(ROLES)
    identities={b.role:b.process_identity_sha256 for b in qualified}
    native={identities.get('management_listener'),identities.get('observation_feed')}
    # Source listener and feed may be hosted in one authenticated Runtime.
    # Independent occurrence and alert receipt must come from outside it.
    independent=authenticated and identities['requester'] not in native and identities['notice_receiver'] not in native|{identities['requester']}
    if authenticated and not independent:gaps.append('producer_and_independent_witness_processes_not_distinct')
    complete_requests=len(request_matches)==2*len(selected_records)
    if any(uncertainty>values['max_clock_uncertainty_ms'][r] for r in records):gaps.append('clock_error_exceeds_policy')
    facts_ready=complete_requests and notice_ok and not gaps
    verified=authenticated and independent and facts_ready
    violations=[{'record':t['record'],'reason':t['field']+'_late'} for t in timing if t['state']=='late'] if verified else []
    unverified=sorted(records) if not verified or any(t['state']=='uncertain' for t in timing) else sorted(unavailable)
    normal_records=sorted(r['record'] for r in packet['events'] if r.get('absence_confirmed_through_ms') is None
        and r['record'] in selected_records
        and r['arrived_at_ms']-r['event_at_ms']+uncertainty<=values['collection_deadline_ms'][r['record']])
    policy_authenticated=authenticated and not unavailable
    policy_independent=independent and complete_requests and not unavailable
    if unavailable:gaps.extend('management_access_producer_does_not_supply:'+r for r in sorted(unavailable))
    return {'schema':'guard-sglang-obs11-witness-review/1','scope_sha256':scope_sha,
        'status_original_sha256':sha256_hex(status_raw),'preparation_original_sha256':sha256_hex(preparation_raw),
        # This owned first-verdict profile is an EXAMPLE test-policy path.
        # A more optimistic saved source label must not raise its ceiling.
        'data_origin':'EXAMPLE','source_reported_data_origin':preparation['data_origin'],
        'request_matches':request_matches,'notice_receiver_correlated':notice_ok,
        'clock_uncertainty_ms':uncertainty,'source_reported_clock_uncertainty_ms':native_uncertainty,
        'notice_timing':timing,'gaps':sorted(set(gaps)),
        'supported_records':sorted(selected_records),'record_evidence_unavailable':sorted(unavailable),
        'access_producer_authenticated':authenticated,'access_independent_event_verified':independent and complete_requests,
        'collection_producer_authenticated':policy_authenticated,'collection_independent_event_verified':policy_independent,
        'normal_control_verified':facts_ready and policy_authenticated and policy_independent and set(normal_records)==records,
        'verified_producer_captures':[{'role':b.role,'scope_sha256':b.scope_sha256,
            'originals_sha256':sorted(b.originals_sha256),'process_identity_sha256':b.process_identity_sha256,
            'boot_sha256':b.boot_sha256,'source_sha256':b.source_sha256,
            'verification_receipt_sha256':b.verification_receipt_sha256} for b in qualified],
        'observations':{'collection_producer_authenticated':policy_authenticated,
            'collection_independent_event_verified':policy_independent,
            'collection_gap_violations':violations,'collection_records_unverified':unverified,
            # Preserve the existing missing-input meaning. This is not an
            # assertion that an unobserved event occurred or was lost.
            'collection_records_missing':gap.evaluate(packet,values)['missing'],
            'collection_normal_arrivals':normal_records},
        'whole_scope_complete':False,'dependent_EVD_RES_RPT_checked':False,
        'actual_engine_GPU_verified':False}
