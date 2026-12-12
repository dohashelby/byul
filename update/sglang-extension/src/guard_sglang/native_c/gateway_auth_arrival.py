"""Consume existing independent protected-reader clocks, never copied event time.

This proves a bounded file read in a distinct process on the verified shared
kernel clock domain. It is not Runtime push delivery, publisher authentication,
administrative isolation, an HTTP-client join, or five audit-record coverage.
"""
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .gateway_auth_collection import project_gateway_packet

ARTIFACT='sglang-gateway-auth-read-arrivals.json'


def selection(packet,summary):
    """Build keys from a freshly parsed source, not from management labels."""
    return [{'file':record['name'],'file_sha256':record['sha256'],'operation':row['operation'],
        'point':row['point'],'request_sha256':row['request_sha256']}
        for record in summary['records'] for row in record['summary']['decisions']]


def review_gateway_arrivals(packet_raw,prepared,*,env,policy,event_keys,action='seal'):
    packet=strict_json(packet_raw,limit=8*1024**2)
    summary,raws=project_gateway_packet(packet,prepared,env=env,policy=policy,action=action)
    if type(event_keys) is not list or len(event_keys)>512:raise ValueError('C_GATEWAY_ARRIVAL_SELECTION_REQUIRED')
    seen=set()
    for item in event_keys:
        if (type(item) is not dict or set(item)!={'file','file_sha256','operation','point','request_sha256'}
                or type(item['file']) is not str or re.fullmatch(r'pid-[1-9][0-9]{0,9}-[1-9][0-9]{0,19}\.jsonl',item['file']) is None
                or any(type(item[k]) is not str or re.fullmatch('[0-9a-f]{64}',item[k]) is None for k in ('file_sha256','request_sha256'))
                or type(item['operation']) is not int or not 1<=item['operation']<=512
                or item['point'] not in {'role_gate','read_gate'}):raise ValueError('C_GATEWAY_ARRIVAL_SELECTION_REQUIRED')
        key=sha256_hex(canonical_json(item))
        if key in seen:raise ValueError('C_GATEWAY_ARRIVAL_SELECTION_DUPLICATE')
        seen.add(key)
    reader=packet['reader_context'];lo,hi=packet['started_ns'],packet['finished_ns'];rows=[]
    for item in event_keys:
        records=[r for r in summary['records'] if r['name']==item['file']]
        row={'event_key':item,'independent_read_interval_verified':False,'actual_event_occurrence_verified':False,
            'publisher_or_required_record_authenticated':False,'client_http_event_correlation_verified':False,
            'original_runtime_push_delivery_verified':False,'whole_check_verified':False}
        if len(records)!=1:
            rows.append({**row,'state':'SOURCE_FILE_NOT_IN_CAPTURE'});continue
        record=records[0]
        if record['sha256']!=item['file_sha256']:raise ValueError('C_GATEWAY_ARRIVAL_SOURCE_FILE_CHANGED')
        source=record['summary'];context=source['context']
        shared=all(reader[k]==context[k] for k in ('boot_sha256','time_namespace','time_offsets_sha256'))
        distinct=(reader['pid'],reader['start_ticks'])!=(context['pid'],context['start_ticks'])
        current=bool(source['physical_process_binding_verified'] and source['bounded_accounting_consistent'] and shared and distinct)
        matches=[]
        for line in raws[item['file']].splitlines(keepends=True):
            original=strict_json(line,limit=16384);p=original['payload']
            if (original['event']=='GATEWAY_AUTH_DECISION' and p['phase']=='RETURN'
                    and all(p[k]==item[k] for k in ('operation','point','request_sha256'))):matches.append((line,original))
        if not current:
            rows.append({**row,'state':'SOURCE_CURRENT_OR_SHARED_CLOCK_UNVERIFIED'});continue
        if len(matches)!=1:
            rows.append({**row,'state':'SELECTED_KEY_NOT_UNIQUE_IN_VERIFIED_CUTOFF'});continue
        line,original=matches[0];stamp=original['monotonic_ns']
        if stamp>hi:raise ValueError('C_GATEWAY_ARRIVAL_SOURCE_TIME_AFTER_READ')
        rows.append({**row,'state':'INDEPENDENT_FILE_READ_INTERVAL_VERIFIED','independent_read_interval_verified':True,
            'source_row_sha256':sha256_hex(line),'source_row_stamp_ns':stamp,'reader_context':reader,
            'source_context':context,'read_interval_ns':{'start':lo,'end':hi},
            'source_row_stamp_to_read_delay_bounds_ns':{'lower':max(0,lo-stamp),'upper':hi-stamp},
            'clock_relation':'Verified same boot/time namespace/time offsets; same kernel monotonic domain',
            'source_gate_observed_real_connection':original['payload']['request_connection_observed'],
            'administrative_independence_verified':False,'cross_host_clock_calibration_verified':False})
    return {'schema':'guard-sglang-gateway-auth-read-arrivals/1','scope_sha256':prepared['scope_sha256'],
        'capture_document_raw_sha256':sha256_hex(packet_raw),'selection':event_keys,'events':rows,
        'selected_read_intervals_complete':bool(rows and all(r['independent_read_interval_verified'] for r in rows)),
        'record_kind_coverage':[],'producer_authenticated':False,'whole_check_verified':False,
        'scope':'Retrospective protected file read only; not original production delivery or all required audit events.'}


def recipe_files():
    from pathlib import Path
    from .role_probe_execution import observed_role_route_recipe_files
    return observed_role_route_recipe_files()|{Path(__file__)}
