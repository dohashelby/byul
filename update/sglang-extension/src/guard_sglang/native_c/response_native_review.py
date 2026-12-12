"""Strict native response events -> same C225 originals -> unchanged report.

Source/event consistency is not producer admission, actor authority, a second
clock, kernel execution or policy approval. Ambiguous hashes never select a row.
"""
from pathlib import Path
import os
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .response_native import ARTIFACT,_points,response_native_preparation
from .response_wire import SOURCE_SHA256,ARTIFACT as WIRE
from .response_wire_report import review_response_wire_report
from .field_originals import _original,_report_graph,_reader_for_report

OPTIONS={'echo','return_prompt_text','return_token_ids','logprobs','prompt_logprobs'}
VALUES={'ABSENT','NULL','TRUE','FALSE','SMALL_POSITIVE_INT','ZERO','OTHER_TYPE_OR_RANGE'}
INTERNAL={'TRUE','FALSE','SMALL_POSITIVE_INT','ZERO','NULL_OR_OTHER'}
OUTPUT={'token_ids','prompt_token_ids','output_token_ids','response_token_ids','logprobs'}


def _hash(v):return type(v) is str and len(v)==64 and all(c in '0123456789abcdef' for c in v)
def _integer(v):return type(v) is int and 0<=v<2**63


def _events(row):
    stack=[];counts={};returns={};unwound=False
    for event in row['events']:
        keys={'point','phase','monotonic_ns','parsed_options'}
        if type(event) is not dict or type(event.get('point')) is not str or event['point'] not in {'http','convert','builder'}:
            raise ValueError('C_RESPONSE_NATIVE_EVENT_INVALID')
        point=event['point'];phase=event.get('phase')
        if phase=='RETURN' and point=='convert':keys|={'converted_request_same_parsed_object','internal_option_flags'}
        if phase=='RETURN' and point=='builder':keys|={'bounded_nonempty_choices','option_output_fields_present'}
        if (set(event)!=keys or type(phase) is not str or phase not in {'ENTRY','RETURN','UNWIND'}
                or not _integer(event['monotonic_ns']) or not row['started_ns']<=event['monotonic_ns']<=row['finished_ns']
                or type(event['parsed_options']) is not dict or set(event['parsed_options'])!=OPTIONS
                or any(type(v) is not str or v not in VALUES for v in event['parsed_options'].values())):
            raise ValueError('C_RESPONSE_NATIVE_EVENT_INVALID')
        if phase=='RETURN' and point=='convert':
            if (type(event['converted_request_same_parsed_object']) is not bool or type(event['internal_option_flags']) is not dict
                    or set(event['internal_option_flags'])!={'return_logprob','top_logprobs_num','return_prompt_token_ids'}
                    or any(type(v) is not str or v not in INTERNAL for v in event['internal_option_flags'].values())):
                raise ValueError('C_RESPONSE_NATIVE_EVENT_INVALID')
        if phase=='RETURN' and point=='builder':
            v=event['option_output_fields_present']
            if (type(event['bounded_nonempty_choices']) is not bool or type(v) is not list
                    or any(type(x) is not str or x not in OUTPUT for x in v) or v!=sorted(set(v))):
                raise ValueError('C_RESPONSE_NATIVE_EVENT_INVALID')
        if phase=='ENTRY':stack.append(point);counts[point]=counts.get(point,0)+1
        else:
            if not stack or stack.pop()!=point:unwound=True
            if phase=='UNWIND':unwound=True
            else:returns[point]=event
    # The selected fixed non-streaming bodies convert before building, with
    # both calls enclosed by the same HTTP handler. A balanced event stack
    # alone also admits disjoint calls or a builder nested inside conversion.
    # Preserve partial recordings as gaps; do not infer consumption from them.
    expected=(('http','ENTRY'),('convert','ENTRY'),('convert','RETURN'),
        ('builder','ENTRY'),('builder','RETURN'),('http','RETURN'))
    sequence=tuple((e['point'],e['phase']) for e in row['events'])==expected
    ticks=[e['monotonic_ns'] for e in row['events']]
    ordered=ticks==sorted(ticks)  # equal ticks do not require a finer clock
    complete=(sequence and ordered and not stack and not unwound and counts=={'http':1,'convert':1,'builder':1}
        and set(returns)=={'http','convert','builder'} and row['unmatched_calls']==0 and not row['event_bound_reached']
        and not row['open_handler_calls'] and returns['convert']['converted_request_same_parsed_object'])
    return complete,returns


def review_native_response_recording(raw,*,prepared,wire_packet,header_links=None):
    from ..native_b import source_provenance as provenance
    packet=strict_json(raw,limit=512*1024)
    fields={'schema','preparation','scope_sha256','input_kind','started_ns','finished_ns','context','sources_before','sources_after',
        'source_snapshots_stable','monitor_tool_still_owned','rows','metadata_failures','request_bound_reached',
        'producer_authenticated','actual_actor_authority_verified','independent_clock_verified','native_worker_effect_verified','whole_check_verified'}
    if (type(packet) is not dict or set(packet)!=fields or packet.get('schema')!='guard-sglang-response-native-recording/1'
            or type(packet.get('preparation')) is not dict or type(packet.get('input_kind')) is not str
            or packet['input_kind'] not in {'EXAMPLE','FIELD_CANDIDATE'} or not _integer(packet.get('started_ns'))
            or not _integer(packet.get('finished_ns')) or packet['started_ns']>packet['finished_ns']
            or type(packet.get('rows')) is not list or not _integer(packet.get('metadata_failures'))
            or any(type(packet.get(k)) is not bool for k in ('request_bound_reached','source_snapshots_stable','monitor_tool_still_owned'))
            or any(packet.get(k) is not False for k in ('producer_authenticated','actual_actor_authority_verified',
                'independent_clock_verified','native_worker_effect_verified','whole_check_verified'))):
        raise ValueError('C_RESPONSE_NATIVE_RECORDING_INVALID')
    p=packet['preparation']
    try:expected=response_native_preparation(prepared,context=packet['context'],start_ns=p['start_ns'],end_ns=p['end_ns'],max_requests=p['max_requests'])
    except (KeyError,TypeError):raise ValueError('C_RESPONSE_NATIVE_PREPARATION_CHANGED') from None
    if p!=expected or packet['scope_sha256']!=sha256_hex(canonical_json(p)) or len(packet['rows'])>p['max_requests']:
        raise ValueError('C_RESPONSE_NATIVE_PREPARATION_CHANGED')
    source_points=_points(p['version'],p['endpoint']);table_scope='EXAMPLE_explicit_module_table' if packet['input_kind']=='EXAMPLE' else 'current_worker_sys_modules'
    for side in ('sources_before','sources_after'):
        snapshots=packet[side]
        if type(snapshots) is not dict or set(snapshots)!=set(source_points):raise ValueError('C_RESPONSE_NATIVE_SOURCE_CHANGED')
        for point,(module,qualname,pin) in source_points.items():
            s=snapshots[point]
            if (type(s) is not dict or not provenance.valid_snapshot(s,module_name=module,qualname=qualname,
                    source_sha256=pin['sha256'],body_code_sha256=s.get('body_code_sha256'),context=packet['context'],latest_ns=packet['finished_ns'])
                    or not s['selected_current_body_file_correspondence'] or s['module_table_scope']!=table_scope
                    or s['source_file_identity'][5]!=pin['size']
                    or side=='sources_before' and s['finished_ns']>packet['started_ns']):
                raise ValueError('C_RESPONSE_NATIVE_SOURCE_CHANGED')
    stable=all(packet['sources_before'][k]['body_code_sha256']==packet['sources_after'][k]['body_code_sha256']
        and packet['sources_before'][k]['source_file_identity']==packet['sources_after'][k]['source_file_identity'] for k in source_points)
    if packet['source_snapshots_stable'] is not stable:raise ValueError('C_RESPONSE_NATIVE_SOURCE_CHANGED')
    if (type(wire_packet) is not dict or wire_packet.get('schema')!='guard-sglang-response-wire-receipts/1'
            or wire_packet.get('preparation_sha256')!=sha256_hex(canonical_json(prepared))
            or wire_packet.get('attempt_id')!=prepared['attempt_id'] or wire_packet.get('source_sha256')!=SOURCE_SHA256
            or type(wire_packet.get('rows')) is not list):
        raise ValueError('C_RESPONSE_NATIVE_WIRE_SCOPE_CHANGED')
    links={}
    if header_links is not None:
        from .role_probe import build_program,read_probe_receipt,validate_scope
        from .response_gateway_headers import SCHEMA as GATEWAY_HEADERS,FIRST_NORMAL_SCOPES,validate_gateway_headers
        gateway_headers=type(header_links) is dict and header_links.get('schema')==GATEWAY_HEADERS
        if gateway_headers:validate_gateway_headers(header_links,prepared=prepared,wire_packet=wire_packet)
        first_normal=(gateway_headers and header_links.get('request_scope') is not None
            and header_links['request_scope']==FIRST_NORMAL_SCOPES.get(prepared['version']))
        expected={'schema','preparation_sha256','scope','scope_sha256','probe_program_sha256','rows',
                  'metadata_failures','collection_complete','gateway_decision_observed',
                  'actual_actor_authority_verified','whole_check_verified'}
        if gateway_headers:expected|={'source_originals','source_environment','source_policy','gateway_auth_artifact_sha256','gateway_case_links_sha256'}
        if first_normal:expected.add('request_scope')
        if (type(header_links) is not dict or set(header_links)!=expected
                or header_links['schema']!=(GATEWAY_HEADERS if gateway_headers else 'guard-sglang-response-client-header-links/1')
                or header_links['preparation_sha256']!=sha256_hex(canonical_json(prepared))
                or type(header_links['rows']) is not list or len(header_links['rows'])!=len(wire_packet['rows'])
                or header_links['metadata_failures']!=0 or header_links['collection_complete'] is not (not first_normal)
                or any(header_links[k] is not False for k in ('gateway_decision_observed',
                    'actual_actor_authority_verified','whole_check_verified'))
                or type(header_links['scope']) is not dict
                or validate_scope(header_links['scope'])!=header_links['scope_sha256']
                or header_links['scope']['engine_version']!=prepared['version']
                or header_links['scope']['environment_sha256']!=prepared['environment_ref']['sha256']
                or header_links['scope']['policy_sha256']!=prepared['policy_ref']['sha256']
                or header_links['scope']['plan_sha256']!=prepared['plan_ref']['sha256']
                or header_links['scope']['attempt_sha256']!=sha256_hex(prepared['attempt_id'].encode())
                or not gateway_headers and sha256_hex(build_program(header_links['scope']).encode())!=header_links['probe_program_sha256']):
            raise ValueError('C_RESPONSE_NATIVE_HEADER_SOURCE_CHANGED')
        for link in header_links['rows']:
            if (type(link) is not dict or set(link)!={'case','request_fixture_sha256','request_header_sha256',
                    'outcome','receipt_recording_sha256','receipt_recording'} or type(link['case']) is not str
                    or link['case'] in links or not all(_hash(link[k]) for k in
                    ('request_fixture_sha256','request_header_sha256','receipt_recording_sha256'))
                    or type(link['outcome']) is not int or not 100<=link['outcome']<=599
                    or sha256_hex(canonical_json(link['receipt_recording']))!=link['receipt_recording_sha256']):
                raise ValueError('C_RESPONSE_NATIVE_HEADER_SOURCE_CHANGED')
            receipt=read_probe_receipt(link['receipt_recording'],header_links['scope'])
            value=receipt['receipt'];header=value['header'] if value is not None else None
            if (not receipt['source_receipt_closed'] or header is None
                    or value['logical_id_sha256']!=sha256_hex(link['case'].encode())
                    or header['request_id_origin']!='RESPONSE_HEADER'
                    or header['response_header_sha256']!=link['request_header_sha256']
                    or header['status']!=link['outcome']):
                raise ValueError('C_RESPONSE_NATIVE_HEADER_SOURCE_CHANGED')
            links[link['case']]=link
        for wire in wire_packet['rows']:
            link=links.get(wire.get('case'))
            if (link is None or wire.get('target')!='gateway'
                    or link['request_fixture_sha256']!=wire.get('request_fixture_sha256')
                    or link['outcome']!=wire.get('outcome')):
                raise ValueError('C_RESPONSE_NATIVE_HEADER_SOURCE_CHANGED')
    gaps=[];native=[]
    if packet['metadata_failures'] or packet['request_bound_reached'] or not stable or not packet['monitor_tool_still_owned']:
        gaps.append('native_source_or_monitor_accounting_incomplete')
    row_fields={'events','unmatched_calls','event_bound_reached','echo_prefix_line_observed','started_ns',
        'request_fixture_sha256','request_header_sha256','probe_body_utf8_sha256','response_bytes_sha256','request_bytes','response_bytes',
        'status','request_message_complete','response_message_complete','response_start_count','receive_calls','asgi_returned',
        'packet_loss_or_bound','open_handler_calls','finished_ns'}
    for row in packet['rows']:
        if (type(row) is not dict or set(row)!=row_fields
                or any(type(row[k]) is not bool for k in ('event_bound_reached','echo_prefix_line_observed','request_message_complete',
                    'response_message_complete','asgi_returned','packet_loss_or_bound'))
                or any(not _integer(row[k]) for k in ('unmatched_calls','started_ns','finished_ns','request_bytes','response_bytes',
                    'response_start_count','receive_calls','open_handler_calls'))
                or not packet['started_ns']<=row['started_ns']<=row['finished_ns']<=packet['finished_ns']
                or type(row['events']) is not list or len(row['events'])>32
                or any(row[k] is not None and not _hash(row[k]) for k in ('request_fixture_sha256','request_header_sha256',
                    'probe_body_utf8_sha256','response_bytes_sha256'))
                or row['status'] is not None and not (type(row['status']) is int and 100<=row['status']<=599)):
            raise ValueError('C_RESPONSE_NATIVE_ROW_INVALID')
        complete,returns=_events(row)
        complete=bool(complete and row['asgi_returned'] and row['request_message_complete'] and row['response_message_complete']
            and not row['packet_loss_or_bound'] and row['response_start_count']==1 and row['receive_calls']>0
            and row['request_fixture_sha256'] is not None and row['probe_body_utf8_sha256'] is not None
            and row['request_bytes']>0 and row['response_bytes']>0 and row['response_bytes_sha256'] is not None
            and p['start_ns']<=row['started_ns']<=row['finished_ns']<=p['end_ns'])
        native.append((row,complete,returns))
    cases=[];matched_native=set()
    for wire in wire_packet['rows']:
        if (type(wire) is not dict or {'target':wire.get('target'),'case':wire.get('case')} not in prepared['cases']
                or not _hash(wire.get('request_fixture_sha256'))):raise ValueError('C_RESPONSE_NATIVE_WIRE_SCOPE_CHANGED')
        key=(wire['request_fixture_sha256'],wire.get('probe_body_utf8_sha256'),wire.get('outcome'))
        if header_links is None:
            matches=[x for x in native if (x[0]['request_fixture_sha256'],x[0]['probe_body_utf8_sha256'],x[0]['status'])==key]
            same_wire=[w for w in wire_packet['rows'] if (w.get('request_fixture_sha256'),w.get('probe_body_utf8_sha256'),w.get('outcome'))==key]
            unique=len(matches)==len(same_wire)==1
            state='UNIQUE_HASH_PAIR' if unique else 'ORIGINAL_PAIR_MISSING' if not matches else 'ORIGINAL_PAIR_AMBIGUOUS'
        else:
            link=links[wire['case']]
            matches=[x for x in native if x[0]['request_header_sha256']==link['request_header_sha256']]
            unique=len(matches)==1 and matches[0][0]['status']==wire['outcome']
            state='UNIQUE_RETURNED_HEADER_AND_NATIVE_ID' if unique else 'NATIVE_HEADER_MISSING' if not matches else 'NATIVE_HEADER_AMBIGUOUS'
            if unique:matched_native.add(id(matches[0][0]))
            if wire['outcome']==400 and not matches:
                expected_codes={'safe_error':{'INVALID_MAX_TOKENS'},
                    'option:echo':{'UNSUPPORTED_FIELD','INVALID_EXTRA_FIELD'},
                    'option:prompt_logprobs':{'UNSUPPORTED_FIELD','INVALID_EXTRA_FIELD'},
                    'option:logprobs':{'UNSUPPORTED_FIELD','INVALID_EXTRA_FIELD'}}.get(wire['case'])
                if expected_codes is not None and wire.get('gateway_error_code') in expected_codes:
                    state='BOUNDED_PRE_ENGINE_REJECTION'
        # The client receipt is UTF-8 re-encoded probe text, not socket bytes.
        # Its hash can equal a native replacement-decoded hash even when the
        # original native bytes differ. Require the unchanged native byte hash
        # and both byte counts before correlating the final response.
        body_pair=bool(header_links is None and unique and _hash(matches[0][0]['response_bytes_sha256'])
            and matches[0][0]['response_bytes_sha256']==matches[0][0]['probe_body_utf8_sha256']
            and type(wire.get('probe_body_utf8_bytes')) is int
            and 0<wire['probe_body_utf8_bytes']==matches[0][0]['response_bytes'])
        good=bool(unique and matches[0][1] and (body_pair or header_links is not None) and not gaps)
        parsed=False;applied=False;output=False
        option=wire['case'][7:] if wire['case'].startswith('option:') else None
        if good and option is not None:
            row,_,returns=matches[0];value=returns['convert']['parsed_options'][option]
            parsed=value in {'TRUE','SMALL_POSITIVE_INT'} or (option=='logprobs' and p['endpoint']=='/v1/completions' and value=='ZERO')
            flags=returns['convert']['internal_option_flags']
            out=set(returns['builder']['option_output_fields_present'])
            if option=='return_token_ids':applied=parsed and flags['return_prompt_token_ids']=='TRUE';output=bool(out&{'token_ids','output_token_ids','prompt_token_ids','response_token_ids'})
            elif option=='logprobs':applied=parsed and flags['return_logprob']=='TRUE';output='logprobs' in out
            elif option=='echo':applied=parsed and row['echo_prefix_line_observed'] and returns['builder']['bounded_nonempty_choices'];output=wire.get('option_field_effect_observed') is True
        cases.append({'target':wire['target'],'case':wire['case'],'pair_state':state,'native_body_and_probe_utf8_bytes_correlated':body_pair,'native_handler_conversion_builder_complete':good,
            'option_present_in_parsed_request':parsed,'scoped_internal_option_application_observed':applied,
            'native_option_output_field_observed':output,'wire_option_field_effect_observed':wire.get('option_field_effect_observed') is True})
    if header_links is not None and (len(matched_native)!=len(native)
            or len({row['request_header_sha256'] for row,_,_ in native})!=len(native)):
        gaps.append('unmatched_or_reused_native_request_id')
    return {'schema':'guard-sglang-response-native-review/1','version':p['version'],'attempt_id':p['attempt_id'],
        'native_original_sha256':sha256_hex(raw),'input_kind':packet['input_kind'],'cases':cases,'gaps':gaps,
        'actual_actor_authority_verified':False,'producer_authenticated':False,'independent_clock_verified':False,
        'native_worker_effect_verified':False,'whole_check_verified':False}


def review_native_response_report(store,report_ref,evidence_ref):
    original=review_response_wire_report(store,report_ref,evidence_ref)
    report,plan,_=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    raw,artifact=_original(store,evd,ARTIFACT,512*1024)
    prepared_raw,_=_original(store,evd,'sglang-response-case-inputs.json',256*1024);wire_raw,_=_original(store,evd,WIRE,256*1024)
    from .response_gateway_headers import evidence_headers
    prepared=strict_json(prepared_raw,limit=256*1024);wire=strict_json(wire_raw,limit=256*1024)
    header_links=evidence_headers(store,evd,prepared=prepared,wire_packet=wire)
    reviewed=review_native_response_recording(raw,prepared=prepared,wire_packet=wire,header_links=header_links)
    return {**original,'schema':'guard-sglang-response-native-report-supplement/1','native_original':{'name':artifact.name,'sha256':artifact.sha256},
        'native_review':reviewed,'actual_native_consumption_qualified':False,'whole_check_verified':False}


def attach_native_response_original(draft,raw,workdir):
    """Consume one collected metadata original after the existing C225 run."""
    from guard.executors.base import DraftArtifact
    inputs={}
    for name in ('sglang-response-case-inputs.json',WIRE):
        rows=[a for a in draft.artifacts if a.name==name]
        if len(rows)!=1:
            raise ValueError('C_RESPONSE_NATIVE_DRAFT_INPUT_NOT_UNIQUE')
        with rows[0].path.open('rb') as stream:body=stream.read(256*1024+1)
        inputs[name]=strict_json(body,limit=256*1024)
    from .response_gateway_headers import draft_headers
    headers=draft_headers(draft,prepared=inputs['sglang-response-case-inputs.json'],wire_packet=inputs[WIRE])
    review_native_response_recording(raw,prepared=inputs['sglang-response-case-inputs.json'],wire_packet=inputs[WIRE],header_links=headers)
    if any(a.name==ARTIFACT for a in draft.artifacts):raise ValueError('C_RESPONSE_NATIVE_DRAFT_ORIGINAL_EXISTS')
    path=Path(workdir)/ARTIFACT
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('C_RESPONSE_NATIVE_DRAFT_PATH_CHANGED')
    out=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(out,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    draft.artifacts.append(DraftArtifact(name=ARTIFACT,path=path,collector='sglang-native-response-original/1'))
    return draft


def recipe_files():
    from .response_native import recipe_files as parent
    from .response_header_execution import recipe_files as header_files
    from . import response_gateway_headers,gateway_req13_inference,gateway_req13_inference_monitor,gateway_wrapper_origin
    return parent()|header_files()|{Path(__file__),*[Path(module.__file__) for module in (
        response_gateway_headers,gateway_req13_inference,gateway_req13_inference_monitor,gateway_wrapper_origin)],
        Path(__file__).parents[1]/'req13_gateway_entry.py'}
