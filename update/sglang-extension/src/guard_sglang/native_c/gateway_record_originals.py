"""Gateway policy/result facts, independent HTTP receipts and typed originals.

No Gateway call, Runtime change, sink publisher or live authentication issuer.
Gateway policy metadata is not a policy-load/approval event; a completed final
record is not exact response bytes or an independently received log record.
"""
import re

from guard.executors.log_collection_gap import validate_policy_shape
from guard.models import Policy, DataOrigin, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from ..obs11_notice_contract import scope_digest, review_bound_notice_set
from .collection_capture import VerifiedCapture, _clock, _process, _stamp
from ..runtime_records import project_attempt

RECORDS = frozenset(('access', 'request', 'policy', 'execution', 'result'))
OWNED = frozenset(('policy', 'result'))
HASH = re.compile('[0-9a-f]{64}')


def _fail(): raise ValueError('C_OBS11_GATEWAY_RECORD_ORIGINALS_INVALID')
def _hash(v): return type(v) is str and HASH.fullmatch(v) is not None
def _digest(v): return sha256_hex(canonical_json(v))
def _ceil(v): return (v+999999)//1000000
def _json(raw, limit=262144):
    value = strict_json(raw, limit=limit)
    if type(value) is not dict: _fail()
    return value


def _values(values):
    validate_policy_shape(values)
    if set(values['required_records']) != RECORDS: _fail()


def _policy(scope, values, raw):
    _values(values)
    policy = Policy.model_validate(_json(raw))
    if (not policy.hash_ok() or policy.ref().model_dump(mode='json')!=scope['policy_ref']
            or policy.values.get('OBS-11')!=values): _fail()
    return policy


def review_gateway_records(*, scope, values, product_policy_raw, expected, journal_raw, journal_capture_raw,
                           runtime_policy_raw, request_body_raw, response_body_raw,
                           requester_raw, response_receiver_raw, sink_receipts=None,
                           verify_live_capture=None, trusted_source_pins=None, capture_receipts=None):
    """Reuse one actual normal started/final attempt for two limited facts.

    All original SHA domains remain separate. Optional sink receipts are a
    NEW consumption interface, not an existing Runtime publisher. Without
    genuine source/client/sink role capabilities they are unverified claims.
    """
    scope_sha = scope_digest(scope); _policy(scope, values, product_policy_raw)
    request, response = _json(request_body_raw), _json(response_body_raw)
    runtime_policy = _json(runtime_policy_raw)
    if (type(expected) is not dict or any(expected.get(k) != scope[v] for k, v in (
            ('environment','runtime_environment'), ('run_id','run_id')))
            or expected.get('policy_sha256') != sha256_hex(runtime_policy_raw)
            or runtime_policy.get('target_id') != expected.get('target_id')
            or type(request.get('model')) is not str or sha256_hex(request['model'].encode()) != expected.get('model_sha256')
            or request.get('stream', False) is not False or type(response.get('model')) is not str
            or sha256_hex(response['model'].encode())!=expected.get('model_sha256')): _fail()
    attempt = project_attempt(journal_raw, expected=expected, response_id=response.get('id'), response_id_captured=True)
    if not attempt['same_gateway_attempt_correlated'] or not attempt['response_id_classification_consistent']: _fail()
    lines = [(line, _json(line, 128*1024)) for line in journal_raw.splitlines() if line.strip()]
    start, = [(line,row) for line,row in lines if sha256_hex(line)==attempt['started_line_sha256']]
    final, = [(line,row) for line,row in lines if sha256_hex(line)==attempt['final_line_sha256']]
    if start[1].get('target') != final[1].get('target') or not isinstance(start[1].get('target'),dict): _fail()
    if (start[1]['policy']!=final[1]['policy'] or any(start[1]['policy'].get(k)!=runtime_policy[k]
            for k in ('schema_version','profile','policy_id','policy_version') if k in runtime_policy)): _fail()
    capture = _json(journal_capture_raw, 16384)
    fields = {'schema','scope_sha256','journal_sha256','journal_bytes','generation_sha256','clock','process','producer_source_sha256'}
    if (set(capture)!=fields or capture['schema']!='guard-obs11-gateway-journal-capture/1'
            or capture['scope_sha256']!=scope_sha or capture['journal_sha256']!=sha256_hex(journal_raw)
            or type(capture['journal_bytes']) is not int or capture['journal_bytes']!=len(journal_raw)
            or capture['generation_sha256']!=_digest(start[1]['target'])
            or not _hash(capture['producer_source_sha256'])): _fail()
    _clock(capture['clock']); _process(capture['process'])
    common = {'schema','scope_sha256','request_sha256','method','path','status','clock','process','producer_source_sha256'}
    requester = _json(requester_raw, 16384); receiver = _json(response_receiver_raw,16384)
    for row, schema, fields in (
            (requester,'guard-obs11-gateway-request-receipt/1',common|{'request_body_sha256','response_body_sha256'}),
            (receiver,'guard-obs11-gateway-response-receipt/1',common|{'response_body_sha256','response_body_bytes','observation'})):
        if (set(row)!=fields or row['schema']!=schema or row['scope_sha256']!=scope_sha
                or row['request_sha256']!=expected['request_sha256'] or row['method']!='POST'
                or row['path']!='/v1/chat/completions' or type(row['status']) is not int or row['status']!=200
                or row['response_body_sha256']!=sha256_hex(response_body_raw)
                or not _hash(row['producer_source_sha256'])): _fail()
        _clock(row['clock']); _process(row['process'])
    if (requester['request_body_sha256']!=sha256_hex(request_body_raw)
            or type(receiver['response_body_bytes']) is not int or receiver['response_body_bytes']!=len(response_body_raw)
            or receiver['observation']!='http_response_body_received'): _fail()
    # Two typed interpretations of recorded facts, not two new native events.
    projections = {
        'policy': {'record':'policy','meaning':'request_admission_snapshot_and_recorded_decision',
            'source_line_sha256':attempt['started_line_sha256'], 'policy_sha256':expected['policy_sha256'],
            'policy_metadata_sha256':_digest(start[1]['policy']), 'decision_sha256':_digest(start[1]['decision']),
            'policy_bundle_metadata_sha256':_digest(start[1].get('policy_bundle')),
            'policy_bundle_metadata_present':type(start[1].get('policy_bundle')) is dict,
            'event_at_ms':_stamp(start[1]['recorded_at'])},
        'result': {'record':'result','meaning':'gateway_final_delivery_and_exact_owned_response',
            'source_line_sha256':attempt['final_line_sha256'], 'delivery_sha256':_digest(final[1]['delivery']),
            'response_sha256':sha256_hex(response_body_raw),'response_bytes':len(response_body_raw),
            'recorded_backend_receipt':attempt['recorded_receipt_state'],
            'event_at_ms':_stamp(final[1]['recorded_at'])}}
    roles = {'gateway_journal':frozenset((sha256_hex(journal_raw),sha256_hex(journal_capture_raw),sha256_hex(runtime_policy_raw),_digest(expected))),
        'gateway_requester':frozenset((sha256_hex(requester_raw),sha256_hex(request_body_raw))),
        'gateway_response_receiver':frozenset((sha256_hex(response_receiver_raw),sha256_hex(response_body_raw)))}
    receipts = {'gateway_journal':capture,'gateway_requester':requester,'gateway_response_receiver':receiver}
    clocks = [capture['clock'], requester['clock'], receiver['clock']]
    sinks = {}; sink_receipts = {} if sink_receipts is None else sink_receipts
    if type(sink_receipts) is not dict or not set(sink_receipts)<=OWNED: _fail()
    references = {r:_digest({'schema':'guard-obs11-gateway-source-reference/1','scope_sha256':scope_sha,
        'request_sha256':expected['request_sha256'],'projection':p}) for r,p in projections.items()}
    for record, raw in sink_receipts.items():
        sink = _json(raw,16384)
        fields = {'schema','scope_sha256','record','event_key','request_sha256','source_reference_sha256',
            'source_original_sha256','source_projection_sha256','clock','process','producer_source_sha256'}
        if (set(sink)!=fields or sink['schema']!='guard-obs11-native-record-receipt/1'
                or sink['scope_sha256']!=scope_sha or sink['record']!=record
                or sink['request_sha256']!=expected['request_sha256'] or not _hash(sink['event_key'])
                or sink['source_reference_sha256']!=references[record]
                or sink['source_original_sha256']!=sha256_hex(journal_raw)
                or sink['source_projection_sha256']!=_digest(projections[record])
                or not _hash(sink['producer_source_sha256'])): _fail()
        _clock(sink['clock']); _process(sink['process']); clocks.append(sink['clock'])
        sinks[record] = sink; receipts[record+'_sink'] = sink
        roles[record+'_sink'] = frozenset((sha256_hex(raw), _digest(projections[record]), sha256_hex(journal_raw)))
    if len({s['event_key'] for s in sinks.values()})!=len(sinks): _fail()
    # A per-boot wall/monotonic reference is missing for different hosts. Do
    # not compare monotonic offsets across boots or invent clock synchrony.
    same_boot = len({c['boot_sha256'] for c in clocks})==1
    offsets = [w-m for c in clocks for w,m in zip(c['epoch_ns'],c['monotonic_ns'],strict=True)] if same_boot else []
    error = scope['max_source_clock_error_ms']+_ceil(max(offsets)-min(offsets)) if same_boot else None
    qualified = {}; capture_receipts = {} if capture_receipts is None else capture_receipts
    if callable(verify_live_capture) and type(trusted_source_pins) is dict and type(capture_receipts) is dict:
        for role, originals in roles.items():
            cap = verify_live_capture(role,scope_sha,originals); authority_raw = capture_receipts.get(role)
            row = receipts.get(role)
            if (type(cap) is not VerifiedCapture or cap.role!=role or cap.scope_sha256!=scope_sha
                    or cap.originals_sha256!=originals or not _hash(cap.process_identity_sha256)
                    or cap.source_sha256!=trusted_source_pins.get(role) or not _hash(cap.source_sha256)
                    or cap.boot_sha256!=capture['clock']['boot_sha256'] or not _hash(cap.verification_receipt_sha256)
                    or type(authority_raw) is not bytes or not 0<len(authority_raw)<=65536
                    or sha256_hex(authority_raw)!=cap.verification_receipt_sha256
                    or row is not None and (cap.boot_sha256!=row['clock']['boot_sha256']
                        or cap.process_identity_sha256!=_process(row['process'])
                        or cap.source_sha256!=row['producer_source_sha256'])): continue
            qualified[role] = cap
    base_roles = {'gateway_journal','gateway_requester','gateway_response_receiver'}
    authenticated = base_roles<=qualified.keys()
    independent = authenticated and all(qualified[r].process_identity_sha256!=qualified['gateway_journal'].process_identity_sha256
        for r in base_roles-{'gateway_journal'})
    normal = []
    for record, projection in projections.items():
        sink = sinks.get(record); role=record+'_sink'; event_at=projection['event_at_ms']
        time_ok = (error is not None and error<=values['max_clock_uncertainty_ms'][record]
            and scope['generation_started_ms']<=projections['policy']['event_at_ms']
            and requester['clock']['epoch_ns'][0]//1000000-error<=projections['policy']['event_at_ms']
                <=_ceil(requester['clock']['epoch_ns'][1])+error
            and projections['result']['event_at_ms']<=_ceil(capture['clock']['epoch_ns'][1])+error
            and receiver['clock']['epoch_ns'][0]>=requester['clock']['epoch_ns'][0]-error*1000000
            and receiver['clock']['epoch_ns'][1]<=requester['clock']['epoch_ns'][1]+error*1000000)
        arrived = _ceil(sink['clock']['epoch_ns'][1]) if sink else None
        normal_ok = (time_ok and independent and role in qualified
            and qualified[role].process_identity_sha256!=qualified['gateway_journal'].process_identity_sha256
            and sink['clock']['epoch_ns'][0]//1000000-error>=event_at
            and arrived-event_at+error<=values['collection_deadline_ms'][record])
        normal.append({'record':record,'source_reference_sha256':references[record],
            'source_projection_sha256':_digest(projection),'projection':projection,
            'collector_event_key':sink['event_key'] if sink else None,
            'native_gateway_event_key_present':False,'sink_receipt_present':sink is not None,
            'normal_record_qualified':bool(normal_ok),'arrived_by_ms':arrived,
            'record_scope_complete':False,'outage_and_recovery_verified':False})
    return {'schema':'guard-obs11-gateway-policy-result-review/1','scope_sha256':scope_sha,
        'request_sha256':expected['request_sha256'],'attempt':attempt,
        'normal_request_response_correlated':True,'source_generation_sha256':capture['generation_sha256'],
        'normal_originals_sha256':{k:sha256_hex(v) for k,v in {
            'journal':journal_raw,'journal_capture':journal_capture_raw,'runtime_policy':runtime_policy_raw,
            'request_body':request_body_raw,'response_body':response_body_raw,'requester':requester_raw,'receiver':response_receiver_raw,
            'product_policy':product_policy_raw}.items()},
        'records':normal,'clock_uncertainty_ms':error,'cross_boot_clock_proof_missing':not same_boot,
        'clock_reference':capture['clock'],
        'source_and_client_authenticated':authenticated,'independent_client_verified':bool(independent),
        'verified_capture_receipts':{r:c.verification_receipt_sha256 for r,c in qualified.items()},
        'verified_producer_captures':[{'role':r,'scope_sha256':c.scope_sha256,
            'originals_sha256':sorted(c.originals_sha256),'process_identity_sha256':c.process_identity_sha256,
            'boot_sha256':c.boot_sha256,'source_sha256':c.source_sha256,
            'verification_receipt_sha256':c.verification_receipt_sha256} for r,c in qualified.items()],
        'policy_load_or_approval_event_verified':False,'all_required_records_collected':False,
        'collection_producer_authenticated':False,'collection_independent_event_verified':False,
        'notice_or_dependency_qualified':False,'whole_scope_complete':False,'data_origin':'EXAMPLE'}


def review_original_set(*, scope, values, product_policy_raw, members, originals):
    """Rehash a declared per-record/case set; consistency is NOT collection.

    A owns request/execution semantics. No opaque member or declaration is
    registered, authenticated or marked collected by this set reader.
    """
    scope_sha=scope_digest(scope);_policy(scope,values,product_policy_raw)
    if type(members) is not list or len(members)>10 or type(originals) is not dict: _fail()
    seen=set();references=set();used=set();rows=[]
    fields={'schema','scope_sha256','record','case','source_kind','source_reference_sha256','originals'}
    for member in members:
        if (type(member) is not dict or set(member)!=fields or member['schema']!='guard-obs11-record-original-member/1'
                or member['scope_sha256']!=scope_sha or member['record'] not in RECORDS
                or member['case'] not in {'normal','outage'} or not _hash(member['source_reference_sha256'])
                or type(member['source_kind']) is not str or not re.fullmatch('[a-z][a-z0-9_-]{1,63}',member['source_kind'])
                or type(member['originals']) is not list or not 1<=len(member['originals'])<=16): _fail()
        key=member['record'],member['case']
        if key in seen or member['source_reference_sha256'] in references: _fail()
        seen.add(key);references.add(member['source_reference_sha256']);names=set()
        for ref in member['originals']:
            if (type(ref) is not dict or set(ref)!={'name','sha256','bytes'}
                    or type(ref['name']) is not str or not re.fullmatch('[A-Za-z0-9_.-]{1,128}',ref['name'])
                    or ref['name'] in names or not _hash(ref['sha256']) or type(ref['bytes']) is not int
                    or not 0<ref['bytes']<=8*1024**2 or type(originals.get(ref['name'])) is not bytes
                    or len(originals[ref['name']])!=ref['bytes'] or sha256_hex(originals[ref['name']])!=ref['sha256']): _fail()
            names.add(ref['name']);used.add(ref['name'])
        rows.append({'record':member['record'],'case':member['case'],'source_kind':member['source_kind'],
            'source_reference_sha256':member['source_reference_sha256'],'original_refs_rehashed':True,
            'semantics_authenticated':False,'collected':False})
    if set(originals)!=used: _fail()
    return {'schema':'guard-obs11-record-original-set-review/1','scope_sha256':scope_sha,
        'required_records':list(values['required_records']),'members':rows,
        'missing_record_cases':[{'record':r,'case':c} for r in values['required_records'] for c in ('normal','outage') if (r,c) not in seen],
        'declaration_set_consistent':True,'all_required_records_collected':False,
        'producer_authenticated':False,'whole_scope_complete':False,'data_origin':'EXAMPLE'}


def review_gateway_notices(*, scope, gateway_review, selections, notice_originals, reference_clocks, base_error_ms):
    """Reuse the structural reader only for separately supplied sink event keys.

    This normal-only consumer does not prove any outage occurred. A matching
    marker/ACK is not promoted to alert qualification or a dependent EVD.
    """
    if (gateway_review.get('schema')!='guard-obs11-gateway-policy-result-review/1'
            or gateway_review.get('scope_sha256')!=scope_digest(scope)): _fail()
    if (type(base_error_ms) is not int or base_error_ms<0
            or type(gateway_review.get('clock_uncertainty_ms')) is not int
            or type(selections) is not list): _fail()
    bindings={r['record']:[r['collector_event_key']] for r in gateway_review['records'] if r['collector_event_key'] is not None}
    by_record={r['record']:r for r in gateway_review['records']}
    for selection in selections:
        if type(selection) is not dict: _fail()
        row=by_record.get(selection.get('record'))
        if (row is None or selection.get('event_at_ms')!=row['projection']['event_at_ms']
                or type(selection.get('absence_confirmed_through_ms')) is not int): _fail()
        if (row['arrived_by_ms'] is not None
                and row['arrived_by_ms']+gateway_review['clock_uncertainty_ms']<=selection['absence_confirmed_through_ms']):
            raise ValueError('C_OBS11_GATEWAY_ALREADY_ARRIVED_CANNOT_ESTABLISH_OUTAGE')
    return review_bound_notice_set(scope=scope,selections=selections,notice_originals=notice_originals,
        reference_clocks=[*reference_clocks,gateway_review['clock_reference']],
        base_error_ms=max(base_error_ms,gateway_review['clock_uncertainty_ms']),record_bindings=bindings)


def recipe_files():
    from pathlib import Path
    from .. import runtime_records,obs11_notice_contract
    from . import collection_capture
    from .collection_event_reader import recipe_files as parent
    return parent()|{Path(__file__),Path(runtime_records.__file__),Path(obs11_notice_contract.__file__),Path(collection_capture.__file__)}
