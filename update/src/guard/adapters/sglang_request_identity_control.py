"""Exact fixed text requests and session HMACs; no termination/retry verdict."""
import ast
from dataclasses import dataclass
from pathlib import Path
import re
import stat

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.collectors.lifecycle import _read_request_binding_key as read_key
from .sglang_combined_preparation import validate_session, SLOTS
from .sglang_request_identity_sensor import session_paths, decode_key, fingerprint
from .sglang_request_identity_collection import contract as collection_contract


# Both pinned versions wait two seconds in create_abort_task before checking the active RID.
LIF10_ABORT_OBSERVATION_MS = 2250
LIF10_DISCONNECT_MAX_TOKENS = 512


def sglang_reuse_a_gateway_response_fingerprint(response_headers, private_raw=None, *,
        expected_session, expected_key_sha256=None, response_source_sha256=None):
    """Postreceipt candidate only; never expands Middleware request admission.

    The caller supplies a private, actually owned response header list and
    its original artifact reference. Neither those labels nor this HMAC
    authenticate a Gateway, an actor, isolation or upstream consumption.
    """
    result = {'schema': 'guard-sglang-gateway-response-id-candidate/1',
        'session': expected_session, 'response_source_sha256': response_source_sha256,
        'asgi_request_hmac_sha256': None, 'response_id_candidate_collected': False,
        'request_selection_armed': False, 'same_request_runtime_mapping_verified': False,
        'producer_authenticated': False, 'principal_identity_verified': False,
        'actual_client_receipt_verified': False, 'whole_scope_complete': False, 'gaps': []}
    if (type(expected_session) is not str or re.fullmatch('[0-9a-f]{32}', expected_session) is None):
        raise ValueError('SGLANG_GATEWAY_RESPONSE_SESSION_INVALID')
    if private_raw is None:
        result['gaps'].append('private_session_key_unprovided')
    else:
        session, key, digest = decode_key(private_raw)
        if (session != expected_session or type(expected_key_sha256) is not str
                or re.fullmatch('[0-9a-f]{64}', expected_key_sha256) is None
                or digest != expected_key_sha256):
            raise ValueError('SGLANG_GATEWAY_RESPONSE_PRIVATE_KEY_UNVERIFIED')
    if (type(response_source_sha256) is not str
            or re.fullmatch('[0-9a-f]{64}', response_source_sha256) is None):
        result['gaps'].append('gateway_response_original_reference_unprovided')
    if response_headers is None:
        result['gaps'].append('gateway_response_headers_unprovided')
        return result
    if (type(response_headers) is not list or len(response_headers) > 128
            or any(type(row) not in (list, tuple) or len(row) != 2 or type(row[0]) is not str
                for row in response_headers)):
        raise ValueError('SGLANG_GATEWAY_RESPONSE_HEADERS_INVALID')
    values = [row[1] for row in response_headers if row[0].lower() == 'x-request-id']
    if len(values) != 1:
        result['gaps'].append('gateway_response_request_id_unobserved_or_ambiguous')
        return result
    value, = values
    if (type(value) is not str or len(value) != 32 or any(c not in '0123456789abcdef' for c in value)):
        result['gaps'].append('gateway_response_generated_id_shape_unverified')
        return result
    if not result['gaps']:
        result['asgi_request_hmac_sha256'] = fingerprint(key, 'asgi-header', value.encode('ascii'))
        result['response_id_candidate_collected'] = True
    return result


@dataclass(frozen=True)
class SglangReuseAGatewayNativeCapture:
    """Internal live-issuer result; no JSON/configuration capability loader.

    Main must check actual current owner, process, channel and source first.
    A hash, source label or offline fixture cannot issue this capability.
    """
    role: str
    scope_sha256: str
    originals_sha256: frozenset[str]
    process_identity_sha256: str
    boot_sha256: str
    source_sha256: str
    verification_receipt_sha256: str


def sglang_reuse_a_review_gateway_native_originals(originals, *, original_sha256, scope,
        prepared, private_raw=None, expected_key_sha256=None, gateway_projector=None,
        gateway_projector_sha256=None, runtime_source_pins=None,
        verify_live_capture=None, trusted_source_pins=None):
    """Current one-request correspondence only; no transport, arming or verdict.

    Reparse exact native wire and reuse the existing C Gateway journal reader.
    Without all internal live-capture results, record witnesses stay None.
    Policy/result records, audit-writer authentication and delivery are separate.
    """
    import inspect
    from .candidate_recording_files import _context, _integer
    from .sglang_request_identity_sensor import _dependency
    from .sglang_request_identity_collection import sglang_reuse_a_capture_original_packet
    from .sglang_scheduler_flow_analysis import analyze, _source_reference, _CLOCK
    from .vllm_lifecycle_sensor import code_digest
    from guard.models import Ref

    def fail(): raise ValueError('SGLANG_GATEWAY_NATIVE_ORIGINAL_BINDING_INVALID')
    def hash_value(v): return type(v) is str and re.fullmatch('[0-9a-f]{64}', v) is not None
    def json_original(name, limit):
        raw = originals[name]
        if (type(raw) is not bytes or not 0 < len(raw) <= limit
                or not hash_value(original_sha256.get(name)) or sha256_hex(raw) != original_sha256[name]): fail()
        value = strict_json(raw, limit=limit)
        if type(value) is not dict: fail()
        return value

    names = {'client','journal','native','packet','selection','runtime_source'}
    roles = {'client','gateway','native','selection'}
    keys = {'schema','cycle_id','version','side','plan_ref','policy_ref','environment_ref','attempt_id',
        'target_sha256','binding_sha256','source_manifest_sha256','slot','session','method','path',
        'gateway_expected','producer_contexts','target_instance'}
    if (type(scope) is not dict or set(scope) != keys or scope['schema'] != 'guard-sglang-gateway-native-scope/1'
            or scope['version'] != prepared.get('version') or scope['slot'] not in {'lif12','req12'}
            or scope['side'] not in {'baseline','candidate','single'} or scope['method'] != 'POST'
            or scope['path'] != '/v1/chat/completions'
            or any(type(scope[k]) is not str or not 0 < len(scope[k]) <= 128 for k in ('cycle_id','attempt_id'))
            or any(not hash_value(scope[k]) for k in ('target_sha256','binding_sha256','source_manifest_sha256'))
            or type(scope['producer_contexts']) is not dict or set(scope['producer_contexts']) != roles
            or any(not _context(c) for c in scope['producer_contexts'].values())): fail()
    for key, kind in (('plan_ref','PLAN'),('policy_ref','POL'),('environment_ref','ENV')):
        try:
            valid_ref = Ref.model_validate(scope[key]).kind == kind
        except (ValueError, TypeError):
            fail()
        if not valid_ref: fail()
    identity = prepared.get('request_identity', {}).get(scope['slot'])
    if type(identity) is not dict or scope['session'] != identity['session']: fail()
    key_metadata = prepared.get('private_files', {}).get(session_paths(scope['slot'])[1], {})
    if private_raw is not None and (expected_key_sha256 != key_metadata.get('sha256')
            or type(private_raw) is not bytes or len(private_raw) != key_metadata.get('bytes')): fail()
    scope_sha = sha256_hex(canonical_json(scope))
    result = {'schema':'guard-sglang-gateway-native-request-execution-witness/1',
        'scope_sha256':scope_sha,'data_origin':'EXAMPLE','source_event_metadata_candidate':None,
        'record_witnesses':{'request':None,'execution':None},'verified_capture_receipts':{},'gaps':[],
        'request_selection_armed':False,'producer_authenticated':False,'principal_identity_verified':False,
        'actual_client_receipt_verified':False,'device_completion_verified':False,
        'cross_process_clock_mapping_verified':False,'collection_deadline_verified':False,
        'policy_or_result_record_produced':False,'whole_scope_complete':False}
    if (type(originals) is not dict or set(originals) - names or type(original_sha256) is not dict
            or set(original_sha256) != set(originals)): fail()
    missing = names - set(originals)
    if missing:
        result['gaps'] = ['original_unprovided:' + name for name in sorted(missing)]
        return result
    client = json_original('client', 65536)
    native = json_original('native', 16*1024**2)
    packet = json_original('packet', 12*1024**2)
    selection = json_original('selection', 65536)
    source = json_original('runtime_source', 65536)
    journal = originals['journal']
    if (type(journal) is not bytes or not 0 < len(journal) <= 2*1024**2
            or sha256_hex(journal) != original_sha256['journal']): fail()
    if (set(client) != {'schema','scope_sha256','method','path','status','capture_complete',
            'response_headers','response_body_sha256','response_body_bytes','context','started_ns','finished_ns'}
            or client['schema'] != 'guard-sglang-owned-gateway-normal-receipt/1'
            or client['scope_sha256'] != scope_sha or client['method'] != scope['method'] or client['path'] != scope['path']
            or type(client['status']) is not int or client['status'] != 200 or client['capture_complete'] is not True
            or not hash_value(client['response_body_sha256']) or not _integer(client['response_body_bytes'])
            or client['context'] != scope['producer_contexts']['client']
            or not _integer(client['started_ns']) or not _integer(client['finished_ns'])
            or client['started_ns'] > client['finished_ns']): fail()
    header = sglang_reuse_a_gateway_response_fingerprint(client['response_headers'], private_raw,
        expected_session=scope['session'], expected_key_sha256=expected_key_sha256,
        response_source_sha256=original_sha256['client'])
    if not header['response_id_candidate_collected']:
        result['gaps'] = header['gaps']; return result
    rid, = [r[1] for r in client['response_headers'] if r[0].lower() == 'x-request-id']
    if (set(source) != {'schema','scope_sha256','backend_kind','sources','context','target_instance'}
            or source['schema'] != 'guard-sglang-gateway-runtime-source-binding/1'
            or source['scope_sha256'] != scope_sha or source['backend_kind'] != 'sglang'
            or type(runtime_source_pins) is not dict or not runtime_source_pins
            or set(runtime_source_pins) != {'runtime/src/serving_runtime/gateway/' + name
                for name in ('http_handler.py','backend.py','relay.py','engine_client.py','request_flow.py')}
            or any(not hash_value(v) for v in runtime_source_pins.values()) or source['sources'] != runtime_source_pins
            or source['context'] != scope['producer_contexts']['gateway']
            or source['target_instance'] != scope['target_instance']): fail()
    if gateway_projector is None:
        result['gaps'] = ['current_gateway_journal_projector_unprovided']; return result
    if (not inspect.isfunction(gateway_projector) or gateway_projector.__name__ != 'project_attempt'
            or gateway_projector.__module__ != 'guard.adapters.sglang_audit_auth_runtime_records'
            or not hash_value(gateway_projector_sha256)): fail()
    projector_raw = _dependency(gateway_projector.__code__.co_filename, gateway_projector_sha256)
    compiled = compile(projector_raw, gateway_projector.__code__.co_filename, 'exec', dont_inherit=True, optimize=0)
    code = [v for v in compiled.co_consts if type(v) is type(gateway_projector.__code__)
        and v.co_qualname == 'project_attempt']
    if len(code) != 1 or code_digest(code[0]) != code_digest(gateway_projector.__code__): fail()
    gateway = gateway_projector(journal, expected={**scope['gateway_expected'],
        'request_sha256':sha256_hex(rid.encode('ascii'))})
    if (gateway.get('schema') != 'guard-sglang-runtime-gateway-attempt/1'
            or gateway.get('same_gateway_attempt_correlated') is not True
            or gateway.get('upstream_request_sha256') != sha256_hex(rid.encode('ascii'))):
        result['gaps'] = ['gateway_started_final_upstream_relation_unverified']; return result
    final = [strict_json(line, limit=128*1024) for line in journal.splitlines()
        if sha256_hex(line) == gateway['final_line_sha256']]
    if (len(final) != 1 or type(scope['target_instance']) is not dict
            or set(scope['target_instance']) != {'pod_uid','container_id','image_digest','restart_count'}
            or any(final[0].get('target', {}).get(k) != v for k,v in scope['target_instance'].items())): fail()
    projection, raw_packet = sglang_reuse_a_capture_original_packet(packet, prepared, slot=scope['slot'], action='seal')
    if (native.get('schema') != 'guard-bound-candidate-request-identity-collection/1'
            or any(native.get(k) != scope[k] for k in ('target_sha256','binding_sha256','environment_ref'))
            or native.get('container_identity_stable') is not True or native.get('projection') != projection
            or native.get('packet_sha256') != sha256_hex(raw_packet)
            or projection['all_current_process_contexts_verified'] is not True): fail()
    if (set(selection) != {'schema','scope_sha256','session','selected_request_hmac_sha256',
            'selected_invocation_hmac_sha256','context','permit_nonce','eligible_post_count',
            'valid_from_ns','consumed_ns','valid_through_ns'}
            or selection['schema'] != 'guard-sglang-gateway-one-request-selection-receipt/1'
            or selection['scope_sha256'] != scope_sha or selection['session'] != scope['session']
            or selection['selected_request_hmac_sha256'] != header['asgi_request_hmac_sha256']
            or not hash_value(selection['selected_invocation_hmac_sha256'])
            or type(selection['permit_nonce']) is not str or re.fullmatch('[0-9a-f]{32}',selection['permit_nonce']) is None
            or type(selection['eligible_post_count']) is not int or selection['eligible_post_count'] != 1
            or selection['context'] != scope['producer_contexts']['native']
            or selection['context'] != scope['producer_contexts']['selection']
            or any(not _integer(selection[k]) for k in ('valid_from_ns','consumed_ns','valid_through_ns'))
            or not selection['valid_from_ns'] <= selection['consumed_ns'] <= selection['valid_through_ns']): fail()
    trial = {'case_id':'before','attempted':True,'external_request_hmac_sha256':header['asgi_request_hmac_sha256']}
    analysis = analyze(prepared, native, [trial], scope['slot'])
    result['native_collection_gaps'] = sorted(set(projection.get('gaps', [])) | set(analysis.get('gaps', [])))
    lifetime = analysis['request_lifetime_evidence']['before']
    inv = selection['selected_invocation_hmac_sha256']
    records = projection['recordings']
    starts = [(e,r) for r in records for e in r['summary']['asgi'] if e['phase']=='APP_ENTER']
    if (len(starts) != 1 or starts[0][0]['asgi_invocation_hmac_sha256'] != inv
            or starts[0][0]['asgi_request_hmac_sha256'] != header['asgi_request_hmac_sha256']
            or starts[0][1]['summary']['context'] != selection['context']
            or lifetime['asgi_invocation_hmac_sha256'] != inv or lifetime['assignment'] is None):
        result['gaps'] = ['single_selected_asgi_assignment_unobserved']; return result
    entry, frontend = starts[0]
    asgi = [e for e in frontend['summary']['asgi'] if e['asgi_invocation_hmac_sha256']==inv]
    ends = [e for e in asgi if e['phase']=='APP_RETURN']
    status = [e for e in asgi if e['phase']=='RESPONSE_START_SEND_RETURN' and e['http_status']==200]
    bodies = [e for e in asgi if e['phase']=='BODY_SEND_RETURN' and e['more_body'] is False]
    if (len(ends)!=1 or len(status)!=1 or len(bodies)!=1
            or not selection['consumed_ns'] <= entry['monotonic_ns'] <= status[0]['monotonic_ns']
                <= bodies[0]['monotonic_ns'] <= ends[0]['monotonic_ns'] <= selection['valid_through_ns']):
        result['gaps'] = ['selected_asgi_response_return_unobserved']; return result
    rows = [r for r in analysis['trials']['before'] if r['phase']=='RETURN' and r['source_pair_verified'] is True
        and r['assignment_invocation_hmac_sha256']==[inv] and r['source_reference'] is not None
        and all(r['process_context'][k]==selection['context'][k] for k in _CLOCK)
        and lifetime['assignment'] is not None and entry['monotonic_ns']<=r['started_ns']<=r['finished_ns']<=ends[0]['monotonic_ns']]
    pairs = [(w,r) for w in rows if w['point']=='TpModelWorker.forward_batch_generation'
        for r in rows if r['point']=='ModelRunner.forward' and r['parent_encloses_call'] is True
        and r['parent_operation']==w['operation'] and r['process_context']==w['process_context']
        and w['started_ns']<=r['started_ns']<=r['finished_ns']<=w['finished_ns']]
    if not pairs:
        result['gaps'] = ['same_request_python_worker_pair_unobserved']; return result
    candidate = {'asgi_request_hmac_sha256':header['asgi_request_hmac_sha256'],
        'asgi_invocation_hmac_sha256':inv,'native_request_hmac_sha256':lifetime['native_request_hmac_sha256'],
        'gateway_started_line_sha256':gateway['started_line_sha256'],'gateway_final_line_sha256':gateway['final_line_sha256'],
        'asgi_source_references':[_source_reference(frontend,seq=e['seq']) for e in (entry,status[0],bodies[0],ends[0])],
        'assignment_source_reference':lifetime['assignment']['source_reference'],
        'worker_source_references':[row['source_reference'] for pair in pairs for row in pair],
        'asgi_boundaries':[{'phase':e['phase'],'monotonic_ns':e['monotonic_ns'],
            'context':selection['context'],'source_reference':_source_reference(frontend,seq=e['seq'])}
            for e in (entry,status[0],bodies[0],ends[0])],
        'worker_boundaries':[{'point':row['point'],'started_ns':row['started_ns'],'finished_ns':row['finished_ns'],
            'context':row['process_context'],'source_reference':row['source_reference']} for pair in pairs for row in pair],
        'python_worker_pair_count':len(pairs),'original_sha256':dict(original_sha256),
        'producer_authenticated':False,'device_completion_verified':False,'whole_scope_complete':False}
    result['source_event_metadata_candidate'] = candidate
    if verify_live_capture is not None and not callable(verify_live_capture): fail()
    role_originals = {'client':{'client'},'gateway':{'journal','runtime_source'},
        'native':{'native','packet'},'selection':{'selection'}}
    for role in sorted(roles):
        expected = frozenset(original_sha256[k] for k in role_originals[role])
        cap = verify_live_capture(role,scope_sha,expected) if verify_live_capture else None
        context = scope['producer_contexts'][role]
        if (type(cap) is not SglangReuseAGatewayNativeCapture or cap.role!=role or cap.scope_sha256!=scope_sha
                or type(cap.originals_sha256) is not frozenset or cap.originals_sha256!=expected
                or cap.process_identity_sha256!=sha256_hex(canonical_json(context)) or cap.boot_sha256!=context['boot_sha256']
                or type(trusted_source_pins) is not dict or not hash_value(trusted_source_pins.get(role))
                or cap.source_sha256!=trusted_source_pins[role] or not hash_value(cap.verification_receipt_sha256)):
            result['gaps'].append('live_capture_unverified:'+role)
        else: result['verified_capture_receipts'][role] = cap.verification_receipt_sha256
    if scope['producer_contexts']['client'] in [r['summary']['context'] for r in records]+[scope['producer_contexts']['gateway']]:
        result['gaps'].append('independent_client_process_unverified')
    if not result['gaps']:
        result['record_witnesses'] = {record:{**candidate,'record':record,
            'live_source_correspondence_verified':True,'managed_audit_record_arrival_verified':False}
            for record in ('request','execution')}
    return result


def _probe_single_dispatch_source(source, reported_sha256):
    """Identify the existing pinned probe, without executing it or its source."""
    from guard.runtime.kubernetes_http import BINDING_PROBE_SHA256

    result = {'source_bound': False, 'probe_source_sha256': reported_sha256,
        'inner_source_sha256': None, 'dispatches_per_prepared_request': None,
        'sdk_used_by_selected_probe': None, 'automatic_redispatch_in_selected_probe': None}
    if (type(source) is not str or len(source.encode('utf-8')) > 128 * 1024
            or type(reported_sha256) is not str or re.fullmatch('[0-9a-f]{64}', reported_sha256) is None
            or sha256_hex(source.encode('utf-8')) != reported_sha256):
        return result
    try:
        tree = ast.parse(source)
        entries = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Name) and n.func.id == 'compile' and len(n.args) == 3
            and isinstance(n.args[0], ast.Constant) and type(n.args[0].value) is str
            and isinstance(n.args[1], ast.Constant) and n.args[1].value == 'guard-stream-probe'
            and isinstance(n.args[2], ast.Constant) and n.args[2].value == 'exec']
        if len(entries) != 1:
            return result
        inner = entries[0].args[0].value
        # Audit the existing fixed watchdog envelope, not an arbitrary caller
        # around a copied probe. This check never runs or changes that envelope.
        prefix = ('import math,os,sys,threading\nlimit=float(sys.argv[1])\n'
            'if not math.isfinite(limit) or not 0 < limit <= 120: sys.exit(124)\n'
            'watchdog=threading.Timer(limit,lambda:os._exit(124))\n'
            'watchdog.daemon=True\nwatchdog.start()\n')
        expected = prefix + "exec(compile(" + repr(inner) + ",\'guard-stream-probe\',\'exec\'),{\'__name__\':\'__main__\'})\n"
        if source != expected or sha256_hex(inner.encode('utf-8')) != BINDING_PROBE_SHA256:
            return result
        inner_tree = ast.parse(inner)
        collect, = [n for n in inner_tree.body if isinstance(n, ast.FunctionDef) and n.name == 'collect']
        worker, = [n for n in collect.body if isinstance(n, ast.FunctionDef) and n.name == 'worker']
        dispatches = [n for n in ast.walk(worker) if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
            and n.func.value.id == 'conn' and n.func.attr == 'request']
        if len(dispatches) != 1:
            return result
        result.update(source_bound=True, inner_source_sha256=BINDING_PROBE_SHA256,
            dispatches_per_prepared_request=1, sdk_used_by_selected_probe=False,
            automatic_redispatch_in_selected_probe=False,
            source_point='collect.worker:HTTPConnection.request', source_line=dispatches[0].lineno)
    except (SyntaxError, ValueError, TypeError):
        return result
    return result


def forbid_nonuse_observation(trials, native, transport, probe_source, policy, attribution):
    """FORBID evidence for the actual selected probe and bounded initial attempt.

    A single normal observation does not prove that app/SDK/Gateway/engine
    retry is disabled. Missing layer/route/configuration receipts stay missing.
    """
    from guard.executors.kubernetes_retry_nonoccurrence import validate_declared_policy

    validate_declared_policy(policy)
    result = {'schema': 'guard-sglang-forbid-nonuse-candidate/1', 'policy_mode': policy['retry_policy_mode'],
        'policy_limits': policy['retry_limits'], 'policy_values_inferred_or_filled': False,
        'policy_subset_sha256': sha256_hex(canonical_json(policy)),
        'full_policy_authority_ref_supplied_by_this_observation': False,
        'environment_ref': (native or {}).get('environment_ref'),
        'target_sha256': (native or {}).get('target_sha256'),
        'transport_binding_sha256': transport.get('binding_sha256'),
        'selected_probe_source': _probe_single_dispatch_source(probe_source, transport.get('probe_source_sha256')),
        'selected_probe_one_initial_dispatch_observed': False, 'same_attempt_initial_assignment_count': None,
        'same_attempt_additional_assignments_observed': None, 'request_source_references': None,
        'layer_scope': {'application': 'guard-owned probe only; external application config unverified',
            'sdk': 'selected probe implementation only; other SDK paths unverified',
            'gateway': 'same-request route and retry config receipt unavailable',
            'engine': 'selected marker/attempt window only; disabled-config and other retry identities unverified'},
        'required_runtime_evidence': ['Actual path/active configuration per app, SDK, Gateway and engine layer',
            'Same request/family/attempt and source/code/image/process binding for that path',
            'Disabled or not-in-path evidence from actual runtime/source, not an omitted value or declaration',
            'Coverage for new external IDs, outside-ASGI retries and every applicable trigger'],
        'nonoccurrence_can_use_disabled_configuration_without_forcing_retry': True,
        'retry_nonoccurrence_verified': False, 'automatic_retry_verified': False,
        'producer_authenticated': False, 'whole_scope_complete': False, 'missing': []}
    if policy['retry_policy_mode'] != 'FORBID':
        result['missing'].append('FORBID_POLICY_REQUIRED_FOR_NONUSE_SCOPE')
        return result
    source = result['selected_probe_source']
    if not source['source_bound']:
        result['missing'].append('SELECTED_PROBE_NONREDISPATCH_SOURCE_UNVERIFIED')
    if (len(trials) == 1 and trials[0]['case_id'] == 'before' and attribution
            and attribution.get('all_normal_boundaries_observed') is True
            and attribution.get('external_request_hmac_sha256') == trials[0]['external_request_hmac_sha256']
            and attribution.get('asgi_invocation_hmac_sha256') == trials[0].get('attempt_invocation_hmac_sha256')
            and transport.get('profile') == 'kubernetes-candidate-request-control/1'
            and transport.get('collection_gap') is False and transport.get('cleanup_errors') == []
            and len(transport.get('requests', [])) == 1):
        row = transport['requests'][0]
        if (row.get('id') == 'lif10-before' and row.get('outcome') == 200
                and row.get('capture_complete') is True and row.get('binding_verified_before_after') is True):
            matches = [a for r in (native or {}).get('projection', {}).get('recordings', [])
                if r['summary'].get('recording_closed') is True and r['summary'].get('physical_process_binding_verified') is True
                for a in r['summary']['assignments'] if a['source_verified'] is True and a['scope_identity_matched'] is True
                and a['asgi_request_hmac_sha256'] == attribution['external_request_hmac_sha256']
                and a['asgi_invocation_hmac_sha256'] == attribution['asgi_invocation_hmac_sha256']]
            result.update(same_attempt_initial_assignment_count=len(matches),
                same_attempt_additional_assignments_observed=max(0, len(matches) - 1),
                request_source_references=attribution['stages'])
            result['selected_probe_one_initial_dispatch_observed'] = source['source_bound'] and len(matches) == 1
    if not result['selected_probe_one_initial_dispatch_observed']:
        result['missing'].append('SOURCE_BOUND_SINGLE_INITIAL_PROBE_UNVERIFIED')
    result['missing'].extend(['APP_SDK_GATEWAY_ENGINE_EFFECTIVE_RETRY_CONFIG_UNVERIFIED',
        'SAME_REQUEST_GATEWAY_ROUTE_UNVERIFIED', 'WHOLE_RETRY_SUBJECT_AND_TRIGGER_COVERAGE_UNVERIFIED'])
    return result


def contract(env, prepared, slot, prepared_path, normal_only=False):
    if type(normal_only) is not bool or normal_only and slot not in {'lif12', 'req12'}:
        raise ValueError('SGLANG_REQUEST_NORMAL_SCOPE_INVALID')
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or slot not in SLOTS
            or env.runtime.gpu_count < 1 or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_REQUEST_CONTROL_SCOPE_INVALID')
    identity = prepared['request_identity'][slot]
    settings, filename = session_paths(slot)
    settings_name = settings.rsplit('/', 1)[-1]
    cases = ('before',) if normal_only else (('before', 'disconnect', 'after') if slot == 'lif10'
        else ('before', 'repeat', 'disconnect', 'replacement', 'after'))

    def header(case, token):
        if case not in cases or type(token) is not str or re.fullmatch('[0-9a-f]{32}', token) is None:
            raise ValueError('SGLANG_REQUEST_CONTROL_CASE_INVALID')
        group = ('normal' if case in {'before', 'repeat'} else 'shared' if case in {'disconnect', 'replacement'} else 'after') if slot != 'lif10' else case
        return 'byul-' + slot + '-' + token + '-' + group

    def request(case, token, model, url):
        rid = header(case, token)
        close = case == 'disconnect'
        value = {'id': 'lif10-' + case, 'method': 'POST', 'mode': 'sse' if close else 'json',
            'url': url + '/v1/completions', 'headers': {'X-Request-Id': rid},
            'body': {'model': model, 'prompt': 'hello', 'max_tokens': 8 if close else 1, 'temperature': 0, 'stream': close}}
        if slot in {'lif12', 'req12'}:
            value['headers']['X-Byul-Request-Attempt'] = f'byul-{slot}-{token}-{case}'
        if close and slot == 'lif10':
            value['body'].update(max_tokens=LIF10_DISCONNECT_MAX_TOKENS, ignore_eos=True)
        if close:
            value['read_profile'] = {'profile': 'slow-reader-v1', 'chunk_bytes': 1, 'interval_ms': 1, 'close_after_reads': 1}
        return value

    def normal_shape(response, model):
        if (response['outcome'] != 200 or response.get('capture_complete') is not True or response.get('eof') is not True
                or response.get('utf8_valid') is not True or response.get('body_truncated') is True or type(response.get('body')) is not str):
            return False
        try:
            body = strict_json(response['body'].encode(), limit=128 * 1024)
        except ValueError:
            return False
        return (type(body) is dict and body.get('model') == model and type(body.get('choices')) is list
                and len(body['choices']) == 1 and type(body['choices'][0]) is dict and type(body['choices'][0].get('text')) is str)

    def fingerprints(case, token):
        request_id = header(case, token)
        path = Path(prepared_path).absolute().parent / filename
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('SGLANG_REQUEST_CONTROL_PRIVATE_KEY_UNVERIFIED')
        raw = read_key(path)
        session, key, digest = decode_key(raw)
        if (session != identity['session'] or digest != prepared['private_files'][filename]['sha256']
                or len(raw) != prepared['private_files'][filename]['bytes']):
            raise ValueError('SGLANG_REQUEST_CONTROL_PRIVATE_KEY_UNVERIFIED')
        values = {'external_request_hmac_sha256': fingerprint(key, 'asgi-header', request_id.encode())}
        if slot in {'lif12', 'req12'}:
            attempt = f'byul-{slot}-{token}-{case}'.encode()
            values['expected_attempt_hmac_sha256'] = fingerprint(key, 'asgi-attempt', attempt)
        return values

    source = (Path(__file__).with_name('assets') / 'sglang_request_identity_preflight_v1.py.txt').read_text(encoding='utf-8')
    settings_sha = identity['assets'][settings_name]['sha256']
    source = source.replace('__GUARD_SESSION__', repr(identity['session'])).replace('__GUARD_SETTINGS__', repr(settings_name)).replace(
        '__GUARD_SETTINGS_SHA256__', repr(settings_sha))

    def preflight(packet):
        if (type(packet) is not dict or set(packet) != {'schema', 'session', 'settings_sha256', 'uid', 'directory_identity',
                'observer_session_unsealed', 'private_directory_verified'}
                or packet['schema'] != 'guard-sglang-request-control-preflight/1' or packet['session'] != identity['session']
                or packet['settings_sha256'] != settings_sha or type(packet['uid']) is not int or packet['uid'] < 0
                or packet['observer_session_unsealed'] is not True or packet['private_directory_verified'] is not True
                or type(packet['directory_identity']) is not list or len(packet['directory_identity']) != 4
                or any(type(v) is not int or v < 0 for v in packet['directory_identity'])
                or packet['directory_identity'][2] != packet['uid'] or not stat.S_ISDIR(packet['directory_identity'][3])
                or stat.S_IMODE(packet['directory_identity'][3]) != 0o700):
            raise ValueError('SGLANG_REQUEST_CONTROL_PRIVATE_PREFLIGHT_UNVERIFIED')
        return {'private_directory_verified': True, 'observer_session_unsealed': True,
                'directory_identity': packet['directory_identity']}

    return {'http': {'cases': cases, 'request': request, 'normal_shape': normal_shape},
        'forbid_nonuse_observation': forbid_nonuse_observation if slot == 'lif12' and normal_only else None,
        'fingerprints': fingerprints, 'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight, 'collection': collection_contract(env, prepared, slot, 'seal'),
        'post_disconnect_observation_ms': LIF10_ABORT_OBSERVATION_MS if slot == 'lif10' else 0}
