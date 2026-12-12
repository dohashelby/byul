"""Opt-in original REQ13 Gateway probe metadata, never an identity issuer.

The existing transport validates the same target and executes the same cases.
Only its selected instance uses the existing source-pinned header observer.
Original HTTP bodies/results remain original; no Runtime/common edit or retry.
"""
from copy import deepcopy
from pathlib import Path
import base64,json
from guard.models import DataOrigin,canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .response_preparation import response_case_inputs
from .role_probe import observed_transport,read_probe_receipt,expected_input_matches
from .gateway_auth import read_gateway_auth
from .response_gateway_headers import FIRST_NORMAL_SCOPES

_ROUTE_FIELDS=frozenset({'kubernetes_routes','gateway','origins','direct_targets'})


def prepare_response_gateway_observer(*,check,env,policy,plan,target,route_target,
        attempt_id,endpoint,protocol_raw,observe_closing_socket=False,full_request_scope=False):
    if (plan.inputs.pack!=policy.pack or type(observe_closing_socket) is not bool
            or type(full_request_scope) is not bool or full_request_scope and not observe_closing_socket):
        raise ValueError('C_RESPONSE_GATEWAY_EXAMPLE_SELECTION_REQUIRED')
    response=response_case_inputs(check=check,env=env,policy=policy,plan=plan,target=target,
        attempt_id=attempt_id,endpoint=endpoint,protocol_raw=protocol_raw)
    if (type(route_target) is not dict or not any(c['target']=='gateway' for c in response['cases'])
            or {k:v for k,v in route_target.items() if k not in _ROUTE_FIELDS}
               !={k:v for k,v in target.items() if k!='origins'}):
        raise ValueError('C_RESPONSE_GATEWAY_SELECTED_ROUTE_REQUIRED')
    if observe_closing_socket and (env.engine.version not in FIRST_NORMAL_SCOPES or endpoint != '/v1/chat/completions'
            or not full_request_scope and any(c['target'] != 'gateway' for c in response['cases'])):
        raise ValueError('C_RESPONSE_GATEWAY_FIRST_NORMAL_SCOPE_REQUIRED')
    scope={'schema':'guard-sglang-role-probe-scope/1','engine_version':env.engine.version,
        'environment_sha256':env.content_sha256,'policy_sha256':policy.content_sha256,
        'plan_sha256':plan.content_sha256,'target_sha256':sha256_hex(canonical_json(route_target)),
        'attempt_sha256':sha256_hex(attempt_id.encode())}
    return {'schema':'guard-sglang-response-gateway-observer/1','scope':scope,
        **({'observe_closing_socket':True} if observe_closing_socket else {}),
        **({'request_scope':FIRST_NORMAL_SCOPES[env.engine.version]} if observe_closing_socket and not full_request_scope else {}),
        'scope_sha256':sha256_hex(canonical_json(scope)),
        'response_preparation_sha256':sha256_hex(canonical_json(response)),
        'response_target_sha256':response['target_sha256'],'endpoint':endpoint,
        'gateway_cases':[c['case'] for c in response['cases'] if c['target']=='gateway'],
        'client_header_observer_required':True,
        'request_count_or_body_changed':observe_closing_socket and not full_request_scope,'actual_actor_authority_verified':False,
        'whole_check_verified':False}


def create_response_gateway_transport(*,selection,runner=None,duration=120,binary='kubectl'):
    """Explicit selected factory for Main's SGLang-only Gateway transport hook.

    Both source and source_sha256 are set by the existing observed_transport.
    Never replace argv inside a runner while retaining an old transport pin.
    Constructor/preparation performs no query, request or credential access.
    """
    descriptor=prepare_response_gateway_observer(**selection)
    transport=observed_transport(selection['route_target'],selection['env'],scope=descriptor['scope'],
        runner=runner,duration=duration,binary=binary,require_monitor=True,
        observe_closing_socket=descriptor.get('observe_closing_socket',False))
    return transport,descriptor


def review_response_gateway_join(recordings,gateway_raw,gateway_prepared,*,descriptor,
        expected_subjects,selection,transport_metadata_losses=0):
    """Same response-header key -> native gate return, including safe HTTP400.

    A native library gate without an actual Handler/socket remains unqualified.
    Case labels/UIDs/timestamps are never substituted for an observed key.
    """
    expected=prepare_response_gateway_observer(**selection)
    if descriptor!=expected:raise ValueError('C_RESPONSE_GATEWAY_PREPARATION_CHANGED')
    cases=descriptor['gateway_cases'];scope=descriptor['scope']
    if (type(recordings) is not list or len(recordings)>64 or type(expected_subjects) is not dict
            or type(transport_metadata_losses) is not int or not 0<=transport_metadata_losses<2**31
            or set(expected_subjects)!=set(cases)
            or any(type(x) is not str or x not in {'general','admin'} for x in expected_subjects.values())):
        raise ValueError('C_RESPONSE_GATEWAY_CASE_INPUTS_REQUIRED')
    if (type(gateway_prepared) is not dict or type(gateway_prepared.get('scope')) is not dict
            or any(gateway_prepared['scope'].get(k)!=v for k,v in scope.items() if k!='schema')):
        raise ValueError('C_RESPONSE_GATEWAY_AUTH_SCOPE_CHANGED')
    gate=read_gateway_auth(gateway_raw,gateway_prepared,env=selection['env'],policy=selection['policy'])
    logical={sha256_hex(c.encode()):c for c in cases};seen=set();ids=set();bindings=[];unmatched=[]
    for recording in recordings:
        parsed=read_probe_receipt(recording,scope);receipt=parsed['receipt']
        if receipt is None:
            unmatched.append({'case':None,'reason':'CLIENT_RECEIPT_ABSENT'});continue
        case=logical.get(receipt['logical_id_sha256'])
        if case is None or case in seen:raise ValueError('C_RESPONSE_GATEWAY_CASE_NOT_UNIQUE')
        seen.add(case);header=receipt['header']
        if (not parsed['source_receipt_closed'] or header is None
                or header['request_id_origin']!='RESPONSE_HEADER'):
            unmatched.append({'case':case,'reason':'RETURNED_HEADER_KEY_UNAVAILABLE'});continue
        key=header['response_header_sha256']
        if key in ids:raise ValueError('C_RESPONSE_GATEWAY_REQUEST_KEY_REUSED')
        ids.add(key)
        matches=[d for d in gate['decisions'] if d['request_sha256']==key
            and d['route']=='POST '+descriptor['endpoint']]
        if len(matches)!=1:
            unmatched.append({'case':case,'reason':'GATE_RETURN_ABSENT_OR_AMBIGUOUS'});continue
        decision=matches[0]
        separate=any(receipt['context'][k]!=gate['context'][k]
            for k in ('pid','start_ticks','pid_namespace','boot_sha256'))
        endpoint=bool(decision['request_connection_observed'] and header['peer_endpoint_sha256'] is not None
            and header['peer_endpoint_sha256']==decision['local_endpoint_sha256'])
        refusal=decision['gate_outcome']=='REJECTED'
        if refusal and (header['status']!=decision['gate_status'] or header['status'] not in (401,403)):
            unmatched.append({'case':case,'reason':'AUTHORIZATION_REFUSAL_STATUS_CHANGED'});continue
        bindings.append({'case':case,'request_sha256':key,'client_status':header['status'],
            'source_gate_decision':deepcopy(decision),'expected_subject':expected_subjects[case],
            'approved_subject_input_matches':expected_input_matches(expected_subjects[case],decision),
            'gate_was_authorization_refusal':refusal,'distinct_process_context':separate,
            'same_actual_socket_endpoint':endpoint,
            'source_pair_context_correlated':bool(gate['bounded_accounting_consistent'] and separate and endpoint)})
    missing=sorted(set(cases)-seen)
    return {'schema':'guard-sglang-response-gateway-auth-join/1',
        'scope_sha256':descriptor['scope_sha256'],'gateway_original_sha256':sha256_hex(gateway_raw),
        'bindings':bindings,'unmatched':unmatched,'missing_cases':missing,
        'transport_metadata_losses':transport_metadata_losses,
        'all_selected_cases_have_gate_returns':bool(not transport_metadata_losses and bindings and not unmatched and not missing and len(bindings)==len(cases)),
        'all_source_pair_contexts_correlated':bool(not transport_metadata_losses and bindings and not unmatched and not missing
            and len(bindings)==len(cases) and all(b['source_pair_context_correlated'] for b in bindings)),
        'all_expected_subject_inputs_matched':bool(not transport_metadata_losses and bindings and not unmatched and not missing
            and len(bindings)==len(cases) and all(b['approved_subject_input_matches'] for b in bindings)),
        'safe_error_HTTP_status_is_authorization_decision':False,
        'actual_organizational_issuer_verified':False,'producer_authenticated':False,
        'independent_clock_calibrated':False,'whole_check_verified':False}


ARTIFACT='sglang-response-gateway-auth-originals.json'
LIMIT=4*1024**2


def attach_response_gateway_observer(draft,*,transport,descriptor,gateway_raw,gateway_prepared,
        expected_subjects,selection,workdir):
    from guard.executors.base import DraftArtifact
    from .role_probe import CapturingBase,build_program,PROBE_SHA256
    from .log_collection import prepare_log_outputs,publish_log_original
    if any(a.name==ARTIFACT for a in draft.artifacts):raise ValueError('C_RESPONSE_GATEWAY_ALREADY_ATTACHED')
    if (not isinstance(transport.base,CapturingBase) or transport.base.scope!=descriptor['scope']
            or transport.source!=build_program(descriptor['scope'],require_monitor=True,
                observe_closing_socket=descriptor.get('observe_closing_socket',False))
            or transport.source_sha256!=sha256_hex(transport.source.encode())):
        raise ValueError('C_RESPONSE_GATEWAY_ACTUAL_PROGRAM_CHANGED')
    recordings=[r['recording'] for r in transport.base.receipts]
    joined=review_response_gateway_join(recordings,gateway_raw,gateway_prepared,descriptor=descriptor,
        expected_subjects=expected_subjects,selection=selection,transport_metadata_losses=transport.base.losses)
    # The reviewed bootstrap builder embeds the runtime-source mapping in its
    # original insertion order. Keep that preparation serialization intact:
    # canonicalizing the outer evidence envelope must not rewrite source bytes.
    preparation_raw=json.dumps(gateway_prepared,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    packet={'schema':'guard-sglang-response-gateway-originals/1','descriptor':descriptor,
        'client_recordings':recordings,'gateway_original_b64':base64.b64encode(gateway_raw).decode(),
        'gateway_preparation_b64':base64.b64encode(preparation_raw).decode(),
        'gateway_preparation_bytes_sha256':sha256_hex(preparation_raw),'expected_subjects':expected_subjects,
        'transport_metadata_losses':transport.base.losses,'transport_program_sha256':transport.source_sha256,
        'embedded_original_probe_sha256':PROBE_SHA256,'join':joined}
    raw=canonical_json(packet)
    if len(raw)>LIMIT:raise ValueError('C_RESPONSE_GATEWAY_ORIGINAL_LIMIT')
    path=prepare_log_outputs(workdir,[ARTIFACT])[ARTIFACT];publish_log_original(path,raw)
    draft.artifacts.append(DraftArtifact(name=ARTIFACT,path=path,collector='sglang-response-gateway-originals/1'))
    return draft


def review_response_gateway_report(store,report_ref,evidence_ref,*,route_target):
    from guard.store.packs import get_pack
    from .field_originals import _original,_report_graph,_reader_for_report
    from .response_report import review_response_report
    from .role_probe import build_program,PROBE_SHA256
    original=review_response_report(store,report_ref,evidence_ref)
    report,plan,_=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    raw,artifact=_original(store,evd,ARTIFACT,LIMIT);packet=strict_json(raw,limit=LIMIT)
    if (type(packet) is not dict or set(packet)!={'schema','descriptor','client_recordings','gateway_original_b64',
            'gateway_preparation_b64','gateway_preparation_bytes_sha256','expected_subjects','transport_metadata_losses','transport_program_sha256',
            'embedded_original_probe_sha256','join'} or packet['schema']!='guard-sglang-response-gateway-originals/1'
            or packet['embedded_original_probe_sha256']!=PROBE_SHA256):
        raise ValueError('C_RESPONSE_GATEWAY_REPORT_ORIGINAL_CHANGED')
    base_raw,_=_original(store,evd,'sglang-response-target.json',256*1024)
    protocol,_=_original(store,evd,'sglang-response-protocol-source.py',256*1024)
    prepared_raw,_=_original(store,evd,'sglang-response-case-inputs.json',256*1024)
    case=strict_json(prepared_raw,limit=256*1024)
    selection={'check':get_pack(store,plan.inputs.pack).checks['REQ-13'],'env':store.resolve(evd.environment),
        'policy':store.resolve(plan.inputs.policy),'plan':plan,'target':strict_json(base_raw,limit=256*1024),
        'route_target':route_target,'attempt_id':evd.execution.attempt_id,'endpoint':case['endpoint'],'protocol_raw':protocol}
    if 'observe_closing_socket' in packet['descriptor']:
        selection['observe_closing_socket']=packet['descriptor']['observe_closing_socket']
        if selection['observe_closing_socket'] is True and 'request_scope' not in packet['descriptor']:
            selection['full_request_scope']=True
    try:
        gateway_raw=base64.b64decode(packet['gateway_original_b64'],validate=True)
        preparation_raw=base64.b64decode(packet['gateway_preparation_b64'],validate=True)
    except (ValueError,TypeError):raise ValueError('C_RESPONSE_GATEWAY_REPORT_ORIGINAL_CHANGED') from None
    if sha256_hex(preparation_raw)!=packet['gateway_preparation_bytes_sha256']:
        raise ValueError('C_RESPONSE_GATEWAY_REPORT_ORIGINAL_CHANGED')
    prepared=strict_json(preparation_raw,limit=256*1024)
    joined=review_response_gateway_join(packet['client_recordings'],gateway_raw,prepared,
        descriptor=packet['descriptor'],expected_subjects=packet['expected_subjects'],selection=selection,
        transport_metadata_losses=packet['transport_metadata_losses'])
    program=build_program(packet['descriptor']['scope'],require_monitor=True,
        observe_closing_socket=packet['descriptor'].get('observe_closing_socket',False))
    if joined!=packet['join'] or packet['transport_program_sha256']!=sha256_hex(program.encode()):
        raise ValueError('C_RESPONSE_GATEWAY_REPORT_ORIGINAL_CHANGED')
    return {**original,'schema':'guard-sglang-response-gateway-report-supplement/1',
        'gateway_auth_artifact_sha256':artifact.sha256,'gateway_join':joined,
        'original_objects_and_verdicts_unchanged':True,'official_report':False,
        'actual_actor_authority_verified':False,'whole_check_verified':False}


def recipe_files():
    from .role_probe_execution import observed_role_route_recipe_files
    from .response_report import recipe_files as response_files
    return observed_role_route_recipe_files()|response_files()|{Path(__file__)}
