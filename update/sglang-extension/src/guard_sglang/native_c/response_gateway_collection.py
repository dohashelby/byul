"""Selected REQ13 Gateway protected reader -> same original Guard graph.

Reuse the existing exact-target reader and close this observer only after the
unchanged request batch. No source/role/issuer/clock authority is invented.
"""
from pathlib import Path
import base64
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from guard.executors.base import DraftArtifact
from .response_gateway_probe import (ARTIFACT as AUTH,prepare_response_gateway_observer,
    attach_response_gateway_observer,review_response_gateway_report)
from .gateway_auth_collection import capture_gateway,project_gateway_packet
from .log_collection import prepare_log_outputs,publish_log_original

CAPTURE='sglang-response-gateway-protected-capture.json'
LIMIT=8*1024**2


def _selected_scope(prepared,*,selection,descriptor):
    if descriptor!=prepare_response_gateway_observer(**selection):
        raise ValueError('C_RESPONSE_GATEWAY_CAPTURE_SELECTION_CHANGED')
    if (type(prepared) is not dict or type(prepared.get('scope')) is not dict
            or any(prepared['scope'].get(k)!=v for k,v in descriptor['scope'].items() if k!='schema')):
        raise ValueError('C_RESPONSE_GATEWAY_CAPTURE_SCOPE_CHANGED')


def _selected_packet(packet,prepared,*,selection,descriptor):
    _selected_scope(prepared,selection=selection,descriptor=descriptor)
    summary,raws=project_gateway_packet(packet,prepared,env=selection['env'],policy=selection['policy'])
    if (len(raws)!=1 or not summary['all_current_process_contexts_verified']
            or not summary['all_source_recordings_complete']):
        raise ValueError('C_RESPONSE_GATEWAY_CURRENT_CLOSED_SOURCE_REQUIRED')
    raw=next(iter(raws.values()))
    return summary,raw


def attach_collected_response_gateway(draft,*,transport,descriptor,packet,gateway_prepared,
        expected_subjects,selection,workdir):
    """Validate all protected source metadata before publishing either artifact."""
    if any(a.name in {CAPTURE,AUTH} for a in draft.artifacts):
        raise ValueError('C_RESPONSE_GATEWAY_ALREADY_ATTACHED')
    _,raw=_selected_packet(packet,gateway_prepared,selection=selection,descriptor=descriptor)
    body=canonical_json(packet)
    if len(body)>LIMIT:raise ValueError('C_RESPONSE_GATEWAY_CAPTURE_LIMIT')
    # AUTH validates exact case/header/subject/scope inputs before its write.
    # The protected packet remains a separate source original for RPT replay.
    output=Path(workdir)/CAPTURE
    if output.exists() or output.is_symlink():raise ValueError('C_RESPONSE_GATEWAY_ALREADY_ATTACHED')
    attach_response_gateway_observer(draft,transport=transport,descriptor=descriptor,gateway_raw=raw,
        gateway_prepared=gateway_prepared,expected_subjects=expected_subjects,selection=selection,workdir=workdir)
    output=prepare_log_outputs(workdir,[CAPTURE])[CAPTURE]
    publish_log_original(output,body)
    draft.artifacts.append(DraftArtifact(name=CAPTURE,path=output,collector='sglang-response-gateway-protected-reader/1'))
    return draft


def collect_response_gateway_observer(draft,*,transport,descriptor,gateway_prepared,
        expected_subjects,selection,workdir):
    """Main selected-target call after batch; existing reader seals own session.

    The existing transport verifies its exact four-Pod binding around capture.
    Missing/changed/multiple/active source files fail; no request is repeated.
    """
    _selected_scope(gateway_prepared,selection=selection,descriptor=descriptor)
    if (type(expected_subjects) is not dict or set(expected_subjects)!=set(descriptor['gateway_cases'])
            or any(type(v) is not str or v not in {'general','admin'} for v in expected_subjects.values())):
        raise ValueError('C_RESPONSE_GATEWAY_CASE_INPUTS_REQUIRED')
    if any(a.name in {CAPTURE,AUTH} for a in draft.artifacts):
        raise ValueError('C_RESPONSE_GATEWAY_ALREADY_ATTACHED')
    packet,_,_=capture_gateway(transport,gateway_prepared,env=selection['env'],policy=selection['policy'])
    return attach_collected_response_gateway(draft,transport=transport,descriptor=descriptor,
        packet=packet,gateway_prepared=gateway_prepared,expected_subjects=expected_subjects,
        selection=selection,workdir=workdir)


def review_collected_response_gateway_report(store,report_ref,evidence_ref,*,route_target):
    from .field_originals import _original,_report_graph,_reader_for_report
    from .response_gateway_probe import LIMIT as AUTH_LIMIT
    original=review_response_gateway_report(store,report_ref,evidence_ref,route_target=route_target)
    report,plan,_=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    raw,artifact=_original(store,evd,CAPTURE,LIMIT)
    auth_raw,_=_original(store,evd,AUTH,AUTH_LIMIT);auth=strict_json(auth_raw,limit=AUTH_LIMIT)
    try:prepared_raw=base64.b64decode(auth['gateway_preparation_b64'],validate=True)
    except (ValueError,TypeError):raise ValueError('C_RESPONSE_GATEWAY_CAPTURE_PREPARATION_CHANGED') from None
    prepared=strict_json(prepared_raw,limit=256*1024)
    summary,raws=project_gateway_packet(strict_json(raw,limit=LIMIT),prepared,
        env=store.resolve(evd.environment),policy=store.resolve(plan.inputs.policy))
    if (len(raws)!=1 or not summary['all_current_process_contexts_verified']
            or not summary['all_source_recordings_complete']
            or sha256_hex(next(iter(raws.values())))!=original['gateway_join']['gateway_original_sha256']):
        raise ValueError('C_RESPONSE_GATEWAY_REPORT_CAPTURE_CHANGED')
    return {**original,'schema':'guard-sglang-collected-response-gateway-report/1',
        'protected_capture_artifact_sha256':artifact.sha256,'protected_source_review':summary,
        'same_original_Gateway_bytes_verified':True,'producer_authenticated':False,
        'independent_clock_calibrated':False,'whole_check_verified':False}


def recipe_files():
    from .response_gateway_probe import recipe_files as observer_files
    return observer_files()|{Path(__file__)}
