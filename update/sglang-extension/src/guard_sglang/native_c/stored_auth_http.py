"""Explicit owned-store GET auth/ASGI selection; default routes unchanged.

This composes the existing native auth and stdlib ASGI witness. Claim hashes
are input labels, never issued identities, object ACLs or worker completion.
"""
from copy import deepcopy
import base64
from pathlib import Path
import re
from guard.models import DataOrigin, canonical_json, sha256_hex
from guard.executors.base import DraftArtifact
from guard.runtime.bounded import strict_json
from .candidate_recording_files import _context
from .trial_scope import _scope
from .native_auth import prepare_native_auth, parse_native_auth
from .auth_http import read_auth_http, auth_http_assets
from . import auth_http_bridge
from .log_collection import prepare_log_outputs, publish_log_original
from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report

PROFILE = 'sglang-owned-stored-read-auth-http/1'
ARTIFACT = 'sglang-stored-read-auth-http-originals.json'


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def prepare_stored_auth_http(*, env, policy, native_prepared, plan_sha256, target_sha256,
        attempt_sha256, context, request_header_sha256, object_id, stored_session,
        owner_claim_sha256, subject_claim_sha256, operation, window_ns):
    _scope(env)
    _, native = prepare_native_auth(native_prepared.get('version'), native_prepared.get('session'))
    values = policy.values.get('REQ-06')
    if (native_prepared != native or native['version'] != env.engine.version or not policy.hash_ok() or type(values) is not dict
            or values.get('stored_origins') != ['direct'] or values.get('stored_operations') != ['read']
            or type(values.get('stored_retention')) is not str or not values['stored_retention']
            or not _context(context)
            or any(not _hash(v) for v in (plan_sha256, target_sha256, attempt_sha256,
                request_header_sha256, owner_claim_sha256, subject_claim_sha256))
            or type(object_id) is not str or re.fullmatch('resp_byul_req06_[A-Za-z0-9_-]{1,160}', object_id) is None
            or type(stored_session) is not str or re.fullmatch('[0-9a-f]{32}', stored_session) is None
            or stored_session == native['session']
            or operation not in ('get-own', 'get-other')
            or (owner_claim_sha256 == subject_claim_sha256) != (operation == 'get-own')
            or type(window_ns) is not dict or set(window_ns) != {'start_ns', 'end_ns'}
            or any(type(t) is not int or not 0 <= t < 2**63 for t in window_ns.values())
            or not 0 < window_ns['end_ns'] - window_ns['start_ns'] <= 600 * 10**9):
        raise ValueError('C_STORED_AUTH_HTTP_EXPLICIT_OWNED_READ_REQUIRED')
    scope = {'schema': PROFILE, 'check_id': 'REQ-06', 'version': env.engine.version,
        'environment_ref': env.ref().model_dump(mode='json'), 'policy_ref': policy.ref().model_dump(mode='json'),
        'native_session': native['session'], 'native_preparation_sha256': sha256_hex(canonical_json(native)),
        'stored_session': stored_session, 'owned_response_id_sha256': sha256_hex(object_id.encode()),
        'owner_claim_sha256': owner_claim_sha256, 'subject_claim_sha256': subject_claim_sha256, 'operation': operation,
        'plan_sha256': plan_sha256, 'target_sha256': target_sha256, 'attempt_sha256': attempt_sha256,
        'context': deepcopy(context), 'request_header_sha256': request_header_sha256,
        'method': 'GET', 'path_sha256': sha256_hex(('/v1/responses/' + object_id).encode()),
        'window_ns': deepcopy(window_ns), 'producer_source_sha256': sha256_hex(Path(auth_http_bridge.__file__).read_bytes())}
    return {'schema': 'guard-sglang-auth-http-preparation/1', 'scope': scope,
        'scope_sha256': sha256_hex(canonical_json(scope)), 'issues_credentials': False,
        'dispatch_performed': False, 'producer_authenticated': False,
        'integration': 'Explicit REQ06 owned read only; same existing stdlib AuthHTTPWitness/native bridge; no default route extension'}


def _revalidate(prepared, native_prepared, *, env, policy, object_id):
    if (type(prepared) is not dict or type(prepared.get('scope')) is not dict
            or prepared['scope'].get('schema') != PROFILE):
        raise ValueError('C_STORED_AUTH_HTTP_PREPARATION_REQUIRED')
    scope = prepared['scope']
    args = {key: scope.get(key) for key in ('plan_sha256', 'target_sha256', 'attempt_sha256', 'context',
        'request_header_sha256', 'stored_session', 'owner_claim_sha256', 'subject_claim_sha256', 'operation', 'window_ns')}
    expected = prepare_stored_auth_http(env=env, policy=policy, native_prepared=native_prepared,
        object_id=object_id, **args)
    if expected != prepared:
        raise ValueError('C_STORED_AUTH_HTTP_PREPARATION_CHANGED')
    return scope


def stored_auth_http_assets(prepared, native_prepared, *, env, policy, object_id):
    _revalidate(prepared, native_prepared, env=env, policy=policy, object_id=object_id)
    # Existing source-pinned bootstrap configures exactly one fresh native auth
    # observer and attaches its witness through the app's public middleware API.
    return auth_http_assets(prepared, native_prepared)


def join_stored_auth_http(native_raw, native_prepared, http_raw, http_prepared, client,
        *, client_original_sha256, env, policy, object_id):
    scope = _revalidate(http_prepared, native_prepared, env=env, policy=policy, object_id=object_id)
    if (type(client) is not dict or set(client) != {'request_header_sha256', 'status'}
            or not _hash(client['request_header_sha256']) or type(client['status']) is not int
            or not 100 <= client['status'] <= 599 or not _hash(client_original_sha256)):
        raise ValueError('C_STORED_AUTH_HTTP_CLIENT_ORIGINAL_REQUIRED')
    auth = parse_native_auth(native_raw, native_prepared)
    http = read_auth_http(http_raw, http_prepared)
    matches = [call for call in auth['decisions'] if call['input'] is not None
        and call['input']['same_ASGI_scope_observed']
        and call['input']['request_header_sha256'] == scope['request_header_sha256']
        and call['input']['method'] == 'GET' and call['input']['path_sha256'] == scope['path_sha256']]
    call = matches[0] if len(matches) == 1 else None
    correlated = bool(auth['context'] == http['context'] and auth['bounded_hook_accounting_consistent']
        and http['selected_response_boundary_complete'] and http['native_bridge_bound']
        and http['request_header_sha256'] == client['request_header_sha256'] and call
        and call['source_pair_verified'] and call['phase'] == 'RETURN' and call['decision'] is not None
        and [(e['phase'], e['native_operation']) for e in http['native_bindings']]
            == [('NATIVE_AUTH_CALL', call['operation']), ('NATIVE_AUTH_RETURN', call['operation'])]
        and http['started_ns'] <= call['started_ns'] <= call['finished_ns'] <= http['finished_ns'])
    decision = call['decision'] if correlated else None
    return {'schema': 'guard-sglang-stored-read-auth-http-join/1', 'version': env.engine.version,
        'scope_sha256': http_prepared['scope_sha256'], 'operation': scope['operation'],
        'owned_response_id_sha256': scope['owned_response_id_sha256'],
        'native_original_sha256': sha256_hex(native_raw), 'http_original_sha256': sha256_hex(http_raw),
        'client_original_sha256': client_original_sha256, 'matching_native_auth_decisions': len(matches),
        'same_request_native_auth_and_ASGI_response_correlated': correlated, 'native_decision': decision,
        'observed_status': http['observed_status'], 'client_status_matches': http['observed_status'] == client['status'],
        'denial_matches_native_decision': http['observed_status'] == decision['error_status_code'] if decision and not decision['allowed'] else None,
        'allowed_key_decision_is_object_permission': False, 'claim_labels_are_authenticated_subjects': False,
        'effective_principal_verified': False, 'object_authorization_verified': False, 'worker_effect_verified': False,
        'independent_receipt_verified': False, 'producer_authenticated': False, 'whole_check_verified': False}


def attach_stored_auth_http(draft, *, check, env, policy, plan, attempt_id, target_sha256,
        native_raw, native_prepared, http_raw, http_prepared, client, client_original_sha256, object_id, workdir):
    """Preserve existing store observations; append only closed auth metadata."""
    if (check.id != 'REQ-06' or check.executor != 'stored_responses' or not plan.hash_ok() or plan.inputs.policy != policy.ref()
            or env.ref() not in plan.inputs.environments or not plan.item(check.id).selected
            or plan.item(check.id).check_revision != check.revision or plan.item(check.id).executor != check.executor
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', attempt_id) is None
            or not _hash(target_sha256) or any(a.name == ARTIFACT for a in draft.artifacts)):
        raise ValueError('C_STORED_AUTH_HTTP_SELECTED_DRAFT_REQUIRED')
    scope = _revalidate(http_prepared, native_prepared, env=env, policy=policy, object_id=object_id)
    if (scope['plan_sha256'] != plan.ref().sha256 or scope['attempt_sha256'] != sha256_hex(attempt_id.encode())
            or scope['target_sha256'] != target_sha256):
        raise ValueError('C_STORED_AUTH_HTTP_DRAFT_SCOPE_CHANGED')
    review = join_stored_auth_http(native_raw, native_prepared, http_raw, http_prepared, client,
        client_original_sha256=client_original_sha256, env=env, policy=policy, object_id=object_id)
    packet = {'schema': 'guard-sglang-stored-read-auth-originals/1',
        'environment_ref': env.ref().model_dump(mode='json'), 'plan_ref': plan.ref().model_dump(mode='json'),
        'policy_ref': policy.ref().model_dump(mode='json'), 'attempt_id': attempt_id, 'target_sha256': target_sha256,
        'owned_response_id_sha256': scope['owned_response_id_sha256'], 'native_prepared': native_prepared,
        'http_prepared': http_prepared, 'native_b64': base64.b64encode(native_raw).decode('ascii'),
        'http_b64': base64.b64encode(http_raw).decode('ascii'), 'client_digest': client,
        'client_original_sha256': client_original_sha256, 'client_original_bytes_reverified': False, 'review': review}
    body = canonical_json(packet)
    if len(body) > 2 * 1024**2:
        raise ValueError('C_STORED_AUTH_HTTP_ORIGINAL_LIMIT')
    path = prepare_log_outputs(workdir, [ARTIFACT])[ARTIFACT]
    publish_log_original(path, body)
    draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=path, collector='sglang-stored-read-auth-http/1'))
    return draft


def review_stored_auth_http_report(store, report_ref, evidence_ref, *, object_id):
    report, plan, results = _report_graph(store, report_ref)
    evd = _reader_for_report(store, report, plan, evidence_ref)
    result = _result_for_report(report, results, evd)
    raw, artifact = _original(store, evd, ARTIFACT, 2 * 1024**2)
    packet = strict_json(raw, limit=2 * 1024**2)
    fields = {'schema', 'environment_ref', 'plan_ref', 'policy_ref', 'attempt_id', 'target_sha256',
        'owned_response_id_sha256', 'native_prepared', 'http_prepared', 'native_b64', 'http_b64',
        'client_digest', 'client_original_sha256', 'client_original_bytes_reverified', 'review'}
    if (evd.check_id != 'REQ-06' or type(packet) is not dict or set(packet) != fields
            or packet['schema'] != 'guard-sglang-stored-read-auth-originals/1'
            or packet['environment_ref'] != evd.environment.model_dump(mode='json')
            or packet['plan_ref'] != plan.ref().model_dump(mode='json')
            or packet['policy_ref'] != plan.inputs.policy.model_dump(mode='json')
            or packet['attempt_id'] != evd.execution.attempt_id or packet['client_original_bytes_reverified'] is not False):
        raise ValueError('C_STORED_AUTH_HTTP_REPORT_SCOPE_CHANGED')
    env = store.resolve(evd.environment); policy = store.resolve(plan.inputs.policy)
    scope = _revalidate(packet['http_prepared'], packet['native_prepared'], env=env, policy=policy, object_id=object_id)
    if (scope['plan_sha256'] != plan.ref().sha256 or scope['attempt_sha256'] != sha256_hex(evd.execution.attempt_id.encode())
            or scope['target_sha256'] != packet['target_sha256'] or scope['owned_response_id_sha256'] != packet['owned_response_id_sha256']):
        raise ValueError('C_STORED_AUTH_HTTP_REPORT_SCOPE_CHANGED')
    try:
        native = base64.b64decode(packet['native_b64'], validate=True)
        http = base64.b64decode(packet['http_b64'], validate=True)
    except (TypeError, ValueError):
        raise ValueError('C_STORED_AUTH_HTTP_REPORT_ORIGINAL_CHANGED') from None
    reviewed = join_stored_auth_http(native, packet['native_prepared'], http, packet['http_prepared'], packet['client_digest'],
        client_original_sha256=packet['client_original_sha256'], env=env, policy=policy, object_id=object_id)
    if reviewed != packet['review']:
        raise ValueError('C_STORED_AUTH_HTTP_REPORT_ORIGINAL_CHANGED')
    objects = evd.observations.get('stored_objects')
    matches = [obj for obj in objects.value if type(obj) is dict and obj.get('object_id_sha256') == packet['owned_response_id_sha256']] \
        if objects is not None and objects.collected and type(objects.value) is list else []
    if len(matches) != 1:
        raise ValueError('C_STORED_AUTH_HTTP_REPORTED_OBJECT_NOT_UNIQUE')
    return {'schema': 'guard-sglang-stored-read-auth-report-supplement/1',
        'source_report_ref': report.ref().model_dump(mode='json'), 'evidence_ref': evd.ref().model_dump(mode='json'),
        'original_result_ref': result.ref().model_dump(mode='json'), 'original_security_verdict': result.verdicts.security.value,
        'original_sha256': artifact.sha256, 'same_EVD_reported_object_hash': True, 'auth_HTTP_review': reviewed,
        'original_store_observations_unchanged': True, 'client_original_bytes_reverified': False,
        'official_report': False, 'whole_check_verified': False}


def recipe_files():
    from guard.adapters import vllm_lifecycle_sensor
    from . import native_auth, native_auth_sensor, auth_http, asset_sources, candidate_recording_files
    from . import sglang_response_recording, sglang_response_preparation, sglang_response_sensor
    from . import sglang_stored_responses, sglang_serving_sources
    from .log_collection import recipe_files as parent
    return parent() | {Path(__file__), *(Path(m.__file__) for m in (
        native_auth, native_auth_sensor, auth_http, auth_http_bridge, asset_sources, candidate_recording_files,
        vllm_lifecycle_sensor, sglang_response_recording, sglang_response_preparation, sglang_response_sensor,
        sglang_stored_responses, sglang_serving_sources)),
        Path(__file__).parent / 'assets/sglang_response_sources.json',
        Path(__file__).parent / 'assets/sglang_serving_sources.json'}
