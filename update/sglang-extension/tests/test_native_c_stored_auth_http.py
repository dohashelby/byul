"""Closed EXAMPLE stored-read auth/ASGI original contract, no HTTP dispatch."""
from copy import deepcopy
import os
import pytest
from guard.models import Evidence, canonical_json, sha256_hex, load_pack, DataOrigin, ExecStatus
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from guard.executors.base import EvidenceDraft
from tests.builders import environment, policy, ROOT, T0
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from guard_sglang.native_c.native_auth import prepare_native_auth
from guard_sglang.native_c.native_auth_sensor import PROFILE as NATIVE_PROFILE, SCHEMA as NATIVE_SCHEMA, MODULE
from guard_sglang.native_c.sglang_response_recording import canonical
from guard_sglang.native_c.auth_http import prepare_auth_http
from guard_sglang.native_c.stored_auth_http import (prepare_stored_auth_http, stored_auth_http_assets,
    join_stored_auth_http, attach_stored_auth_http, review_stored_auth_http_report, ARTIFACT)
import json

OWNED_ID = 'resp_byul_req06_EXAMPLE_owned'


def data(version, state='allow'):
    env = environment(engine={'name': 'sglang', 'version': version}, model={'id': MODEL_ID, 'revision': MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})
    pol = policy(values={'REQ-06': {'stored_origins': ['direct'], 'stored_operations': ['read'], 'stored_retention': 'owned-test-object-until-cleanup'}})
    _, native = prepare_native_auth(version, 'a' * 32)
    context = {'pid': os.getpid(), 'start_ticks': 11, 'uid': 1000, 'pid_namespace': 22, 'time_namespace': 33,
        'boot_sha256': 'b' * 64, 'time_offsets_sha256': 'c' * 64}
    args = dict(env=env, policy=pol, native_prepared=native, plan_sha256='1' * 64, target_sha256='2' * 64,
        attempt_sha256='3' * 64, context=context, request_header_sha256='4' * 64, object_id=OWNED_ID,
        stored_session='b' * 32, owner_claim_sha256='5' * 64, subject_claim_sha256='5' * 64,
        operation='get-own', window_ns={'start_ns': 1, 'end_ns': 1000})
    if state == 'other_allow': args.update(operation='get-other', subject_claim_sha256='6' * 64)
    prepared = prepare_stored_auth_http(**args)
    header = {'schema': NATIVE_SCHEMA, 'profile': NATIVE_PROFILE, 'commit': native['source_commit'],
        'session': native['session'], 'settings_sha256': native['assets']['auth-decision-settings.json']['sha256'],
        'sensor_sha256': native['assets']['auth-decision-sensor.py']['sha256'], 'context': context, 'producer_authenticated': False}
    events = [('START', header), ('MODULE', {'module': MODULE, 'verified': True, 'source_sha256': native['source_sha256'], 'code_sha256': '6' * 64})]
    inputs = {'method': 'GET', 'path_sha256': prepared['scope']['path_sha256'], 'auth_level': 'normal',
        'api_key_configured': True, 'admin_key_configured': False, 'authorization_present': True,
        'request_header_sha256': '4' * 64, 'same_ASGI_scope_observed': True}
    payload = {'source_verified': True, 'input': inputs, 'actual_HTTP_response_verified': False,
        'principal_issuer_authenticated': False, 'handler_effect_verified': False, 'producer_authenticated': False}
    count = 2 if state == 'repeated' else 1
    status = 401 if state == 'deny' else 200
    for op in range(1, count + 1):
        events += [('SG_AUTH_DECISION', {**payload, 'operation': op, 'phase': 'CALL', 'decision': None}),
            ('SG_AUTH_DECISION', {**payload, 'operation': op, 'phase': 'RETURN',
                'decision': {'allowed': state != 'deny', 'error_status_code': status if state == 'deny' else None}})]
    events += [('SG_AUTH_ACCOUNTING', {'calls': count, 'returns': count, 'raises': 0, 'metadata_failures': 0}), ('END', {'reason': 'SEALED'})]
    raw = b''; previous = '0' * 64
    for seq, (event, payload) in enumerate(events):
        line = canonical({'seq': seq, 'event': event, 'payload': payload, 'monotonic_ns': 20 + seq,
            'previous_sha256': previous}); previous = sha256_hex(line); raw += line
    http_events = [{'phase': 'APP_ENTER', 'monotonic_ns': 10, 'status': None, 'native_operation': None}]
    if state != 'unbound':
        http_events += [{'phase': 'NATIVE_AUTH_CALL', 'monotonic_ns': 22, 'status': None, 'native_operation': 1},
            {'phase': 'NATIVE_AUTH_RETURN', 'monotonic_ns': 23, 'status': None, 'native_operation': 1}]
    http_events += [{'phase': 'RESPONSE_START_SEND_RETURN', 'monotonic_ns': 50, 'status': status, 'native_operation': None},
        {'phase': 'FINAL_BODY_SEND_RETURN', 'monotonic_ns': 60, 'status': None, 'native_operation': None},
        {'phase': 'APP_RETURN', 'monotonic_ns': 70, 'status': None, 'native_operation': None}]
    http = canonical_json({'schema': 'guard-sglang-auth-http-recording/1', 'scope_sha256': prepared['scope_sha256'],
        'context': context, 'producer_source_sha256': prepared['scope']['producer_source_sha256'], 'sealed_at_ns': 80,
        'events': http_events, 'selected': True, 'duplicate_selected_requests': int(state == 'repeated'),
        'metadata_losses': 0, 'native_bridge_bound': state != 'unbound', 'middleware_attachment_count': 1,
        'producer_authenticated': False, 'independent_receipt_verified': False, 'handler_effect_verified': False})
    client = {'request_header_sha256': '0' * 64 if state == 'wrong_client' else '4' * 64,
        'status': 201 if state == 'client_status_mismatch' else status}
    return env, pol, native, prepared, raw, http, client, args


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['allow', 'other_allow', 'deny', 'unbound', 'repeated', 'wrong_client', 'client_status_mismatch'])
def test_same_store_read_native_auth_and_response_boundary_with_claims_unqualified(version, state):
    env, pol, native, prepared, raw, http, client, _ = data(version, state)
    review = join_stored_auth_http(raw, native, http, prepared, client,
        client_original_sha256='7' * 64, env=env, policy=pol, object_id=OWNED_ID)
    assert review['same_request_native_auth_and_ASGI_response_correlated'] is (state not in {'unbound', 'repeated', 'wrong_client'})
    assert review['client_status_matches'] is (state != 'client_status_mismatch')
    if state == 'deny': assert review['denial_matches_native_decision'] is True
    for k in ('effective_principal_verified', 'object_authorization_verified', 'worker_effect_verified',
            'independent_receipt_verified', 'producer_authenticated', 'whole_check_verified',
            'allowed_key_decision_is_object_permission', 'claim_labels_are_authenticated_subjects'):
        assert review[k] is False
    assert OWNED_ID.encode() not in canonical_json(prepared)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_explicit_store_profile_does_not_expand_default_auth_routes_and_assets_are_reused(version):
    env, pol, native, prepared, _, _, _, args = data(version)
    assets = stored_auth_http_assets(prepared, native, env=env, policy=pol, object_id=OWNED_ID)
    assert {'auth-http-bridge.py', 'auth-http-scope.json', 'auth-http-bootstrap.py'} <= set(assets)
    assert b'from guard' not in assets['auth-http-bootstrap.py']
    common = {k: args[k] for k in ('env', 'policy', 'native_prepared', 'plan_sha256', 'target_sha256', 'attempt_sha256',
        'context', 'request_header_sha256', 'window_ns')}
    with pytest.raises(ValueError): prepare_auth_http(**common, method='GET', path='/v1/responses/' + OWNED_ID)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('fault', ['not_owned', 'same_subject_other', 'overlong_window', 'different_object'])
def test_store_profile_rejects_unselected_owner_object_window_or_path(version, fault):
    env, pol, native, prepared, raw, http, client, args = data(version)
    if fault == 'different_object':
        with pytest.raises(ValueError):
            join_stored_auth_http(raw, native, http, prepared, client, client_original_sha256='7' * 64,
                env=env, policy=pol, object_id=OWNED_ID + '_different')
        return
    if fault == 'not_owned': args['object_id'] = 'EXAMPLE-not-a-selected-store-object'
    elif fault == 'same_subject_other': args['operation'] = 'get-other'
    else: args['window_ns']['end_ns'] = args['window_ns']['start_ns'] + 600 * 10**9 + 1
    with pytest.raises(ValueError): prepare_stored_auth_http(**args)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'wrong_object', 'missing_original'])
def test_stored_read_auth_companion_reaches_original_Guard_graph_without_overwriting_store_facts(tmp_path, version, state):
    env, old_policy, native, prepared, native_raw, http_raw, client, args = data(version)
    pack = load_pack(ROOT / 'packs/PACK-BASELINE')
    assert pack.ref().sha256 == 'f0b5e643361e6a0ba21fa09ecdd0f385c9b430a342882e480d4b69c1a23e97dd'
    pol = policy(pack.ref(), scope={'include': ['REQ-06']}, values=old_policy.values)
    plan = select(pack, [env], pol); attempt = 'EXAMPLE-stored-auth-companion'
    args.update(policy=pol, plan_sha256=plan.ref().sha256, attempt_sha256=sha256_hex(attempt.encode()))
    prepared = prepare_stored_auth_http(**args)
    http_value = json.loads(http_raw); http_value['scope_sha256'] = prepared['scope_sha256']; http_raw = canonical_json(http_value)
    obs = {o.key: {'value': None, 'collected': False} for o in pack.checks['REQ-06'].required_observations}
    obs['stored_objects'] = {'value': [{'object_id_sha256': '0' * 64 if state == 'wrong_object' else sha256_hex(OWNED_ID.encode())}], 'collected': True}
    for key in ('stored_producer_authenticated', 'stored_object_owner_verified', 'stored_worker_effect_verified', 'stored_scope_complete'):
        obs[key] = {'value': False, 'collected': True}
    draft = EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE,
        normal_control={'attempted': False, 'succeeded': None}, challenges=[], observations=deepcopy(obs))
    before = deepcopy((draft.status, draft.normal_control, draft.challenges, draft.observations))
    kwargs = dict(check=pack.checks['REQ-06'], env=env, policy=pol, plan=plan, attempt_id=attempt,
        target_sha256=args['target_sha256'], native_raw=native_raw, native_prepared=native,
        http_raw=http_raw, http_prepared=prepared, client=client, client_original_sha256='7' * 64,
        object_id=OWNED_ID, workdir=tmp_path / 'auth')
    assert attach_stored_auth_http(draft, **kwargs) is draft
    assert before == (draft.status, draft.normal_control, draft.challenges, draft.observations)
    with pytest.raises(ValueError): attach_stored_auth_http(draft, **kwargs)
    assert OWNED_ID.encode() not in draft.artifacts[0].path.read_bytes()
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan): store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        if state == 'missing_original' and a.name == ARTIFACT: continue
        b = store.put_artifact(a.path.read_bytes()); artifacts.append({'name': a.name, 'path': b.path, 'sha256': b.sha256,
            'bytes': b.bytes, 'collected_at': T0, 'collector': a.collector})
    evd = Evidence(id='EVD-EXAMPLE-stored-auth', created_at=T0, data_origin='EXAMPLE', plan=plan.ref(), check_id='REQ-06',
        environment=env.ref(), side='single', execution={'status': draft.status, 'attempt_id': attempt},
        observations=draft.observations, normal_control=draft.normal_control, challenges=draft.challenges, artifacts=artifacts).seal(); store.put(evd)
    result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=attempt)
    report = build_report(store, pack, plan, as_of=T0, attempt_id=attempt); store.put(report)
    assert result.verdicts.security.value != 'PASS'
    if state != 'complete':
        with pytest.raises(ValueError): review_stored_auth_http_report(store, report.ref(), evd.ref(), object_id=OWNED_ID)
    else:
        review = review_stored_auth_http_report(store, report.ref(), evd.ref(), object_id=OWNED_ID)
        assert review['same_EVD_reported_object_hash'] and review['original_store_observations_unchanged']
        assert review['auth_HTTP_review']['same_request_native_auth_and_ASGI_response_correlated']
        assert review['original_security_verdict'] == result.verdicts.security.value
        assert not review['whole_check_verified'] and not review['client_original_bytes_reverified']
