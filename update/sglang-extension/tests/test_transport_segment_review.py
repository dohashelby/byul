"""PLT-08 per-segment transport review joins saved actual originals without a new probe."""
import json
from pathlib import Path

import pytest

from guard.models import DataOrigin, Evidence, ExecStatus, canonical_json, sha256_hex
from guard_sglang import transport_segment_review as review
from tests.builders import T0, dummy_ref, environment, policy


def _write(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json(document))
    return {'path': str(path), 'sha256': sha256_hex(path.read_bytes())}


def _segment(name, *, required=True, transport='tls', termination='destination', reencrypt=None,
             peer='server_certificate', integrity='tls_record', ipc=None,
             source_module='example.gateway.config', source_sha256='b' * 64):
    if reencrypt is None and transport == 'tls':
        reencrypt = False
    return {'name': name, 'required': required, 'source_role': 'deployed_caller',
            'destination_role': 'gateway' if name != 'engine_tp' else 'rank',
            'transport': transport, 'tls_termination': termination,
            'reencryption_to_engine': reencrypt, 'peer_authentication': peer,
            'integrity': integrity, 'ipc_isolation': ipc,
            'source_module': source_module, 'source_sha256': source_sha256,
            'observed_at': '2026-12-12T00:00:00Z', 'same_attempt': True,
            'data_origin': 'DECLARED', 'producer_authenticated': False}


def _policy_row(segment):
    return {key: segment[key] for key in review._CANDIDATE_KEYS}


def _result(applicable=True, succeeded=True):
    return {'attempted': applicable, 'succeeded': succeeded if applicable else None,
            'applicable': applicable, 'source_module': 'example.normal.control',
            'source_sha256': 'c' * 64, 'observed_at': '2026-12-12T00:00:00Z',
            'same_attempt': True, 'data_origin': 'DECLARED', 'producer_authenticated': False}


TRIAL = {'profile': 'passive-owned-api-hop-v1', 'source_evidence': {}, 'source_artifact_sha256': '1' * 64,
         'target_sha256': 'a' * 64, 'original_source_data_origin': 'DECLARED',
         'transport': 'plain_http', 'source_role': 'selected_owned_kubernetes_probe',
         'destination_role': 'selected_owned_kubernetes_engine_pod', 'method': 'POST',
         'route': '/v1/completions', 'outcome': 200, 'capture_complete': True,
         'owner_binding_verified_before_after': True, 'started_at': '2026-12-12T00:00:00+00:00',
         'finished_at': '2026-12-12T00:00:01+00:00', 'global_plaintext_forbidden': True,
         'hop_policy_adjudicated': True, 'deployed_caller_path_verified': False}


def world(tmp_path, *, approved=True, segments=None, normal=None, target='a' * 64,
          plaintext_forbidden=False, violations=()):
    env = environment(id='ENV-CAND', origin=DataOrigin.EXAMPLE,
                      engine={'name': 'sglang', 'version': '0.5.23'},
                      runtime={'tp_groups': 2, 'tp_size': 2})
    policy_obj = policy(values={'PLT-08': {'plaintext_forbidden': plaintext_forbidden}})
    plan_ref = dummy_ref('PLAN', 'PLAN-PLT08')
    trial = {**TRIAL, 'global_plaintext_forbidden': plaintext_forbidden}
    evidence_obj = Evidence(
        id='EVD-PLT08', created_at=T0, data_origin=DataOrigin.EXAMPLE, plan=plan_ref,
        check_id='PLT-08', side='candidate', environment=env.ref(),
        execution={'status': ExecStatus.COMPLETED, 'attempt_id': 'ATTEMPT-PLT08'},
        normal_control={'attempted': True, 'succeeded': True, 'detail': ''},
        challenges=[{'step': 'api', 'attempted': True}],
        observations={'api_transport_trials': {'value': [trial], 'collected': True},
                      'forbidden_plaintext_successes': {'value': list(violations), 'collected': True},
                      'api_transport_scope_complete': {'value': False, 'collected': True}},
    ).seal()
    expected = {'plan': plan_ref.model_dump(mode='json'), 'policy': policy_obj.ref().model_dump(mode='json'),
                'environment': env.ref().model_dump(mode='json'), 'side': 'candidate',
                'attempt_id': 'ATTEMPT-PLT08'}
    rows = segments or [
        _segment('caller_gateway'), _segment('gateway_engine', reencrypt=True),
        _segment('engine_ipc', transport='unix_socket', termination=None, peer='os_uid',
                 integrity='os_ipc', ipc='uid_namespace', source_module='example.engine.ipc'),
        _segment('engine_tp', transport='internal_tcp', termination=None, peer=None,
                 integrity='os_ipc', ipc='network_namespace', source_module='example.engine.tp')]
    topology = {'schema': review.TOPOLOGY_SCHEMA, 'environment_ref': expected['environment'],
                'attempt_id': expected['attempt_id'], 'side': 'candidate', 'target_sha256': target,
                'segments': rows, 'data_origin': 'DECLARED', 'producer_authenticated': False}
    approved_doc = None if not approved else {
        'schema': review.POLICY_SCHEMA, 'environment_ref': expected['environment'],
        'attempt_id': expected['attempt_id'], 'side': 'candidate', 'approved_by': 'EXAMPLE-owner',
        'approved_at': '2026-12-12T00:00:00Z', 'data_origin': 'DECLARED',
        'segments': {row['name']: _policy_row(row) for row in rows},
        'producer_authenticated': False}
    normal = normal or {'api': _result(), 'streaming': _result(), 'tp': _result()}
    results = {'schema': review.NORMAL_SCHEMA, 'environment_ref': expected['environment'],
               'attempt_id': expected['attempt_id'], 'side': 'candidate', 'results': normal,
               'data_origin': 'DECLARED', 'producer_authenticated': False}
    originals = {'api_transport_evidence': evidence_obj.ref().model_dump(mode='json'),
                 'topology': _write(tmp_path / 'topology.json', topology),
                 'approved_policy': None if approved_doc is None else
                 _write(tmp_path / 'approved.json', approved_doc),
                 'normal_results': _write(tmp_path / 'normal.json', results)}
    inputs = {'scope': {**expected, 'version': '0.5.23'}, 'originals': originals}
    return env, policy_obj.values['PLT-08'], evidence_obj, expected, inputs


def test_complete_join_needs_every_segment_policy_and_normal_result(tmp_path):
    env, values, evidence_obj, expected, inputs = world(tmp_path)
    result = review.review_transport_segments(environment=env, policy_values=values, evidence=evidence_obj,
                                              expected=expected, inputs=inputs)
    assert result['api_transport_scope_complete'] is True and result['missing'] == []
    assert result['forbidden_plaintext_successes'] == []
    assert [row['name'] for row in result['segments']] == [
        'caller_gateway', 'gateway_engine', 'engine_ipc', 'engine_tp']
    assert all(row['policy_compliant'] is True for row in result['segments'])
    assert len(result['api_transport_trials']) == 5 and result['existing_hop_trial_count'] == 1
    assert result['whole_scope_complete'] is False and result['rows_promoted'] == 0
    assert result['new_live_execution'] is False


def test_missing_approved_policy_keeps_the_scope_incomplete(tmp_path):
    env, values, evidence_obj, expected, inputs = world(tmp_path, approved=False)
    result = review.review_transport_segments(environment=env, policy_values=values, evidence=evidence_obj,
                                              expected=expected, inputs=inputs)
    assert result['api_transport_scope_complete'] is False
    assert 'approved_per_segment_transport_policy' in result['missing']
    assert {'approved_policy_for_caller_gateway', 'approved_policy_for_gateway_engine'} <= set(result['missing'])
    assert all(row['policy_compliant'] is None for row in result['segments'])


def test_forbidden_plaintext_normal_success_is_a_confirmed_segment_violation(tmp_path):
    rows = [_segment('caller_gateway', transport='plain_http', termination=None, peer=None,
                     integrity='none'), _segment('gateway_engine', reencrypt=True)]
    env, values, evidence_obj, expected, inputs = world(
        tmp_path, segments=rows, plaintext_forbidden=True,
        violations=('owned_kubernetes_direct_api_plaintext',))
    result = review.review_transport_segments(environment=env, policy_values=values, evidence=evidence_obj,
                                              expected=expected, inputs=inputs)
    assert 'caller_gateway_plaintext_normal_success' in result['forbidden_plaintext_successes']
    assert 'owned_kubernetes_direct_api_plaintext' in result['forbidden_plaintext_successes']
    assert result['api_transport_scope_complete'] is False
    assert result['segments'][0]['confidentiality'] == 'plaintext'

    env, values, evidence_obj, expected, inputs = world(
        tmp_path / 'inconsistent', segments=rows, plaintext_forbidden=True)
    with pytest.raises(ValueError, match='VIOLATION_MISMATCH'):
        review.review_transport_segments(environment=env, policy_values=values, evidence=evidence_obj,
                                         expected=expected, inputs=inputs)


def test_observed_protection_mismatch_or_unknown_levels_stay_missing(tmp_path):
    rows = [_segment('caller_gateway'), _segment('gateway_engine', reencrypt=True),
            _segment('engine_ipc', transport='internal_tcp', termination=None, peer=None,
                     integrity='none', ipc='none', source_module='example.engine.ipc')]
    env, values, evidence_obj, expected, inputs = world(tmp_path, segments=rows)
    policy_doc = json.loads(Path(inputs['originals']['approved_policy']['path']).read_bytes())
    policy_doc['segments']['caller_gateway']['peer_authentication'] = 'mutual_tls'
    inputs['originals']['approved_policy'] = _write(Path(inputs['originals']['approved_policy']['path']), policy_doc)
    result = review.review_transport_segments(environment=env, policy_values=values, evidence=evidence_obj,
                                              expected=expected, inputs=inputs)
    assert result['segments'][0]['policy_compliant'] is False
    assert 'observed_caller_gateway_does_not_match_approved_policy' in result['missing']
    assert result['segments'][2]['confidentiality'] == 'unknown'
    assert 'confidentiality_engine_ipc_unverified' in result['missing']
    assert result['api_transport_scope_complete'] is False


def test_synthetic_or_foreign_originals_are_refused(tmp_path):
    env, values, evidence_obj, expected, inputs = world(tmp_path)
    document = json.loads(Path(inputs['originals']['topology']['path']).read_bytes())
    document['segments'][0]['producer_authenticated'] = True
    inputs['originals']['topology'] = _write(Path(inputs['originals']['topology']['path']), document)
    with pytest.raises(ValueError, match='TOPOLOGY_SOURCE_INVALID'):
        review.review_transport_segments(environment=env, policy_values=values, evidence=evidence_obj,
                                         expected=expected, inputs=inputs)

    env, values, evidence_obj, expected, inputs = world(tmp_path / 'second', target='f' * 64)
    with pytest.raises(ValueError, match='TOPOLOGY_TARGET_MISMATCH'):
        review.review_transport_segments(environment=env, policy_values=values, evidence=evidence_obj,
                                         expected=expected, inputs=inputs)

    env, values, evidence_obj, expected, inputs = world(tmp_path / 'third')
    inputs['scope']['attempt_id'] = 'OTHER-ATTEMPT'
    with pytest.raises(ValueError, match='TRANSPORT_INPUT_INVALID'):
        review.review_transport_segments(environment=env, policy_values=values, evidence=evidence_obj,
                                         expected=expected, inputs=inputs)


def test_field_input_names_are_recorded_without_promoting_the_check():
    assert review.INPUTS == (
        'actual_topology_and_each_hop_peer', 'tls_termination_and_reencryption_originals',
        'ipc_tp_protection_and_normal_api_streaming_tp_results')


def test_review_normal_results_feed_the_existing_private_functional_axis(tmp_path):
    from guard_sglang.native_c.sglang_audit_auth_platform_rules import transport_normal_projection

    env, values, evidence_obj, expected, inputs = world(tmp_path)
    result = review.review_transport_segments(environment=env, policy_values=values, evidence=evidence_obj,
                                              expected=expected, inputs=inputs)
    projection = transport_normal_projection(result)
    assert projection['functional_probes_planned'] == {'value': ['api', 'streaming', 'tp'], 'collected': True}
    assert projection['functional_probe_results'] == {
        'value': {'api': 'pass', 'streaming': 'pass', 'tp': 'pass'}, 'collected': True}
    with pytest.raises(ValueError, match='TRANSPORT_REVIEW_INVALID'):
        transport_normal_projection({'schema': 'EXAMPLE'})


def test_saved_review_binds_the_plan_policy_environment_and_existing_evidence(tmp_path):
    from guard.core.select import select
    from guard.models import Mode, load_pack
    from guard.store import Store
    from guard.store.packs import put_pack
    from guard_sglang.catalog import RELEASES

    pack = load_pack(Path(__file__).resolve().parents[2] / 'packs/PACK-BASELINE')
    policy_obj = policy(pack.ref(), scope={'include': ['PLT-08']},
                        values={'PLT-08': {'plaintext_forbidden': False}})
    envs = [environment(id=f'ENV-{name.upper()}', engine={'name': 'sglang', 'version': version})
            for name, version in RELEASES.items()]
    plan = select(pack, envs, policy_obj, mode=Mode.update)
    candidate = envs[1]
    evidence_obj = Evidence(
        id='EVD-PLT08-SAVED', created_at=T0, data_origin=DataOrigin.EXAMPLE, plan=plan.ref(),
        check_id='PLT-08', side='candidate', environment=candidate.ref(),
        execution={'status': ExecStatus.COMPLETED, 'attempt_id': 'ATTEMPT-PLT08'},
        normal_control={'attempted': True, 'succeeded': True, 'detail': ''},
        challenges=[{'step': 'api', 'attempted': True}],
        observations={'api_transport_trials': {'value': [{**TRIAL, 'global_plaintext_forbidden': False}],
                                                'collected': True},
                      'forbidden_plaintext_successes': {'value': [], 'collected': True},
                      'api_transport_scope_complete': {'value': False, 'collected': True}},
    ).seal()
    store = Store(tmp_path / 'store')
    put_pack(store, pack.path)
    store.put_many([policy_obj, *envs, plan, evidence_obj])
    expected = {'plan': plan.ref().model_dump(mode='json'), 'policy': policy_obj.ref().model_dump(mode='json'),
                'environment': candidate.ref().model_dump(mode='json'), 'side': 'candidate',
                'attempt_id': 'ATTEMPT-PLT08'}
    rows = [_segment('caller_gateway'), _segment('gateway_engine', reencrypt=True)]
    topology = {'schema': review.TOPOLOGY_SCHEMA, 'environment_ref': expected['environment'],
                'attempt_id': expected['attempt_id'], 'side': 'candidate', 'target_sha256': 'a' * 64,
                'segments': rows, 'data_origin': 'DECLARED', 'producer_authenticated': False}
    approved_doc = {'schema': review.POLICY_SCHEMA, 'environment_ref': expected['environment'],
                    'attempt_id': expected['attempt_id'], 'side': 'candidate',
                    'approved_by': 'EXAMPLE-owner', 'approved_at': '2026-12-12T00:00:00Z',
                    'data_origin': 'DECLARED', 'segments': {row['name']: _policy_row(row) for row in rows},
                    'producer_authenticated': False}
    results = {'schema': review.NORMAL_SCHEMA, 'environment_ref': expected['environment'],
               'attempt_id': expected['attempt_id'], 'side': 'candidate',
               'results': {'api': _result(), 'streaming': _result(), 'tp': _result(applicable=False)},
               'data_origin': 'DECLARED', 'producer_authenticated': False}
    inputs = {'scope': {**expected, 'version': candidate.engine.version},
              'originals': {'api_transport_evidence': evidence_obj.ref().model_dump(mode='json'),
                            'topology': _write(tmp_path / 'saved-topology.json', topology),
                            'approved_policy': _write(tmp_path / 'saved-approved.json', approved_doc),
                            'normal_results': _write(tmp_path / 'saved-normal.json', results)}}
    result = review.review_saved_transport_segments(Store.read_only(store.root), plan.ref(), 'candidate', inputs)
    assert result['scope']['plan'] == plan.ref().model_dump(mode='json')
    assert result['api_transport_scope_complete'] is True and result['missing'] == []
