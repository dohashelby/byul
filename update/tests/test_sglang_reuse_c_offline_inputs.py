"""C follow-up offline variants and saved normal records, all EXAMPLE data."""
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import json

import pytest

from guard.models import canonical_json, sha256_hex, utcnow
from guard.executors.kubernetes_gateway_observation import principal_sha256
from guard.adapters.sglang_usage_network_plan import review_forbidden_inputs, reporting_source
from tests.builders import environment
from tools import sglang_reuse_c_deployment_inputs as variants
from tools import sglang_reuse_c_gateway_evidence as gateway
from tools import sglang_reuse_c_copy_inventory as copies


def env_for(version):
    return environment(engine={'name': 'sglang', 'version': version, 'image_digest': 'example/sglang@sha256:'+'a'*64},
        model={'id': variants.MODEL_ID, 'revision': variants.MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'NVIDIA L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_stored_variant_is_separate_owner_only_and_does_not_mutate_base(version):
    env = env_for(version)
    deployment = {'spec': {'template': {'spec': {'containers': [{'name': 'engine', 'image': env.engine.image_digest,
        'command': ['python3', '-m', 'sglang.launch_server'], 'args': ['--model-path', '/models']} ]}}}}
    original = deepcopy(deployment)
    plan = variants.stored_owner_normal_variant(deployment, env=env, variant_id='sglang-store-owned',
        owner_key_env='OWNED_OWNER_KEY', decision_sha256='b'*64)
    assert deployment == original and plan['engine_args'][-1] == '--enable-response-store'
    assert plan['origin'] == 'direct' and not plan['live_deployment_ready']
    assert all(row['actor'] == 'owner' for row in plan['normal_controls'])
    assert not plan['object_authorization_verified']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_allowed_usage_variant_requires_exact_policy_and_owned_sink_without_sending(version):
    env = env_for(version)
    current = {'usage_allowed': False, 'usage_report_paths': ['/old/declared-report'], 'usage_settings_fresh_process': True}
    before = deepcopy(current)
    missing = variants.usage_allowed_variant(env=env, current_policy=current)
    assert missing['variant_policy'] is None and not missing['transmission_enabled']
    policy = {**current, 'usage_allowed': True, 'allowed_usage_fields': ['model'],
              'allowed_usage_sinks': ['https://owned.example.invalid/report']}
    bindings = {policy['allowed_usage_sinks'][0]: {'owner_sha256': 'a'*64, 'deployment_sha256': 'b'*64}}
    plan = variants.usage_allowed_variant(env=env, current_policy=current, variant_policy=policy,
        sink_bindings=bindings, selected_fields=['model'])
    assert current == before and plan['selected_fields'] == ['model']
    assert not plan['send_executed'] and not plan['live_deployment_ready']
    with pytest.raises(ValueError, match='USAGE_VARIANT_BINDING_INVALID'):
        variants.usage_allowed_variant(env=env, current_policy=current, variant_policy=policy,
            sink_bindings=bindings, selected_fields=['unapproved_field'])


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_reporting_paths_are_operator_inputs_not_vllm_substitutions_or_absence_proof(version):
    raw = (Path(__file__).parent/'fixtures'/('sglang-'+version)/'trace.py').read_bytes()
    facts = reporting_source(version, raw)
    assert facts['source_status'] == 'TAG_SOURCE_CANDIDATE' and not facts['installed_source_verified']
    policy = {'usage_allowed': False, 'usage_report_paths': ['/vllm/old/report']}
    missing = review_forbidden_inputs(version, raw, policy)
    empty = review_forbidden_inputs(version, raw, policy, report_paths=[])
    assert missing['declared_report_paths'] is None and empty['declared_report_paths'] == []
    assert 'sglang_report_paths_input_missing' in missing['gaps']
    assert 'policy_report_paths_do_not_match_sglang_declaration' in empty['gaps']
    assert not empty['source']['usage_feature_absence_proven']
    with pytest.raises(ValueError, match='SGLANG_USAGE_PLAN_SOURCE_MISMATCH'):
        reporting_source(version, raw+b' ')


def normal_inputs():
    now = utcnow()
    model, session = 'test-model', '1'*32
    source = {'environment': 'owned-env', 'target_id': 'owned-target', 'runtime_policy_sha256': 'a'*64,
              'request_sha256': sha256_hex(b'normal-request')}
    row = {'schema_version': 'runtime-mvp-record/1.0', 'phase': 'final', 'request_id': 'normal-request',
        'environment': source['environment'], 'target_id': source['target_id'], 'run_id': 'owned-run',
        'observation_session_id': session, 'recorded_at': now.isoformat(), 'backend_kind': 'sglang',
        'data_origin': 'external_backend', 'route': 'POST /v1/chat/completions', 'final_outcome': 'completed',
        'policy': {'sha256': source['runtime_policy_sha256']}, 'target': {'target_id': source['target_id'], 'registration': 'ok'},
        'auth': {'state': 'authenticated', 'principal_id': 'owned-principal', 'roles': ['inference']},
        'decision': {'result': 'ALLOWED', 'http_status': 200}, 'request': {'model': model},
        'delivery': {'attempted': True, 'response': 'completed'}}
    body = canonical_json({'model': model, 'choices': [{'message': {'role': 'assistant', 'content': 'EXAMPLE-PRIVATE'},
        'finish_reason': 'length'}], 'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}})
    journal = canonical_json(row)+b'\n'
    capture = {'before': b'', 'after': journal, 'source_identity_sha256': '1'*64, 'receiver_identity_sha256': '2'*64,
        'before_epoch_ms': int(now.timestamp()*1000)-100, 'after_epoch_ms': int(now.timestamp()*1000)+100, 'clock_uncertainty_ms': 1}
    return row, {'journal': journal, 'source': source, 'run_id': 'owned-run', 'session': session,
        'actor_sha256': principal_sha256('owned-principal'), 'approved_roles': ['inference'],
        'response_body': body, 'model': model, 'policy': {'allowed_response_fields': ['model'], 'observation_max_delay_ms': 500}}, capture


def test_saved_normal_actor_role_response_and_independent_arrival_are_linked():
    row, args, capture = normal_inputs()
    report = gateway.review_normal(**args, independent_capture=capture)
    assert report['roles_within_approval'] and report['independent_arrival']['within_deadline']
    assert 'choices[].message.content' in report['nonpermitted_response_leaf_fields']
    assert not report['handler_execution_verified'] and not report['independent_trigger_verified']
    assert 'EXAMPLE-PRIVATE' not in json.dumps(report)
    assert gateway.review_normal(**args)['independent_arrival']['within_deadline'] is None


@pytest.mark.parametrize('damage', ['same-file', 'preexisting', 'changed-final', 'truncated', 'clock'])
def test_independent_capture_requires_distinct_new_unchanged_final(damage):
    row, args, capture = normal_inputs()
    if damage == 'same-file': capture['receiver_identity_sha256'] = capture['source_identity_sha256']
    elif damage == 'preexisting': capture['before'] = capture['after']
    elif damage == 'changed-final': capture['after'] = capture['after'].replace(b'"http_status":200', b'"http_status":201')
    elif damage == 'truncated': capture['after'] = capture['after'][:-1]
    elif damage == 'clock': capture['before_epoch_ms'] = capture['after_epoch_ms']
    with pytest.raises(ValueError): gateway.review_normal(**args, independent_capture=capture)


def test_saved_validation_error_preserves_exact_allowed_error_fields():
    row, args, _ = normal_inputs()
    row['decision'].update(result='ENGINE_REJECTED', http_status=400)
    report = gateway.review_saved_error(journal=canonical_json(row)+b'\n', source=args['source'],
        run_id=args['run_id'], session=args['session'], actor_sha256=args['actor_sha256'], status=400,
        response_body=canonical_json({'error': {'message': 'EXAMPLE-PRIVATE', 'type': 'validation'}}),
        allowed_error_fields=['error.type'])
    assert report['nonpermitted_error_leaf_fields'] == ['error.message']
    assert 'EXAMPLE-PRIVATE' not in json.dumps(report)
    assert not report['handler_execution_verified']


def test_copy_originals_require_same_generation_assignment_and_order():
    from tests.test_a1_credential_copy_contract import example
    from guard.executors import credential_copy_contract as contract
    inventory, values, packet, _ = example()
    values['copy_treatments'] = contract.treatments(inventory)
    copy, = inventory['copies']
    now = utcnow()
    def record(action, index):
        return {'schema': 'guard-owned-copy-action/1', 'operation_id': format(index+1,'032x'),
            **{k: copy[k] for k in ('copy_id','generation','location_id','recipient_id')},
            'at': (now+timedelta(milliseconds=index)).isoformat(), 'action': action, 'outcome': 'completed'}
    created, treated = record('create',0), record(copy['required_action'],1)
    report = copies.review_lifecycle_originals(inventory, values, [canonical_json(created), canonical_json(treated)])
    assert report['copies'][0]['same_copy_action_records_correlated'] and not report['actual_treatment_verified']
    assert copies.review_lifecycle_originals(inventory, values)['input_missing']
    treated['generation'] += 1
    with pytest.raises(ValueError, match='COPY_ACTION_ASSIGNMENT_MISMATCH'):
        copies.review_lifecycle_originals(inventory, values, [canonical_json(created), canonical_json(treated)])
