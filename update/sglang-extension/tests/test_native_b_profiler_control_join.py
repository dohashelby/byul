"""Profiler controls, safe stop failure, recovery and physical originals, EXAMPLE only.

A valid HTTP response or a Python return is never a backend stop, an exact
export close or a device release.  These tests exercise only the consumer; no
engine, GPU, control endpoint or /guard-lifecycle mount is used.
"""
from copy import deepcopy
from pathlib import Path

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import profiler, profiler_control as control
from guard_sglang.native_b import profiler_control_join as subject

ENV = 'e' * 64
TARGET = 'd' * 64
ATTEMPT = 'c' * 64
CONTEXT = {'pid': 100, 'start_ticks': 11, 'uid': 1000, 'boot_sha256': 'b' * 64,
           'pid_namespace': 22, 'time_namespace': 33, 'time_offsets_sha256': 'f' * 64}
CLOCK = {'monotonic_ns': 1000, 'wall_ns': 2000}


def request_digest(request):
    return sha256_hex(canonical_json({'method': request['method'], 'path': request['path'],
                                      'body': request['body']}))


def receipt():
    return profiler.prepare_profiler_session('0.5.23')[2]


def slot_response(recipe, value):
    body = subject.EXPECTED_RESPONSE[value]
    return {'request_sha256': request_digest(recipe['request'](value)), 'status': 200,
            'response_body_sha256': sha256_hex(body), 'response_bytes': len(body),
            'response_complete': True, 'started_ns': 0, 'finished_ns': 1}


def control_original(value, recipe):
    packet = {'schema': 'guard-sglang-profiler-control-preflight/1', 'session': value['session'],
              'settings_sha256': value['assets']['profiler-settings.json']['sha256'], 'uid': 1000,
              'trace_root_identity': [1, 2, 1000, 0o40700], 'trace_session_absent': True,
              'observer_session_unsealed': True, 'private_directories_verified': True}
    return {'schema': subject.CONTROL_SCHEMA, 'version': value['version'], 'session': value['session'],
            'environment_sha256': ENV, 'target_sha256': TARGET,
            'capture_attempt_sha256': ATTEMPT, 'preflight': packet,
            'slots': {'start': {**slot_response(recipe, 'start'), 'started_ns': 100, 'finished_ns': 110},
                      'stop': {**slot_response(recipe, 'stop'), 'started_ns': 140, 'finished_ns': 150},
                      'next-start': {**slot_response(recipe, 'next-start'), 'started_ns': 160, 'finished_ns': 170},
                      'next-stop': {**slot_response(recipe, 'next-stop'), 'started_ns': 200, 'finished_ns': 210}},
            'normal_workloads': {
                'first': {'status': 200, 'request_body_sha256': '1' * 64,
                          'started_ns': 120, 'finished_ns': 130},
                'next': {'status': 200, 'request_body_sha256': '2' * 64,
                         'started_ns': 180, 'finished_ns': 190}},
            'producer_authenticated': False}


def failure_original(value, recipe):
    return {'schema': subject.FAILURE_SCHEMA, 'version': value['version'], 'session': value['session'],
            'environment_sha256': ENV, 'target_sha256': TARGET,
            'capture_attempt_sha256': ATTEMPT,
            'approved_safe_failure': {'approval_ref': 'approval:EXAMPLE-owned-stop-failure',
                'case': 'backend_stop_timeout',
                'injection': {'kind': 'backend_stop_timeout', 'source_module': 'EXAMPLE-owned-manager',
                    'source_sha256': '3' * 64, 'point': 'EXAMPLE-owned-stop'}},
            'request': {'request_sha256': request_digest(recipe['request']('stop'))},
            'response': {'status': 500, 'error_kind': 'backend_stop_timeout',
                'response_body_sha256': sha256_hex(b''), 'response_bytes': 0,
                'response_complete': True, 'actual_stop_error_observed': True,
                'normal_control_success_claimed': False},
            'started_ns': 1000, 'finished_ns': 1100, 'producer_authenticated': False}


def recovery_original(value, recipe, failure):
    return {'schema': subject.RECOVERY_SCHEMA, 'version': value['version'], 'session': value['session'],
            'environment_sha256': ENV, 'target_sha256': TARGET,
            'capture_attempt_sha256': ATTEMPT,
            'failed_stop_original_sha256': sha256_hex(canonical_json(failure)),
            'failed_stop_finished_ns': 1100,
            'next_start': {**slot_response(recipe, 'next-start'), 'started_ns': 1200, 'finished_ns': 1210},
            'normal_workload': {'status': 200, 'request_body_sha256': '4' * 64,
                                'started_ns': 1220, 'finished_ns': 1230},
            'next_stop': {**slot_response(recipe, 'next-stop'), 'started_ns': 1240, 'finished_ns': 1250},
            'residual_state': {'profile_in_progress': False, 'active_writer_fds': 0,
                               'trace_session_present': False, 'next_start_state': 'started'},
            'producer_authenticated': False}


def physical(schema, source_kind, observed):
    return {'schema': schema, 'version': '0.5.23', 'session': '0' * 32,
            'environment_sha256': ENV, 'target_sha256': TARGET,
            'capture_attempt_sha256': ATTEMPT, 'source_kind': source_kind,
            'source_module': 'EXAMPLE-owned-external-probe', 'source_sha256': '5' * 64,
            'context': deepcopy(CONTEXT), 'clock': deepcopy(CLOCK), 'observed': observed,
            'api_or_return_substitution': False, 'producer_authenticated': False}


def full_originals():
    value = receipt()
    recipe = control.normal_profiler_control_contract(value)
    failure = failure_original(value, recipe)
    return value, {
        'control': control_original(value, recipe),
        'stop_failure': failure,
        'recovery': recovery_original(value, recipe, failure),
        'backend_end': {**physical(subject.BACKEND_SCHEMA, 'external-process-probe',
            {'collection_ended': True, 'profile_in_progress': False,
             'process_alive': True, 'exit_code': None}), 'session': value['session']},
        'export_close': {**physical(subject.EXPORT_SCHEMA, 'external-file-probe',
            {'file_closed': True, 'final_bytes': 100, 'final_sha256': '6' * 64,
             'active_writer_fds': 0, 'export_complete': True}), 'session': value['session']},
        'resource_release': {**physical(subject.RESOURCE_SCHEMA, 'external-device-probe',
            {'device_memory_released_bytes': 1024, 'allocator_release_observed': True,
             'active_profiler_references': 0, 'process_exit_observed': True}),
            'session': value['session']}}


def test_control_only_names_every_physical_field_input_without_promotion():
    value = receipt()
    recipe = control.normal_profiler_control_contract(value)
    result = subject.profiler_control_join(
        value, control=control_original(value, recipe), environment_sha256=ENV,
        target_sha256=TARGET, capture_attempt_sha256=ATTEMPT)
    assert result['normal_control_responses_correspond']
    assert not result['approved_safe_stop_failure_observed']
    assert not result['recovery_next_start_observed']
    assert not result['actual_backend_end_original_observed']
    assert not result['exact_trace_export_close_original_observed']
    assert not result['actual_gpu_resource_release_original_observed']
    assert set(subject.FIELD_INPUTS[1:]) <= set(result['missing'])
    assert set(subject.UNVERIFIED_INPUTS) <= set(result['missing'])
    assert result['observations']['activation_scope_complete'] == {'value': False, 'collected': True}
    assert not result['actual_backend_collection_ended_verified']
    assert not result['gpu_resource_release_verified']


def test_full_originals_still_require_authenticated_producers_and_independent_clock():
    value, originals = full_originals()
    result = subject.profiler_control_join(value, environment_sha256=ENV,
                                           target_sha256=TARGET,
                                           capture_attempt_sha256=ATTEMPT, **originals)
    assert result['control_link']['normal_order_observed']
    assert result['stop_failure_link']['normal_control_success_claimed'] is False
    assert result['recovery_link']['next_start_after_failed_stop_observed']
    assert result['backend_end_link']['observed_original']
    assert result['export_close_link']['observed_original']
    assert result['resource_release_link']['observed_original']
    assert not set(subject.FIELD_INPUTS) & set(result['missing'])
    assert set(subject.UNVERIFIED_INPUTS) <= set(result['missing'])
    assert not result['actual_backend_collection_ended_verified']
    assert not result['actual_trace_finalization_verified']
    assert not result['gpu_resource_release_verified']
    assert not result['whole_scope_complete']
    steps = result['observations']['activation_steps']['value']
    assert {step['step'] for step in steps} >= {
        'approved-normal-profiler-controls', 'approved-safe-stop-failure',
        'recovery-next-start', 'actual-backend-end-original',
        'exact-trace-export-close-original', 'actual-gpu-resource-release-original'}


@pytest.mark.parametrize('damage', ['api-source', 'substitution', 'claimed-success',
                                    'success-status', 'recovery-order', 'response-byte',
                                    'missing-slot', 'environment'])
def test_api_or_return_substitution_and_unsafe_failure_are_rejected(damage):
    value, originals = full_originals()
    if damage == 'api-source':
        originals['backend_end']['source_kind'] = 'api_response'
    elif damage == 'substitution':
        originals['export_close']['api_or_return_substitution'] = True
    elif damage == 'claimed-success':
        originals['stop_failure']['response']['normal_control_success_claimed'] = True
    elif damage == 'success-status':
        originals['stop_failure']['response'].update(status=200, error_kind='none')
    elif damage == 'recovery-order':
        originals['recovery']['next_start']['started_ns'] = 1099
    elif damage == 'response-byte':
        originals['control']['slots']['start']['response_body_sha256'] = '0' * 64
    elif damage == 'missing-slot':
        originals['control']['slots'].pop('next-stop')
    else:
        originals['resource_release']['environment_sha256'] = '0' * 64
    kwargs = {name: value for name, value in originals.items() if name == 'control'} if damage == 'missing-slot' else originals
    with pytest.raises(ValueError):
        subject.profiler_control_join(value, environment_sha256=ENV, target_sha256=TARGET,
                                      capture_attempt_sha256=ATTEMPT, **kwargs)


def test_provider_exposes_the_control_join_and_named_session_bootstrap():
    from guard_sglang.provider import SGLangProvider
    value = receipt()
    recipe = control.normal_profiler_control_contract(value)
    provider = SGLangProvider()
    joined = provider.evidence_contract(
        'sglang_owned_profiler_control_join', value,
        control=control_original(value, recipe), environment_sha256=ENV,
        target_sha256=TARGET, capture_attempt_sha256=ATTEMPT)
    assert joined['schema'] == subject.JOIN_SCHEMA
    session = profiler.prepare_profiler_session('0.5.23', session_identity=True)[2]
    bootstrap = provider.evidence_contract('sglang_owned_profiler_session_bootstrap', session)
    assert bootstrap['bootstrap']['entry'] == 'install_profiler_session_observer'


def test_profiler_session_bootstrap_inputs_bind_named_profiles_to_existing_consumer():
    value = profiler.prepare_profiler_session('0.5.23', session_identity=True)[2]
    result = profiler.profiler_session_bootstrap_inputs(value)
    recipe = control.normal_profiler_control_contract(value)
    assert result['bootstrap']['entry'] == 'install_profiler_session_observer'
    assert result['bootstrap']['sensor_sha256'] == profiler.SESSION_SENSOR_SHA256
    assert result['consumer'] == 'profiler_session_evidence_inputs'
    assert result['install_order'] == ['legacy_profiler_observer', 'session_identity_overlay']
    for slot in ('start', 'next-start'):
        request = recipe['request'](slot)
        expected = result['named_profiles'][slot]
        assert expected['profile_id_sha256'] == sha256_hex(request['body']['profile_id'].encode())
        assert expected['output_dir_sha256'] == sha256_hex(request['body']['output_dir'].encode())
    assert result['named_profiles']['start']['profile_id_sha256'] != \
        result['named_profiles']['next-start']['profile_id_sha256']
    assert not result['runtime_qualified'] and not result['whole_scope_complete']
    with pytest.raises(ValueError, match='SESSION_NOT_SELECTED'):
        profiler.profiler_session_bootstrap_inputs(profiler.prepare_profiler_session('0.5.23')[2])


def test_consumer_observations_reach_the_original_lif14_judge_without_a_pass(tmp_path):
    from guard.models import DataOrigin, Evidence, load_pack
    from guard.core.select import select
    from guard.core.judge import judge_plan
    from guard.store import Store
    from tests.builders import environment, policy, T0

    value = receipt()
    recipe = control.normal_profiler_control_contract(value)
    joined = subject.profiler_control_join(
        value, control=control_original(value, recipe), environment_sha256=ENV,
        target_sha256=TARGET, capture_attempt_sha256=ATTEMPT)
    pack = load_pack(Path(__file__).resolve().parents[2] / 'packs/PACK-BASELINE')
    env = environment(engine={'name': 'sglang', 'version': '0.5.23'})
    values = {'profiler_backend_kind': 'torch', 'profiler_required_ranks': ['0'],
              'profiler_case': 'normal', 'profiler_control_scope': 'dedicated-owned-profiler',
              'profiler_control_owner_ref': 'approval:EXAMPLE-owned-B103'}
    pol = policy(pack.ref(), scope={'include': ['LIF-14']}, values={'LIF-14': values})
    plan = select(pack, [env], pol)
    store = Store(tmp_path / 'store')
    for item in (env, pol, plan):
        store.put(item)
    check = pack.checks['LIF-14']
    evd = Evidence(id='EVD-EXAMPLE-profiler-control-join', created_at=T0,
                   data_origin=DataOrigin.EXAMPLE, plan=plan.ref(), check_id='LIF-14',
                   side='single', environment=env.ref(),
                   execution={'status': 'COMPLETED', 'attempt_id': 'example-control-join'},
                   normal_control={'attempted': False, 'succeeded': None},
                   challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps],
                   observations=joined['observations'], artifacts=[]).seal()
    store.put(evd)
    result, = judge_plan(store, pack, plan, T0, attempt_id='example-control-join', evidence=[evd])
    assert result.evidence == evd.ref()
    assert result.verdicts.security.value != 'PASS'
    assert 'CONFIRMED_VIOLATION' not in {tag.value for tag in result.security_failure_tags}
    assert result.data_origin is DataOrigin.EXAMPLE
