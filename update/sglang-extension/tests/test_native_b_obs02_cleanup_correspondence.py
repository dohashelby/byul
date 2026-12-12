"""Known parser/worker/stderr producers -> same-attempt cleanup join, EXAMPLE.

The join is temporal and identity-scoped only. A shutdown dispatch, a host
release RETURN, a protected stderr window or a log filter visit never becomes a
device cleanup or resource reclamation proof.
"""
from copy import deepcopy
import json
import stat

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import normal_episode as archive
from guard_sglang.native_b import process_analysis, process_observation, stderr_pipe as host
from guard_sglang.native_b import startup_inputs
from test_native_b_normal_episode import example
from test_native_b_process import world_process


def normal_stderr(tmp_path, monkeypatch, cli, preparation, term):
    """A real projector output on the CLI actor, spanning this attempt's cleanup."""
    rows = [json.loads(line) for line in cli['records_raw'].splitlines()]
    first, last = rows[0]['monotonic_ns'], rows[-1]['monotonic_ns']
    actor = deepcopy(cli['actor_before'])
    context = actor['context']
    config = host.prepare_stderr_pipe(preparation, case='normal_start', context=context,
        pipe_identity=[11, 22, context['uid'], stat.S_IFIFO | 0o600, 0], timeout_ms=100)
    watch = process_observation.prepare_watch_input(actor, version=preparation['version'],
        **{key: preparation[key] for key in
           ('environment_sha256', 'target_sha256', 'binding_sha256', 'attempt_sha256')}, timeout_ms=100)
    recipe = process_analysis.process_watch_contract(watch)
    _, envelope, _ = world_process()
    envelope.update(source_before_sha256=recipe['source_sha256'], source_after_sha256=recipe['source_sha256'],
        stdin_sha256=recipe['stdin_sha256'], binding_before_sha256=preparation['binding_sha256'],
        binding_after_sha256=preparation['binding_sha256'])
    observer = deepcopy(context)
    observer['pid'] += 1
    envelope.update(observer_before=observer, observer_after=deepcopy(observer))
    exit_lower, exit_upper = last + 2, last + 3
    packet = {'schema': host.raw.SCHEMA, 'input_sha256': sha256_hex(canonical_json(config)),
        'started_ns': min(first, term['started_ns']) - 5,
        'finished_ns': max(last, term['finished_ns']) + 20,
        'pipe_identity_before': config['pipe_identity'], 'pipe_identity_after': deepcopy(config['pipe_identity']),
        'total_bytes': 0, 'retained_bytes': 0, 'omitted_bytes': 0, 'raw_base64': '',
        'retained_sha256': sha256_hex(b''), 'complete_stream_sha256': sha256_hex(b''),
        'EOF_observed': True, 'gaps': [], 'writer_authenticated': False, 'process_exit_verified': False,
        'resource_cleanup_verified': False, 'whole_check_verified': False}
    envelope['packet'].update({key: watch[key] for key in
        ('version', 'environment_sha256', 'target_sha256', 'binding_sha256', 'attempt_sha256')},
        observed_identity=actor, observer_context=observer,
        watch_started_ns=packet['started_ns'] - 30, watch_finished_ns=packet['finished_ns'] + 5,
        exit_between_monotonic_ns=[exit_lower, exit_upper])
    before = deepcopy(actor)
    before.update(context=observer, source_process_context=observer, namespace_pid_chain=[observer['pid']],
        observed_started_ns=packet['started_ns'] - 20, observed_finished_ns=packet['started_ns'] - 10)
    after = deepcopy(before)
    after.update(observed_started_ns=packet['finished_ns'] + 1, observed_finished_ns=packet['finished_ns'] + 2)
    env = {'source_before_sha256': host.SOURCE_SHA256, 'source_after_sha256': host.SOURCE_SHA256,
        'stdin_sha256': packet['input_sha256'], 'binding_before_sha256': preparation['binding_sha256'],
        'binding_after_sha256': preparation['binding_sha256'], 'reader_before': before, 'reader_after': after,
        'packet': packet, 'data_origin': 'EXAMPLE',
        'transport_report': {'capture_complete': True, 'collection_gap': False, 'cleanup_errors': []}}
    exit_bundle = {'config': watch, 'envelope': envelope}
    review = host.project_stderr_pipe(env, config=config, preparation=preparation,
        case='normal_start', exit_bundle=exit_bundle)
    assert review['collection_usable']
    return {'config': config, 'envelope': env}, exit_bundle


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_protected_stderr_and_startup_logger_join_same_attempt_cleanup_without_device_promotion(
        tmp_path, monkeypatch, version):
    cli, kwargs, _, _ = example(tmp_path, monkeypatch, version)
    term = kwargs['termination_bundles'][0]['envelope']['packet']
    stderr, exit_bundle = normal_stderr(tmp_path, monkeypatch, cli, kwargs['preparation'], term)
    bundle = archive.normal_startup_evidence_files(
        cli, exit_bundle=exit_bundle, stderr_pipe_bundle=stderr, **kwargs)
    review = bundle['review']
    join = review['facts']['same_attempt_cleanup_correspondence']
    assert join['schema'] == 'guard-sglang-obs02-same-attempt-cleanup-correspondence/1'
    assert join['protected_stderr_original_present'] is True
    assert join['device_cleanup_original_observed'] is False
    assert join['resource_reclamation_verified'] is join['device_completion_verified'] is False
    row, = join['workers']
    assert row['worker_startup_role_qualified'] is True
    assert row['same_source_worker_termination_original'] is True
    assert row['backend_release_returns']
    assert row['protected_stderr']['same_case'] is True
    assert row['protected_stderr']['same_scope'] is True
    assert row['protected_stderr']['same_clock_domain'] is True
    assert row['protected_stderr']['collection_usable'] is True
    assert row['protected_stderr']['capture_window_brackets_backend_release'] is True
    assert row['protected_stderr']['capture_window_brackets_worker_exit'] is True
    assert row['protected_stderr']['stderr_is_not_worker_cleanup_evidence'] is True
    assert row['startup_logger_record_absence_is_not_logger_absence'] is True
    assert row['log_or_stderr_is_not_readiness_or_cleanup_evidence'] is True
    assert 'actual_device_cleanup_original_in_same_attempt' in review['missing']
    assert 'independent_protected_stderr_original_in_same_attempt' not in review['missing']
    assert not review['observations']['activation_scope_complete']['value']
    assert not review['whole_check_verified']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_absent_stderr_or_unrelated_worker_keeps_exact_input_name(tmp_path, monkeypatch, version):
    cli, kwargs, _, _ = example(tmp_path, monkeypatch, version)
    review = archive.normal_startup_evidence_files(cli, **kwargs)['review']
    join = review['facts']['same_attempt_cleanup_correspondence']
    assert join['protected_stderr_original_present'] is False
    row, = join['workers']
    assert row['protected_stderr'] is None
    assert 'independent_protected_stderr_original_in_same_attempt' in review['missing']
    assert 'actual_device_cleanup_original_in_same_attempt' in review['missing']
    assert not join['device_cleanup_original_observed']
    assert not review['whole_check_verified']
