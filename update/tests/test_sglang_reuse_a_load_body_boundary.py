"""Normal owned EXAMPLE bodies and unexecuted fixed-tag source contracts.

No engine import/execution, retry, failure injection, device or weight access.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import types

import pytest

from guard.adapters import sglang_model_selection_sensor as sensor
from guard.adapters.sglang_model_selection_control import sglang_reuse_a_load_body_boundary
from guard.adapters.sglang_model_selection_sources import release
from guard.adapters.vllm_lifecycle_sensor import code_digest


pytestmark = pytest.mark.skipif(not hasattr(os, 'O_NOFOLLOW') or not hasattr(sys, 'monitoring'),
    reason='requires the protected Linux CPython 3.12 monitoring runtime')


def module_for(tmp_path, monkeypatch, raw):
    path = tmp_path / 'sglang/srt/model_executor/model_runner.py'
    path.parent.mkdir(parents=True)
    path.write_bytes(raw)
    module = types.ModuleType(sensor.RUNNER)
    module.__file__ = str(path)
    monkeypatch.setitem(sys.modules, sensor.RUNNER, module)
    return module, path


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_normal_body_return_observed_without_replacing_existing_profile(tmp_path, monkeypatch, version):
    raw = ("class ModelRunner:\n def load_model(self):\n  self.loaded = self.model\n  return self.model\n"
           "VERSION = " + repr(version) + '\n').encode()
    module, path = module_for(tmp_path, monkeypatch, raw)
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(module))
    class Opaque:
        def __repr__(self): pytest.fail('model represented')
        def __iter__(self): pytest.fail('weights inspected')
    runner = module.ModelRunner()
    runner.model = Opaque()
    seen = []
    def existing_profile(frame, event, value):
        if frame.f_code is module.ModelRunner.load_model.__code__:
            seen.append(event)
    previous = sys.getprofile()
    sys.setprofile(existing_profile)
    try:
        started_ns = sensor.time.monotonic_ns()
        info, finish = sensor.sglang_reuse_a_model_load_body_probe(module.ModelRunner.load_model, runner,
            expected_source_sha256=hashlib.sha256(raw).hexdigest(), code_digest=code_digest)
        try:
            assert info['monitor_installed'] is True
            assert module.ModelRunner.load_model(runner) is runner.model
        finally:
            finish()
        assert sys.getprofile() is existing_profile
        assert seen == ['call', 'return']
        assert info['status'] == 'python_body_return_observed'
        assert info['entry_count'] == info['return_count'] == 1
        assert info['entered_ns'] <= info['returned_ns']
        assert info['source_code_match'] is info['monitor_released'] is True
        assert info['python_body_return_observed'] is info['existing_profile_preserved'] is True
        assert info['actual_weight_bytes_consumed_verified'] is info['approved_revision_verified'] is False
        assert info['device_execution_verified'] is info['whole_check_complete'] is False
        load = {'source_sha256':info['source_sha256'], 'body_code_sha256':info['body_code_sha256'],
            'started_ns':started_ns, 'finished_ns':sensor.time.monotonic_ns(),
            'python_load_body_boundary':info}
        accepted = sglang_reuse_a_load_body_boundary(load, {'pid':os.getpid()})
        assert accepted['entered_ns'] == info['entered_ns']
        assert accepted['returned_ns'] == info['returned_ns']
        assert 'actual_weight_bytes_consumed_verified' not in accepted
        assert finish() is info
        assert sys.monitoring.get_tool(4) is None
    finally:
        sys.setprofile(previous)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_fixed_tag_load_body_code_can_be_observed_without_executing_engine(tmp_path, monkeypatch, version):
    source_git = os.environ.get('BYUL_A_LOCAL_SGLANG_GIT')
    if not source_git:
        pytest.skip('requires preserved fixed-tag source git; no network fetch')
    row = release(version)
    name = 'sglang/srt/model_executor/model_runner.py'
    raw = subprocess.run(['git', '-C', source_git, 'show', row['source_commit'] + ':python/' + name],
        check=True, capture_output=True).stdout
    assert hashlib.sha256(raw).hexdigest() == row['sources'][name]['sha256']
    module, path = module_for(tmp_path, monkeypatch, raw)
    candidates = []
    def visit(code):
        if code.co_qualname == 'ModelRunner.load_model': candidates.append(code)
        for child in code.co_consts:
            if type(child) is types.CodeType: visit(child)
    visit(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0))
    body = types.FunctionType(candidates[0], vars(module))
    # Construct only a function from its compiled code: no imports or engine body runs.
    owner = object()
    info, finish = sensor.sglang_reuse_a_model_load_body_probe(body, owner,
        expected_source_sha256=row['sources'][name]['sha256'], code_digest=code_digest)
    try:
        assert info['source_code_match'] is info['monitor_installed'] is True
        assert info['body_code_sha256'] == code_digest(candidates[0])
    finally:
        finish()
    assert info['entry_count'] == info['return_count'] == 0
    assert info['entered_ns'] is info['returned_ns'] is None
    assert info['python_body_return_observed'] is False
    assert info['monitor_released'] is True
    assert sys.monitoring.get_tool(4) is None
    assert sglang_reuse_a_load_body_boundary({'python_load_body_boundary':info}, {'pid':os.getpid()}) is None


@pytest.mark.parametrize('side,version', [('baseline','0.5.22'), ('candidate','0.5.23')])
def test_preserved_r42_originals_do_not_acquire_absent_body_events(side, version):
    from tests.test_sglang_reuse_a_model_supply_receiver import originals, SOURCE, SUPPLY
    from guard.adapters.sglang_model_selection_control import sglang_reuse_a_analyze_model_supply_artifacts
    _, _, model, supply = originals(side)
    result = sglang_reuse_a_analyze_model_supply_artifacts(model, supply, version=version,
        model_sha256=hashlib.sha256(model).hexdigest(), supply_sha256=hashlib.sha256(supply).hexdigest(),
        supply_sensor_sha256=SUPPLY, source_manifest_sha256=SOURCE, cycle_id='R42')
    summary = result['cross_collector_model_correspondence']
    assert summary['metadata_match_count'] == 2
    assert summary['python_load_body_boundary_match_count'] == 0
    for match in summary['matches']:
        assert match['python_load_body_boundary'] is None
        assert match['python_load_body_boundary_observed'] is False
        assert match['load_body_execution_verified'] is False
    assert 'supply_load_body_execution_receipt_unobserved' in summary['gaps']
    assert summary['whole_check_complete'] is summary['device_execution_verified'] is False


@pytest.mark.parametrize('side,version,pin', [
    ('baseline','0.5.22','11c85f30f06219050d106b922a127135cc630ea86f266ee6ce1722016bd2b4e7'),
    ('candidate','0.5.23','251cb9bc5a3a810e7b561afae30d5ce4f8ca6e43ad471530a40ee5f44e0f99f3')])
def test_actual_r42_startup_return_precedes_two_requests_in_exact_same_worker(side, version, pin):
    from tests.test_sglang_reuse_a_model_supply_receiver import originals, SOURCE, SUPPLY
    from guard.adapters.sglang_model_selection_control import sglang_reuse_a_analyze_model_supply_artifacts
    configured = os.environ.get('BYUL_A_R43_STARTUP_ROOT')
    if not configured:
        pytest.skip('requires the main-preserved exact R42 startup originals; no replacement')
    path = Path(configured) / side / 'startup-stage-seal.json'
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == pin
    _, _, model, supply = originals(side)
    result = sglang_reuse_a_analyze_model_supply_artifacts(model, supply, version=version,
        model_sha256=hashlib.sha256(model).hexdigest(), supply_sha256=hashlib.sha256(supply).hexdigest(),
        supply_sensor_sha256=SUPPLY, source_manifest_sha256=SOURCE, cycle_id='R42',
        startup_raw=raw, startup_sha256=pin)
    joined = result['startup_worker_correspondence']
    assert joined['metadata_match_count'] == 2, joined['gaps']
    assert joined['input_data_origin'] == json.loads(raw)['data_origin']
    for match in joined['matches']:
        assert match['load_return_finished_ns'] <= match['forward_started_ns']
        assert match['same_physical_worker_load_precedes_request_observed'] is True
        assert match['startup_load_source_reference']['call_seq'] == 12
        assert match['startup_load_source_reference']['return_seq'] == 13
        assert match['load_body_execution_verified'] is match['same_loaded_model_instance_verified'] is False
        assert match['device_execution_verified'] is match['approved_model_revision_verified'] is False
    assert sum(len(w['startup_load_correspondence']['metadata_matches'])
        for t in result['observations']['model_use_trials']['value']
        for w in t['request_bound_configured_worker_candidates']) == 2
    assert result['whole_check_complete'] is result['principal_identity_verified'] is False
    assert hashlib.sha256(path.read_bytes()).hexdigest() == pin


@pytest.mark.parametrize('side,version', [('baseline','0.5.22'), ('candidate','0.5.23')])
def test_uncollected_request_capture_stays_unobserved_with_independent_startup_bytes(side, version):
    """Owned EXAMPLE missing input, with read-only independent startup bytes."""
    from guard.adapters.sglang_model_selection_control import analyze, sglang_reuse_a_analyze_model_supply_artifacts
    from tests.test_sglang_reuse_a_model_supply_receiver import SOURCE
    configured = os.environ.get('BYUL_A_R43_STARTUP_ROOT')
    if not configured:
        pytest.skip('requires preserved startup input; no replacement receipt')
    startup_path = Path(configured) / side / 'startup-stage-seal.json'
    startup = startup_path.read_bytes()
    example = json.dumps({'profile':'candidate-model-selection/1', 'native':None,
        'analysis':{'trials':[]}, 'example_only':True}).encode()
    result = sglang_reuse_a_analyze_model_supply_artifacts(example, version=version,
        model_sha256=hashlib.sha256(example).hexdigest(), source_manifest_sha256=SOURCE,
        cycle_id='R42', startup_raw=startup, startup_sha256=hashlib.sha256(startup).hexdigest())
    correspondence = result['startup_worker_correspondence']
    assert correspondence['model_capture_collected'] is False
    assert correspondence['matches'] is None
    assert correspondence['metadata_match_count'] == 0
    assert 'startup_model_capture_unobserved' in correspondence['gaps']
    assert correspondence['load_body_execution_verified'] is correspondence['same_loaded_model_instance_verified'] is False
    assert result['observations'] == analyze(None, [])['observations']
    assert result['whole_check_complete'] is False
    assert startup_path.read_bytes() == startup
