"""Owned normal EXAMPLE interface tests, without engine/device execution."""
import hashlib
import json
import os
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_model_selection_sensor as sensor
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.vllm_lifecycle_sensor import code_digest
from tests.test_sglang_reuse_a_load_body_boundary import module_for


def interface(tmp_path, monkeypatch):
    raw = Path(sensor.__file__).read_bytes()
    path = tmp_path / 'guard_model_selection_sensor.py'
    path.write_bytes(raw)
    peer = types.ModuleType('_EXAMPLE_reviewed_load_body_asset')
    peer.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(peer))
    peer.ROOT = tmp_path  # Same owned private directory in both independently loaded test modules.
    monkeypatch.setitem(sys.modules, peer.__name__, peer)
    monkeypatch.setattr(sensor, 'ROOT', tmp_path)
    result = sensor.sglang_reuse_a_load_body_interface(peer, hashlib.sha256(raw).hexdigest(), helper, code_digest)
    assert result['probe'] is peer.sglang_reuse_a_model_load_body_probe
    assert result['runtime_support'] is peer.sglang_reuse_a_load_body_runtime_support
    assert result['asset_sha256'] == hashlib.sha256(raw).hexdigest()
    return result


def test_unprovided_interface_is_not_a_disabled_or_qualified_producer():
    assert sensor.sglang_reuse_a_load_body_interface(None, None, None, None) is None


def test_support_snapshot_does_not_install_callbacks_or_reserve_tools():
    before = sys.getprofile()
    monitor = getattr(sys, 'monitoring', None)
    tool = monitor.get_tool(4) if monitor is not None else None
    result = sensor.sglang_reuse_a_load_body_runtime_support()
    assert result['pid'] == os.getpid()
    assert result['scope'] == 'calling_process_only'
    assert result['observed_ns'] > 0
    assert result['tool_reserved'] is result['callbacks_installed'] is False
    assert result['installed_engine_source_verified'] is result['device_execution_verified'] is False
    assert result['whole_check_complete'] is False
    assert sys.getprofile() is before
    if monitor is not None: assert monitor.get_tool(4) == tool


@pytest.mark.skipif(not hasattr(os, 'O_NOFOLLOW') or not hasattr(sys, 'monitoring'),
    reason='requires protected Linux CPython 3.12 runtime')
@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_verified_private_asset_exports_stable_probe_for_normal_owned_body(tmp_path, monkeypatch, version):
    from guard.adapters.sglang_model_selection_control import sglang_reuse_a_load_body_support_receipt
    exported = interface(tmp_path, monkeypatch)
    assert set(exported) == {'schema', 'asset_sha256', 'probe', 'runtime_support'}
    before = exported['runtime_support']()
    assert before['supported_at_observation'] is True
    assert before['tool_slot_available'] is True
    assert sys.monitoring.get_tool(4) is None
    raw = ("class ModelRunner:\n def load_model(self): return self.model\nVERSION=" + repr(version) + '\n').encode()
    module, path = module_for(tmp_path, monkeypatch, raw)
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(module))
    owner = module.ModelRunner()
    owner.model = object()
    profile = sys.getprofile()
    started = sensor.time.monotonic_ns()
    worker_support = exported['runtime_support']()
    info, finish = exported['probe'](module.ModelRunner.load_model, owner,
        expected_source_sha256=hashlib.sha256(raw).hexdigest(), code_digest=code_digest)
    try:
        # Reading the active probe's occupied slot is normal observation, no fault injection.
        active = exported['runtime_support']()
        assert active['tool_slot_available'] is False
        assert active['supported_at_observation'] is False
        assert active['gaps'] == ['monitor_slot_unavailable']
        assert module.ModelRunner.load_model(owner) is owner.model
    finally:
        finish()
    assert info['status'] == 'python_body_return_observed'
    assert info['entry_count'] == info['return_count'] == 1
    assert info['monitor_released'] is True
    assert 'runtime_support' not in info  # Existing R43 closed body-receipt ABI is unchanged.
    assert info['actual_weight_bytes_consumed_verified'] is info['approved_revision_verified'] is False
    assert info['device_execution_verified'] is info['whole_check_complete'] is False
    assert sys.getprofile() is profile
    assert exported['runtime_support']()['tool_slot_available'] is True
    load = {'started_ns':started, 'finished_ns':sensor.time.monotonic_ns(),
        'python_load_body_runtime_support':worker_support}
    accepted = sglang_reuse_a_load_body_support_receipt(load, {'pid':os.getpid()})
    assert accepted['supported_at_observation'] is True
    load['python_load_body_runtime_support'] = active
    occupied = sglang_reuse_a_load_body_support_receipt(load, {'pid':os.getpid()})
    assert occupied['supported_at_observation'] is False
    assert occupied['tool_slot_available'] is False
    assert occupied['gaps'] == ['monitor_slot_unavailable']


@pytest.mark.skipif(not hasattr(os, 'O_NOFOLLOW') or not hasattr(sys, 'monitoring'),
    reason='requires protected Linux CPython 3.12 runtime')
@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_interface_accepts_fixed_tag_body_code_without_invoking_engine(tmp_path, monkeypatch, version):
    import subprocess
    from guard.adapters.sglang_model_selection_sources import release
    source_git = os.environ.get('BYUL_A_LOCAL_SGLANG_GIT')
    if not source_git:
        pytest.skip('requires preserved fixed-tag source objects; no fetch')
    exported = interface(tmp_path, monkeypatch)
    row = release(version)
    name = 'sglang/srt/model_executor/model_runner.py'
    raw = subprocess.run(['git', '-C', source_git, 'show', row['source_commit'] + ':python/' + name],
        capture_output=True, check=True).stdout
    assert hashlib.sha256(raw).hexdigest() == row['sources'][name]['sha256']
    module, path = module_for(tmp_path, monkeypatch, raw)
    compiled = compile(raw, str(path), 'exec', dont_inherit=True, optimize=0)
    cls, = [code for code in compiled.co_consts if type(code) is types.CodeType and code.co_qualname == 'ModelRunner']
    body, = [code for code in cls.co_consts if type(code) is types.CodeType and code.co_qualname == 'ModelRunner.load_model']
    function = types.FunctionType(body, vars(module))
    info, finish = exported['probe'](function, object(), expected_source_sha256=hashlib.sha256(raw).hexdigest(), code_digest=code_digest)
    try:
        assert info['source_code_match'] is info['monitor_installed'] is True
    finally:
        finish()
    assert info['entry_count'] == info['return_count'] == 0
    assert info['python_body_return_observed'] is False
    assert info['monitor_released'] is True


@pytest.mark.skipif(not hasattr(os, 'O_NOFOLLOW') or not hasattr(sys, 'monitoring'),
    reason='requires protected Linux CPython 3.12 runtime')
@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_pinned_B_candidate_consumes_unchanged_A_receipt_for_normal_owned_body(tmp_path, monkeypatch, version):
    from guard.adapters.sglang_model_selection_control import sglang_reuse_a_load_body_boundary, sglang_reuse_a_load_body_support_receipt
    configured = os.environ.get('BYUL_A_R44_B_CANDIDATE_INPUT')
    if not configured:
        pytest.skip('requires explicit owned snapshot of B development source; no engine source substitute')
    metadata = json.loads(Path(configured).read_text(encoding='utf-8'))
    # The metadata path is supplied in the runtime's path format.
    raw = Path(metadata['runtime_snapshot_path']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == metadata['source_sha256']
    producer = types.ModuleType('_EXAMPLE_B_body_consumer')
    producer.__file__ = str(tmp_path / 'guard_supply_sensor.py')
    Path(producer.__file__).write_bytes(raw)
    exec(compile(raw, producer.__file__, 'exec', dont_inherit=True, optimize=0), vars(producer))
    exported = interface(tmp_path, monkeypatch)
    private_module = sys.modules[exported['probe'].__module__]
    bound = producer.sglang_reuse_b_load_probe(private_module, exported['asset_sha256'], helper, code_digest)
    assert bound['schema'] == exported['schema']
    probe = bound['probe']
    assert probe is exported['probe']
    raw_body = ("class ModelRunner:\n def load_model(self): return self.model\nVERSION=" + repr(version) + '\n').encode()
    module, path = module_for(tmp_path, monkeypatch, raw_body)
    exec(compile(raw_body, str(path), 'exec', dont_inherit=True, optimize=0), vars(module))
    owner = module.ModelRunner()
    owner.model = object()
    started = sensor.time.monotonic_ns()
    support = producer.sglang_reuse_b_load_runtime_support(bound['runtime_support'](),
        os.getpid(), thread_id=sensor.threading.get_ident())
    info, finish = probe(module.ModelRunner.load_model, owner,
        expected_source_sha256=hashlib.sha256(raw_body).hexdigest(), code_digest=code_digest)
    try:
        assert module.ModelRunner.load_model(owner) is owner.model
    finally:
        finish()
    finished = sensor.time.monotonic_ns()
    receipt = producer.sglang_reuse_b_load_body_receipt(info, info['source_sha256'], info['body_code_sha256'],
        os.getpid(), thread_id=info['thread_id'], started_ns=started, finished_ns=finished)
    assert receipt == info
    load = {'python_load_body_boundary':receipt, 'source_sha256':info['source_sha256'],
        'body_code_sha256':info['body_code_sha256'], 'started_ns':started, 'finished_ns':finished,
        'python_load_body_runtime_support':support}
    narrow = sglang_reuse_a_load_body_boundary(load, {'pid':os.getpid()})
    assert narrow['entered_ns'] == info['entered_ns']
    assert narrow['returned_ns'] == info['returned_ns']
    assert sglang_reuse_a_load_body_support_receipt(load, {'pid':os.getpid()}) == support
    assert receipt['actual_weight_bytes_consumed_verified'] is receipt['approved_revision_verified'] is False
    assert receipt['device_execution_verified'] is receipt['whole_check_complete'] is False
