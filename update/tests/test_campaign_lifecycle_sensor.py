"""0.31.0 campaign composite /38: one lifecycle install for six checks (2026-11-30 decision A)."""
from __future__ import annotations

import hashlib
import inspect
from pathlib import Path
import shutil

import pytest

from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
from guard.adapters import vllm_initialization_sensor as init_member
from guard.adapters import vllm_lifecycle_profiles as profiles
from guard.adapters import vllm_lifecycle_sensor as base8
from guard.adapters import vllm_profiler_sensor as profiler_member
from guard.adapters import vllm_termination_sensor as termination_member
from guard.collectors import lifecycle

REPOSITORY = Path(__file__).resolve().parents[2]
PROFILE = campaign.CAMPAIGN_031_PROFILE


def test_member_pins_are_the_shipped_member_bytes():
    shipped = {'guard_lifecycle_initialization.py': init_member, 'guard_lifecycle_profiler.py': profiler_member,
               'guard_lifecycle_termination.py': termination_member}
    for name, (profile, digest) in campaign.MEMBER_FILES.items():
        assert hashlib.sha256(Path(shipped[name].__file__).read_bytes()).hexdigest() == digest
        assert shipped[name].PROFILE == profile
    assert hashlib.sha256(Path(base8.__file__).read_bytes()).hexdigest() == campaign.BASE8_SHA256
    assert profiles.SCHEMAS[PROFILE] == campaign.CAMPAIGN_031_SCHEMA


def test_prepared_assets_carry_the_composite_and_every_member(tmp_path):
    prepared = lifecycle.prepare_assets(tmp_path / 'assets', REPOSITORY, profile=PROFILE)
    assert prepared['profile'] == PROFILE
    assert set(prepared['assets']) == {'guard_lifecycle_sensor.py', 'sitecustomize.py', 'settings.json',
                                       'guard_lifecycle_base.py', *campaign.MEMBER_FILES}
    assert prepared['source_sha256'] == {**base8.SOURCE_SHA, **init_member.SOURCE_ADDITIONS,
                                         **profiler_member.SOURCE_ADDITIONS, **termination_member.SOURCE_ADDITIONS}
    assert lifecycle.load_prepared(tmp_path / 'assets' / 'manifest.json') == prepared
    # A changed member file is refused, not silently loaded.
    member = tmp_path / 'assets' / 'guard_lifecycle_profiler.py'
    member.chmod(0o644)
    member.write_bytes(member.read_bytes() + b'\n')
    with pytest.raises(ValueError):
        lifecycle.load_prepared(tmp_path / 'assets' / 'manifest.json')


def test_members_stack_on_one_private_base(tmp_path, monkeypatch):
    prepared = tmp_path / 'assets'
    lifecycle.prepare_assets(prepared, REPOSITORY, profile=PROFILE)
    root = tmp_path / 'guard-lifecycle'
    shutil.copytree(prepared, root)
    monkeypatch.setattr(campaign, 'ROOT', str(root))
    base = campaign._private_base()
    assert (base.PROFILE, base.SCHEMA) == (PROFILE, campaign.CAMPAIGN_031_SCHEMA)
    assert base.__file__ == str(root) + '/guard_lifecycle_sensor.py'
    assert base.SOURCE_SHA == profiles.source_hashes(PROFILE)
    observations = {cls.__name__ for cls in inspect.getmro(base.Observer)}
    assert {'InitializationObservation', 'ProfilerObservation', 'TerminationObservation'} <= observations
    assert 'CheckpointWriterMixin' in {cls.__name__ for cls in inspect.getmro(base.Writer)}
    assert base.MAX_ROWS == termination_member.MAX_ROWS and base.MAX_BYTES == termination_member.MAX_BYTES


def test_campaign_consumers_accept_the_composite():
    from guard.adapters import vllm_termination_projection as projection23
    from guard.executors.kubernetes_request_attempts import KubernetesRequestAttemptsExecutor
    from guard.executors.kubernetes_request_termination import KubernetesRequestTerminationExecutor
    from guard.executors.kubernetes_retry_nonoccurrence import KubernetesRetryNonoccurrenceExecutor
    for executor in (KubernetesRequestTerminationExecutor, KubernetesRequestAttemptsExecutor,
                     KubernetesRetryNonoccurrenceExecutor):
        assert PROFILE in executor.supported_native_profiles
    assert PROFILE in projection23.TERMINATION_PROFILES
    source = Path(__import__('guard.executors.kubernetes_initialization', fromlist=['x']).__file__).read_text()
    assert 'CAMPAIGN_031_PROFILE' in source
    source = Path(__import__('guard.executors.kubernetes_profiler_control', fromlist=['x']).__file__).read_text()
    assert 'CAMPAIGN_031_PROFILE' in source


def test_termination_dispatch_routes_the_composite_to_the_native23_projection():
    from guard.adapters.vllm_request_termination import project_native
    packet = {'session': 'ab' * 16, 'recordings': [{'capture': {'records': [{'payload': {'profile': PROFILE}}]}}]}
    result = project_native(packet, 'cd' * 32, 1000, ['scheduler_state'])
    # The native23 projector rejects this skeleton packet as a whole; the legacy path would not name it.
    assert result['diagnostic_codes'] == ['TERMINATION_NATIVE23_PACKET_INVALID']
