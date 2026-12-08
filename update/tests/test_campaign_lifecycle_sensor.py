"""Campaign composites /37 (0.30.0) and /38 (0.31.0): one lifecycle install for six checks (decision A)."""
from __future__ import annotations

import hashlib
import inspect
from pathlib import Path
import shutil

import pytest

from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
from guard.adapters import vllm_initialization_release_sensor as init_release
from guard.adapters import vllm_initialization_sensor as init_member
from guard.adapters import vllm_lifecycle_profiles as profiles
from guard.adapters import vllm_lifecycle_release_sensor as release
from guard.adapters import vllm_lifecycle_sensor as base8
from guard.adapters import vllm_output_delivery_sensor as delivery_member
from guard.adapters import vllm_profiler_sensor as profiler_member
from guard.adapters import vllm_release_observation_sensor as release_observation
from guard.adapters import vllm_termination_sensor as termination_member
from guard.collectors import lifecycle

REPOSITORY = Path(__file__).resolve().parents[2]
PROFILE = campaign.CAMPAIGN_031_PROFILE
BOTH = (campaign.CAMPAIGN_030_PROFILE, campaign.CAMPAIGN_031_PROFILE)
SHIPPED = {'guard_lifecycle_base.py': base8, 'guard_lifecycle_release.py': release,
           'guard_lifecycle_initialization.py': init_member, 'guard_lifecycle_profiler.py': profiler_member,
           'guard_lifecycle_termination.py': termination_member, 'guard_lifecycle_output.py': delivery_member}


@pytest.mark.parametrize('profile', BOTH)
def test_pins_are_the_shipped_member_bytes(profile):
    for name, digest in campaign.FILES[profile].items():
        assert hashlib.sha256(Path(SHIPPED[name].__file__).read_bytes()).hexdigest() == digest
    assert profiles.SCHEMAS[profile] == campaign.PROFILES[profile]
    # The 0.30.0 rows are the ones already reviewed for /26 and /30.
    assert campaign.RELEASE030_INITIALIZATION_ROWS == init_release.SOURCE_ADDITIONS
    assert campaign.RELEASE030_PROFILER_ROWS == release_observation.PROFILER_ROWS


@pytest.mark.parametrize('profile', BOTH)
def test_prepared_assets_carry_the_composite_and_every_member(tmp_path, profile):
    prepared = lifecycle.prepare_assets(tmp_path / 'assets', REPOSITORY, profile=profile)
    assert prepared['profile'] == profile
    assert set(prepared['assets']) == {'guard_lifecycle_sensor.py', 'sitecustomize.py', 'settings.json',
                                       *campaign.FILES[profile]}
    assert prepared['source_sha256'] == profiles.source_hashes(profile)
    assert lifecycle.load_prepared(tmp_path / 'assets' / 'manifest.json') == prepared
    member = tmp_path / 'assets' / 'guard_lifecycle_profiler.py'
    member.chmod(0o644)
    member.write_bytes(member.read_bytes() + b'\n')
    with pytest.raises(ValueError):
        lifecycle.load_prepared(tmp_path / 'assets' / 'manifest.json')


def test_source_rows_per_version():
    assert profiles.source_hashes(campaign.CAMPAIGN_031_PROFILE) == {
        **base8.SOURCE_SHA, **init_member.SOURCE_ADDITIONS, **profiler_member.SOURCE_ADDITIONS,
        **termination_member.SOURCE_ADDITIONS}
    assert profiles.source_hashes(campaign.CAMPAIGN_030_PROFILE) == {
        **profiles.source_hashes(init_release.PROFILE), **campaign.RELEASE030_LIFECYCLE_ROWS, **campaign.RELEASE030_LOADER_ROWS,
        **release_observation.PROFILER_ROWS}
    assert profiles.public_commit(campaign.CAMPAIGN_030_PROFILE) == release.COMMIT


@pytest.mark.parametrize('profile', BOTH)
def test_members_stack_on_one_private_base(tmp_path, monkeypatch, profile):
    lifecycle.prepare_assets(tmp_path / 'assets', REPOSITORY, profile=profile)
    root = tmp_path / 'guard-lifecycle'
    shutil.copytree(tmp_path / 'assets', root)
    monkeypatch.setattr(campaign, 'ROOT', str(root))
    base = campaign._private_base(profile)
    assert (base.PROFILE, base.SCHEMA) == (profile, campaign.PROFILES[profile])
    assert base.__file__ == str(root) + '/guard_lifecycle_sensor.py'
    assert base.SOURCE_SHA == profiles.source_hashes(profile)
    observations = {cls.__name__ for cls in inspect.getmro(base.Observer)}
    assert {'InitializationObservation', 'ProfilerObservation', 'DeliveryObservation'} <= observations
    # REQ-12 output delivery points (2026-12-07) over the base add_request point, both variants.
    assert base.POINTS[delivery_member.MODULE]['RequestOutputCollector'] == ('put', 'get', 'get_nowait')
    # Only 0.31.0 carries the termination body observation; both write checkpoints.
    assert ('TerminationObservation' in observations) is (profile == campaign.CAMPAIGN_031_PROFILE)
    assert 'CheckpointWriterMixin' in {cls.__name__ for cls in inspect.getmro(base.Writer)}
    if profile == campaign.CAMPAIGN_030_PROFILE:
        assert base.COMMIT == release.COMMIT


def test_rendered_source_fixes_the_variant():
    for profile in BOTH:
        raw = campaign.render_source(profile)
        assert raw.startswith(Path(campaign.__file__).read_bytes()) and f"VARIANT = {profile!r}".encode() in raw
        assert profiles.asset_supported(profile, raw)
    with pytest.raises(ValueError, match='^CAMPAIGN_LIFECYCLE_PROFILE_UNAVAILABLE$'):
        campaign.render_source('vllm-native-lifecycle-metadata/23')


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


def test_030_consumers_accept_the_composite():
    from guard.executors.kubernetes_request_termination import KubernetesRequestTerminationExecutor
    assert campaign.CAMPAIGN_030_PROFILE in KubernetesRequestTerminationExecutor.supported_native_profiles
    from guard.adapters import vllm_termination_projection as projection23
    assert campaign.CAMPAIGN_030_PROFILE not in projection23.TERMINATION_PROFILES  # no native23 rows on 0.30.0
