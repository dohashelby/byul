"""Opt-in named profiler session in the existing main combined bootstrap (EXAMPLE).

The session overlay only wraps the already pinned legacy observer; no engine,
GPU, control endpoint or /guard-lifecycle mount is used in these tests.
"""
from copy import deepcopy

import pytest

from guard_sglang.native_c import sglang_combined_preparation as combined
from guard_sglang.native_c import sglang_profiler_preparation as profiler


def test_default_profiler_assets_stay_legacy_and_byte_identical():
    assets, receipt = profiler.candidate_session('0.5.23')
    assert 'guard_profiler_session_sensor.py' not in assets
    assert b"'guard_lifecycle_sensor.py'" in assets['bootstrap.py']
    assert 'session_identity_requested' not in receipt
    assert receipt['profile'] == 'sglang-native-profiler-metadata/1'
    profiler.validate_session(receipt)


def test_opt_in_named_profile_assets_select_the_session_overlay():
    assets, receipt = profiler.candidate_session('0.5.23', session_identity=True)
    assert assets['guard_profiler_session_sensor.py']
    assert assets['guard_lifecycle_sensor.py']
    assert b"raw['guard_profiler_session_sensor.py']" in assets['bootstrap.py']
    assert b"'guard_lifecycle_sensor.py':" in assets['bootstrap.py']
    assert receipt['session_identity_requested'] is True
    assert receipt['profile'] == profiler.SESSION_PROFILE
    assert receipt['assets']['guard_profiler_session_sensor.py']['sha256'] == profiler.SESSION_SENSOR_SHA256
    profiler.validate_session(receipt)
    changed = deepcopy(receipt)
    changed['assets'].pop('guard_profiler_session_sensor.py')
    with pytest.raises(ValueError, match='SESSION_UNVERIFIED'):
        profiler.validate_session(changed)
    changed = deepcopy(receipt)
    changed['session_identity_requested'] = False
    with pytest.raises(ValueError, match='SESSION_UNVERIFIED'):
        profiler.validate_session(changed)


@pytest.mark.parametrize('bad', [None, 0, 1, 'true'])
def test_opt_in_is_explicit_boolean(bad):
    with pytest.raises(ValueError, match='SESSION_MODE_INVALID'):
        profiler.candidate_session('0.5.23', session_identity=bad)


def test_combined_bootstrap_carries_the_named_session_without_changing_default():
    default = combined.candidate_session('0.5.23')[2]
    assert 'profiler_session_identity_integrated' not in default
    assets, _, receipt = combined.candidate_session('0.5.23',
        include_profiler_session_identity=True)
    assert receipt['profiler_session_identity_integrated'] is True
    assert receipt['profiler']['session_identity_requested'] is True
    assert 'guard_profiler_session_sensor.py' in assets
    assert 'guard_profiler_session_sensor.py' in receipt['assets']
    combined.validate_session(receipt)
    changed = deepcopy(receipt)
    changed['profiler']['session_identity_requested'] = False
    with pytest.raises(ValueError, match='COMBINED_SESSION_UNVERIFIED'):
        combined.validate_session(changed)
    changed = deepcopy(receipt)
    changed['profiler_session_identity_integrated'] = False
    with pytest.raises(ValueError, match='COMBINED_SESSION_UNVERIFIED'):
        combined.validate_session(changed)
