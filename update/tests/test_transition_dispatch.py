"""Transition dispatch callback stays opt-in in the prepared engine callback assets."""
from guard.collectors import engine_callbacks


def test_prepared_assets_keep_dispatch_observation_opt_in(tmp_path):
    manifest = engine_callbacks.prepare_assets(tmp_path / 'on', transition_dispatches=True)
    assert manifest['transition_dispatches'] is True
    assert 'guard_engine_callbacks/vllm_transition_dispatch_callback.py' in manifest['assets']
    assert engine_callbacks.prepare_assets(tmp_path / 'off')['transition_dispatches'] is False
