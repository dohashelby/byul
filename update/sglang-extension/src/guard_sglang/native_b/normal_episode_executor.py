"""Opt-in normal-start archive -> original Guard draft, policy and IO gates."""
from . import normal_episode,episode_files
from .episode_executor import ConfigurationEpisodeExecutor

IMPLEMENTATION='sglang-owned-normal-startup-episode-archive-v1'


class NormalStartupEpisodeExecutor(ConfigurationEpisodeExecutor):
    version='0.1.0+sglang-normal-startup-episode'
    implementation=IMPLEMENTATION
    receipt_name=normal_episode.RECEIPT
    artifact_directory='normal-startup-episode-originals'
    partial_reason='SGLANG_NORMAL_STARTUP_EPISODE_SCOPE_PARTIAL'
    private_output_reason='SGLANG_NORMAL_STARTUP_EPISODE_PRIVATE_OUTPUT_UNAVAILABLE'

    def _replay(self):
        return normal_episode.replay_normal_startup_files(self.payloads,receipt_sha256=self.receipt_sha256)


def normal_startup_episode_factory(config):
    if type(config) is not dict:raise ValueError('SGLANG_NORMAL_EPISODE_EXECUTOR_CONFIG_UNVERIFIED')
    section=config.get('observation_state')
    settings=section.get('normal_startup_episode') if type(section) is dict else None
    if (type(settings) is not dict or set(settings)!={'directory','receipt_sha256','expected_scope','policy_values_sha256'}
            or type(settings['directory']) is not str or not settings['directory']):
        raise ValueError('SGLANG_NORMAL_EPISODE_EXECUTOR_CONFIG_UNVERIFIED')
    captured=episode_files.read_normal_startup_directory(settings['directory'],receipt_sha256=settings['receipt_sha256'])
    return NormalStartupEpisodeExecutor(captured['payloads'],receipt_sha256=settings['receipt_sha256'],
        expected_scope=settings['expected_scope'],policy_values_sha256=settings['policy_values_sha256'])
