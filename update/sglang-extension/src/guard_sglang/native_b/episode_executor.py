"""SGLang OBS02 configuration archive -> original Guard EvidenceDraft API.

No remote or new engine execution. Original component requirements and missing
observations remain; a valid archive is not a successful normal/challenge run.
Main selects this implementation explicitly via its additive provider only.
"""
from copy import deepcopy
from pathlib import Path
from guard.executors.base import DraftArtifact,EvidenceDraft
from guard.models import DataOrigin,ExecStatus,canonical_json,sha256_hex
from guard.core.select import check_policy_value
from . import parser_evidence,supply,startup_inputs,episode_files
from .artifact_observation import digest

IMPLEMENTATION='sglang-owned-configuration-episode-archive-v1'
POLICY_KEYS=('observation_state_required_components','profiler_backend_kind','profiler_required_ranks')
SCOPE_KEYS=('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','policy_sha256','normal_launch_plan_sha256')


class ConfigurationEpisodeExecutor:
    name='observation_state'
    version='0.1.0+sglang-configuration-episode'
    implementation=IMPLEMENTATION
    receipt_name='episode-receipt.json'
    artifact_directory='configuration-episode-originals'
    partial_reason='SGLANG_CONFIGURATION_EPISODE_SCOPE_PARTIAL'
    private_output_reason='SGLANG_CONFIGURATION_EPISODE_PRIVATE_OUTPUT_UNAVAILABLE'

    def __init__(self,payloads,*,receipt_sha256,expected_scope,policy_values_sha256):
        parser_evidence._limits(payloads)
        if (type(expected_scope) is not dict or set(expected_scope)!=set(SCOPE_KEYS)
                or expected_scope['version'] not in ('0.5.22','0.5.23')
                or any(not digest(value) for key,value in expected_scope.items() if key!='version')
                or not digest(policy_values_sha256)):
            raise ValueError('SGLANG_EPISODE_EXECUTOR_SCOPE_UNVERIFIED')
        self.payloads=dict(payloads);self.receipt_sha256=receipt_sha256
        self.expected_scope=deepcopy(expected_scope);self.policy_values_sha256=policy_values_sha256

    def prepare(self,check,env,values):
        if (check.id!='OBS-02' or check.executor!=self.name or env.engine.name!='sglang'
                or {param.key for param in check.policy_params}!=set(POLICY_KEYS)
                or env.engine.version!=self.expected_scope['version'] or not env.hash_ok()
                or env.ref().sha256!=self.expected_scope['environment_sha256']
                or (env.model.id,env.model.revision)!=(startup_inputs.MODEL,startup_inputs.REVISION)):
            raise ValueError('SGLANG_EPISODE_EXECUTOR_SELECTION_UNVERIFIED')
        if type(values) is not dict or any(key not in values for key in POLICY_KEYS):
            raise ValueError('SGLANG_EPISODE_EXECUTOR_POLICY_MISSING')
        policy={key:values[key] for key in POLICY_KEYS}
        for param in check.policy_params:
            if param.key not in policy:raise ValueError('SGLANG_EPISODE_EXECUTOR_POLICY_UNVERIFIED')
            check_policy_value(check.id,param.key,param.type,policy[param.key])
        if sha256_hex(canonical_json(policy))!=self.policy_values_sha256:
            raise ValueError('SGLANG_EPISODE_EXECUTOR_POLICY_CHANGED')
        replay=self._replay()
        review=replay['review']
        if review['data_origin']!='EXAMPLE' or any(review.get(key)!=value for key,value in self.expected_scope.items()):
            raise ValueError('SGLANG_EPISODE_EXECUTOR_ARCHIVE_SCOPE_UNVERIFIED')
        observations=deepcopy(replay['observations'])
        missing=set(observations['activation_missing']['value'])
        missing.update({'selected_original_component_state_policy_not_fully_observed',
            'profiler_registration_backend_export_and_resource_state_where_required'})
        observations['activation_missing']['value']=sorted(missing)
        return {'review':review,'observations':observations,'policy_values_sha256':self.policy_values_sha256,
            'required_component_count':len(policy['observation_state_required_components']),
            'archive_original_count':len(self.payloads),'whole_check_verified':False}

    def _replay(self):
        return parser_evidence.replay_configuration_episode_files(self.payloads,receipt_sha256=self.receipt_sha256)

    def _persist(self,workdir):
        directory=Path(workdir)/self.artifact_directory
        supply.write_assets_bundle({self.receipt_name:self.payloads[self.receipt_name]},
            {key:value for key,value in self.payloads.items() if key!=self.receipt_name},directory)
        return [DraftArtifact(name=name,path=directory/name,collector=self.implementation) for name in sorted(self.payloads)]

    def run(self,check,env,values,adapter,workdir):
        prepared=self.prepare(check,env,values)
        Path(workdir).mkdir(parents=True,exist_ok=True)
        reason=self.partial_reason;artifacts=[]
        try:artifacts=self._persist(workdir)
        except ValueError as error:
            if str(error)!='SGLANG_SUPPLY_PRIVATE_OUTPUT_REQUIRES_POSIX':raise
            reason=self.private_output_reason
            prepared['observations']['activation_missing']['value'].append('protected_episode_originals_not_persisted')
            prepared['observations']['activation_missing']['value'].sort()
        return EvidenceDraft(status=ExecStatus.ABORTED,data_origin=DataOrigin.EXAMPLE,
            normal_control={'attempted':False,'succeeded':None},observations=prepared['observations'],artifacts=artifacts,
            config={'implementation':self.implementation,'receipt_sha256':self.receipt_sha256,
                'expected_scope':deepcopy(self.expected_scope),'policy_values_sha256':self.policy_values_sha256,
                'new_live_execution':False,'originals_persisted':bool(artifacts),'whole_check_verified':False},abort_reason=reason)


def configuration_episode_factory(config):
    if type(config) is not dict:raise ValueError('SGLANG_EPISODE_EXECUTOR_CONFIG_UNVERIFIED')
    section=config.get('observation_state')
    settings=section.get('configuration_episode') if type(section) is dict else None
    if (type(settings) is not dict or set(settings)!={'directory','receipt_sha256','expected_scope','policy_values_sha256'}
            or type(settings['directory']) is not str or not settings['directory']):
        raise ValueError('SGLANG_EPISODE_EXECUTOR_CONFIG_UNVERIFIED')
    captured=episode_files.read_configuration_episode_directory(settings['directory'],receipt_sha256=settings['receipt_sha256'])
    return ConfigurationEpisodeExecutor(captured['payloads'],receipt_sha256=settings['receipt_sha256'],
        expected_scope=settings['expected_scope'],policy_values_sha256=settings['policy_values_sha256'])
