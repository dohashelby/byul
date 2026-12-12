"""Closed actual plugin-actor originals -> existing private Guard ABI.

No discovery, import, plugin invocation, bootstrap control or source/actor
qualification is fabricated. Stored reviews are inert and never replay input.
"""
from copy import deepcopy
from guard.models import DataOrigin,canonical_json,sha256_hex
from . import config_replay,plugin_selection,parser_evidence,startup_inputs
from .config_executor import ConfigUseReplayExecutor
from .recording import _hash

PAIRS=('preparation','envelope','records')
SELECTED=('target_sha256','binding_sha256','capture_attempt_sha256','selected_policy_sha256','normal_launch_plan_sha256')


def replay_plugin_actor_originals(*,preparation_raw,preparation_sha256,envelope_raw,envelope_sha256,
        records_raw,records_sha256,environment_ref,target_sha256,binding_sha256,capture_attempt_sha256,
        selected_policy_sha256,normal_launch_plan_sha256):
    preparation=config_replay._original(preparation_raw,preparation_sha256,262144)
    envelope=config_replay._original(envelope_raw,envelope_sha256,2097152)
    if (type(environment_ref) is not dict or not _hash(environment_ref.get('sha256'))
            or any(not _hash(v) for v in (target_sha256,binding_sha256,capture_attempt_sha256,
                selected_policy_sha256,normal_launch_plan_sha256))
            or preparation.get('environment_sha256')!=environment_ref['sha256']
            or preparation.get('target_sha256')!=target_sha256 or preparation.get('binding_sha256')!=binding_sha256
            or preparation.get('attempt_sha256')!=capture_attempt_sha256
            or preparation.get('policy_sha256')!=selected_policy_sha256
            or preparation.get('normal_launch_plan_sha256')!=normal_launch_plan_sha256
            or type(records_raw) is not bytes or not 0<len(records_raw)<=2097152
            or not _hash(records_sha256) or sha256_hex(records_raw)!=records_sha256
            or 'records_raw' in envelope or envelope.get('data_origin')!='EXAMPLE'):
        raise ValueError('SGLANG_PLUGIN_ORIGINAL_SELECTION_UNVERIFIED')
    envelope['records_raw']=records_raw
    # Reuse exact existing current source, actual actor, clock, target,
    # transport and natural plugin call validation. No CLI call is required
    # from a worker-like actor, and its PID/name never grants a worker role.
    value=plugin_selection.plugin_selection_evidence_inputs(envelope,preparation=preparation,
        collection_kind='source_actor')
    usable=value['review']['original_actor_collection_review']['collection_usable']
    observations=deepcopy(value['observations'])
    observations.setdefault('supply_boot_change',{'value':None,'collected':False})
    return {'schema':'guard-sglang-plugin-actor-original-replay/1','version':preparation['version'],
        'data_origin':'EXAMPLE','environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,
        'binding_sha256':binding_sha256,'capture_attempt_sha256':capture_attempt_sha256,
        'original_sha256':{'preparation':preparation_sha256,'envelope':envelope_sha256,'records':records_sha256},
        'analysis_available':usable,'analysis':value['review'],'observations':observations,
        'actual_plugin_or_worker_effect_verified':False,'whole_check_verified':False}


class PluginActorOriginalExecutor(ConfigUseReplayExecutor):
    version='0.1.0+sglang-plugin-actor-originals'
    implementation='sglang-owned-plugin-actor-originals-v1'
    artifact_schema='guard-sglang-plugin-actor-replay-artifacts/1'
    artifact_name='plugin-actor-originals.json'
    artifact_directory='plugin-actor-originals'
    reason_prefix='SGLANG_PLUGIN_ACTOR'
    persistence_gap='protected_plugin_actor_originals_not_persisted'

    def __init__(self,**original_inputs):
        fields={n+s for n in PAIRS for s in ('_raw','_sha256')}|{'environment_ref',*SELECTED}
        if set(original_inputs)!=fields:raise ValueError('SGLANG_PLUGIN_EXECUTOR_INPUT_UNVERIFIED')
        self.inputs=deepcopy(original_inputs)

    def prepare(self,check,env,values):
        if (check.id!='SUP-10' or check.executor!=self.name or check.policy_params
                or env.engine.name!='sglang' or env.engine.version not in ('0.5.22','0.5.23') or not env.hash_ok()
                or env.ref().model_dump(mode='json')!=self.inputs['environment_ref']
                or (env.model.id,env.model.revision)!=(startup_inputs.MODEL,startup_inputs.REVISION)):
            raise ValueError('SGLANG_PLUGIN_EXECUTOR_SELECTION_UNVERIFIED')
        value=replay_plugin_actor_originals(**self.inputs)
        if value['version']!=env.engine.version:raise ValueError('SGLANG_PLUGIN_EXECUTOR_VERSION_UNVERIFIED')
        return value

    def _originals(self):
        return {name+'_raw':self.inputs[name+'_raw'] for name in PAIRS}


def plugin_actor_original_factory(*,manifest_sha256,environment_ref,target_sha256,binding_sha256,
        capture_attempt_sha256,selected_policy_sha256,normal_launch_plan_sha256,payloads=None,directory=None):
    """Explicit trusted code entry; no archive-selected executor/module/class."""
    from . import original_bundle
    if (payloads is None)==(directory is None):raise ValueError('SGLANG_PLUGIN_ORIGINAL_SOURCE_REQUIRED')
    restored=(original_bundle.restore_replay_original_payloads(payloads,kind='plugin_actor',manifest_sha256=manifest_sha256)
        if payloads is not None else original_bundle.read_replay_original_bundle(directory,kind='plugin_actor',manifest_sha256=manifest_sha256))
    originals=restored['originals'];hashes=restored['original_sha256'];inputs={}
    for name in PAIRS:
        inputs[name+'_raw']=originals[name+'_raw'];inputs[name+'_sha256']=hashes[name+'_raw']
    return PluginActorOriginalExecutor(**inputs,environment_ref=deepcopy(environment_ref),target_sha256=target_sha256,
        binding_sha256=binding_sha256,capture_attempt_sha256=capture_attempt_sha256,
        selected_policy_sha256=selected_policy_sha256,normal_launch_plan_sha256=normal_launch_plan_sha256)
