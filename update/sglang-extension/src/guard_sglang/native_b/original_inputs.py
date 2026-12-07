"""Explicit selected originals -> existing B executors, without execution.

Scope/policy/check/key inputs come from the current caller, never a saved
review. Constructor inputs can contain the original in-memory private key;
they are internal and must not be printed, JSON-exported or persisted by a
generic caller. Existing executors retain their own protected artifact rules.
"""
from copy import deepcopy
from guard.models import canonical_json
from guard.runtime.bounded import strict_json
from . import original_bundle
from .recording import _hash


def original_executor_inputs(*,kind,manifest_sha256,environment_ref,target_sha256,binding_sha256,
        capture_attempt_sha256,payloads=None,directory=None,check_id=None,policy_values_sha256=None,private_key_raw=None,expected_renderer_source_sha256=None,
        expected_extension_sha256=None,expected_package_version=None):
    if kind=='plugin_actor':
        raise ValueError('SGLANG_PLUGIN_DEDICATED_ORIGINAL_FACTORY_REQUIRED')
    original_bundle._format(kind) # fixed supported kinds; no archive-selected class
    if (not _hash(manifest_sha256) or not _hash(target_sha256) or not _hash(binding_sha256)
            or not _hash(capture_attempt_sha256) or type(environment_ref) is not dict
            or set(environment_ref)!={'id','kind','revision','sha256'}
            or any(type(environment_ref[k]) is not str or not environment_ref[k] for k in ('id','kind'))
            or type(environment_ref['revision']) is not int or environment_ref['revision']<1
            or not _hash(environment_ref['sha256']) or (payloads is None)==(directory is None)):
        raise ValueError('SGLANG_ORIGINAL_FACTORY_SCOPE_OR_SOURCE_REQUIRED')
    if kind=='consumption':
        from .consumption_replay import CHECKS
        if type(check_id) is not str or check_id not in CHECKS:
            raise ValueError('SGLANG_ORIGINAL_FACTORY_CHECK_REQUIRED')
    elif check_id is not None:raise ValueError('SGLANG_ORIGINAL_FACTORY_CHECK_UNEXPECTED')
    if kind in ('profiler_trace','renderer_consumption','reader_trial','worker_reader'):
        if not _hash(policy_values_sha256):raise ValueError('SGLANG_ORIGINAL_FACTORY_POLICY_PIN_REQUIRED')
    elif policy_values_sha256 is not None:raise ValueError('SGLANG_ORIGINAL_FACTORY_POLICY_PIN_UNEXPECTED')
    if kind=='renderer_consumption':
        if not _hash(expected_renderer_source_sha256):raise ValueError('SGLANG_ORIGINAL_FACTORY_RENDERER_SOURCE_REQUIRED')
    elif expected_renderer_source_sha256 is not None:raise ValueError('SGLANG_ORIGINAL_FACTORY_RENDERER_SOURCE_UNEXPECTED')
    if kind in ('reader_trial','worker_reader'):
        if (not _hash(expected_extension_sha256) or type(expected_package_version) is not str
                or not 0<len(expected_package_version)<=128):raise ValueError('SGLANG_ORIGINAL_FACTORY_NATIVE_SELECTION_REQUIRED')
    elif expected_extension_sha256 is not None or expected_package_version is not None:
        raise ValueError('SGLANG_ORIGINAL_FACTORY_NATIVE_SELECTION_UNEXPECTED')
    if kind=='cache_artifacts':
        if type(private_key_raw) is not bytes or not 0<len(private_key_raw)<=65536:
            raise ValueError('SGLANG_ORIGINAL_FACTORY_ORIGINAL_KEY_REQUIRED')
    elif private_key_raw is not None:raise ValueError('SGLANG_ORIGINAL_FACTORY_KEY_UNEXPECTED')
    restored=(original_bundle.restore_replay_original_payloads(payloads,kind=kind,manifest_sha256=manifest_sha256)
        if payloads is not None else original_bundle.read_replay_original_bundle(directory,kind=kind,manifest_sha256=manifest_sha256))
    raw=restored['originals'];hashes=restored['original_sha256']
    inputs={k:raw[k] for k in ('reader_template','asset_inventory_template')}
    inputs.update(environment_ref=deepcopy(environment_ref),target_sha256=target_sha256,
        binding_sha256=binding_sha256,capture_attempt_sha256=capture_attempt_sha256)
    pairs=['receipt','envelope']
    if kind=='config_use':pairs.append('approved')
    if kind=='cache_artifacts':pairs+=['artifact_config','artifact_envelope']
    if kind=='profiler_trace':pairs+=['trace_config','trace_envelope']
    if kind=='reader_trial':pairs+=['trial_config','trial_envelope']
    if kind=='worker_reader':
        from .reader_worker_originals import PAIRS
        pairs+=list(PAIRS)
    for name in pairs:
        inputs[name+'_raw']=raw[name+'_raw'];inputs[name+'_sha256']=hashes[name+'_raw']
    for prefix,slot in ([('stage_','stage_bundle')] if kind in ('config_use','reader_trial','worker_reader') else
            [('stage_bundle_','stage_bundle'),('reader_bundle_','reader_bundle')] if kind=='consumption' else []):
        if prefix+'receipt_raw' not in raw:continue
        inputs[slot]={}
        for name in ('receipt','envelope'):
            inputs[slot][name+'_raw']=raw[prefix+name+'_raw']
            inputs[slot][name+'_sha256']=hashes[prefix+name+'_raw']
    if kind=='worker_reader' and 'status_records_raw' in raw:
        inputs['status_bundle']={}
        for name in ('records','final','envelope'):
            inputs['status_bundle'][name+'_raw']=raw['status_'+name+'_raw']
            inputs['status_bundle'][name+'_sha256']=hashes['status_'+name+'_raw']
    if kind in ('config_use','consumption') and 'decision_source_probe_config_raw' in raw:
        from .config_approval_originals import PAIRS,LIMITS
        selected={}
        for name in PAIRS:
            selected[name+'_raw']=raw['decision_source_'+name+'_raw']
            selected[name+'_sha256']=hashes['decision_source_'+name+'_raw']
        limits=strict_json(raw['decision_source_limits'],limit=4096)
        if type(limits) is not dict or set(limits)!=set(LIMITS):raise ValueError('SGLANG_CONFIG_SOURCE_ORIGINAL_LIMITS_UNVERIFIED')
        selected.update(limits);inputs['decision_source_bundle']=selected
    if 'decision_policy' in raw:
        value=strict_json(raw['decision_policy'],limit=65536)
        if type(value) is not dict or canonical_json(value)!=raw['decision_policy']:
            raise ValueError('SGLANG_ORIGINAL_FACTORY_DECISION_POLICY_UNVERIFIED')
        inputs['decision_policy']=value
    if kind=='consumption':inputs['check_id']=check_id
    if kind in ('profiler_trace','renderer_consumption','reader_trial','worker_reader'):inputs['policy_values_sha256']=policy_values_sha256
    if kind=='renderer_consumption':inputs['expected_renderer_source_sha256']=expected_renderer_source_sha256
    if kind in ('reader_trial','worker_reader'):inputs.update(expected_extension_sha256=expected_extension_sha256,expected_package_version=expected_package_version)
    if kind=='cache_artifacts':inputs['private_key_raw']=private_key_raw
    # The downstream exact consumer still revalidates every original source,
    # receipt/key, actor, target and policy. No current scope is rewritten into
    # a stored original, and no stored assessment/approval is imported here.
    return inputs


def make_original_executor(**inputs):
    prepared=original_executor_inputs(**inputs)
    from .config_executor import ConfigUseReplayExecutor
    from .consumption_executor import ConsumptionOriginalExecutor
    from .cache_artifacts import CacheArtifactOriginalExecutor
    from .profiler_originals import ProfilerTraceOriginalExecutor
    from .renderer_originals import RendererOriginalExecutor
    from .reader_originals import ReaderTrialOriginalExecutor
    from .reader_worker_originals import WorkerReaderOriginalExecutor
    cls={'config_use':ConfigUseReplayExecutor,'consumption':ConsumptionOriginalExecutor,
        'cache_artifacts':CacheArtifactOriginalExecutor,'profiler_trace':ProfilerTraceOriginalExecutor,'renderer_consumption':RendererOriginalExecutor,'reader_trial':ReaderTrialOriginalExecutor,'worker_reader':WorkerReaderOriginalExecutor}[inputs['kind']]
    return cls(**prepared)
