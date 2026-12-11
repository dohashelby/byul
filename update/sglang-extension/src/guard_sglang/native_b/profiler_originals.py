"""Replay exact passive profiler/trace originals through existing Guard ABI.

No control endpoint, profiler/backend, engine or GPU API is invoked. Returned
manager calls, parseable traces and the supplied actor FD scan retain their
existing partial qualifications. They never establish backend/device release.
"""
from copy import deepcopy
import re
from guard.models import DataOrigin,canonical_json,sha256_hex
from . import live,profiler,profiler_session,profiler_trace,startup_inputs
from .config_replay import _original,MAX_ENVELOPE
from .config_executor import ConfigUseReplayExecutor
from .recording import _hash


def replay_profiler_trace_originals(*,receipt_raw,receipt_sha256,envelope_raw,envelope_sha256,
        trace_config_raw,trace_config_sha256,trace_envelope_raw,trace_envelope_sha256,
        reader_template,asset_inventory_template,environment_ref,target_sha256,binding_sha256,capture_attempt_sha256):
    receipt=_original(receipt_raw,receipt_sha256,262144)
    envelope=_original(envelope_raw,envelope_sha256,MAX_ENVELOPE)
    config=_original(trace_config_raw,trace_config_sha256,16384)
    trace_envelope=_original(trace_envelope_raw,trace_envelope_sha256,MAX_ENVELOPE)
    if (not _hash(capture_attempt_sha256) or type(environment_ref) is not dict
            or receipt.get('version')!=config.get('version') or receipt.get('session')!=config.get('session')
            or config.get('environment_sha256')!=environment_ref.get('sha256')
            or config.get('target_sha256')!=target_sha256 or config.get('binding_sha256')!=binding_sha256
            or config.get('attempt_sha256')!=capture_attempt_sha256):
        raise ValueError('SGLANG_PROFILER_ORIGINAL_SCOPE_UNVERIFIED')
    recipe=live.live_capture_contract(receipt,reader_template=reader_template,
        asset_inventory_template=asset_inventory_template,environment_ref=environment_ref,
        target_sha256=target_sha256,binding_sha256=binding_sha256,data_origin='EXAMPLE')
    if recipe['frame']['component']!='profiler':raise ValueError('SGLANG_PROFILER_ORIGINAL_SLOT_UNVERIFIED')
    native=recipe['project'](envelope)
    # Always check the fixed trace recipe and independent packet, including
    # when native collection is unusable. Never suppress source/scope errors.
    trace=profiler_trace.trace_metadata_contract(config)['project'](trace_envelope)
    gaps=set(native['collection_gaps'])|set(trace['collection_gaps'])
    correspondence=None
    if native['collection_usable']:
        if receipt['schema']==profiler.SESSION_SCHEMA:
            correspondence=profiler_session.correlate_session_trace(native,receipt,trace_envelope,
                trace_config=config,environment_ref=environment_ref,target_sha256=target_sha256,
                capture_attempt_sha256=capture_attempt_sha256)
        else:
            correspondence=profiler_trace.correlate_profiler_trace(native,trace,
                environment_ref=environment_ref,target_sha256=target_sha256)
        observations=deepcopy(correspondence['observations'])
    else:
        gaps.add('original_native_capture_not_eligible_for_profiler_analysis')
        observations={'activation_steps':{'value':[],'collected':True},
            'activation_violations':{'value':None,'collected':False},
            'activation_missing':{'value':[],'collected':True},
            'activation_scope_complete':{'value':False,'collected':True}}
    # Independent, well-formed trace facts survive optional collection failure.
    # Their own eligibility and gaps remain explicit; no synthetic native stop.
    observations['activation_steps']['value'].append({'step':'profiler-original-byte-collection',
        'native_collection_usable':native['collection_usable'],'trace_collection':deepcopy(trace),
        'source_or_export_call_to_exact_file_lineage_verified':False,
        'actual_backend_collection_ended_verified':False,'gpu_resource_release_verified':False})
    observations['activation_missing']['value']=sorted(set(observations['activation_missing']['value'])|gaps)
    return {'schema':'guard-sglang-profiler-trace-original-replay/1','version':receipt['version'],
        'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,'binding_sha256':binding_sha256,
        'capture_attempt_sha256':capture_attempt_sha256,'data_origin':'EXAMPLE',
        'original_sha256':{'receipt':receipt_sha256,'envelope':envelope_sha256,
            'trace_config':trace_config_sha256,'trace_envelope':trace_envelope_sha256},
        'native_capture':native,'trace_capture':trace,'correspondence':correspondence,
        'analysis_available':correspondence is not None,'collection_gaps':sorted(gaps),'observations':observations,
        'actual_backend_collection_ended_verified':False,'actual_trace_finalization_verified':False,
        'gpu_resource_release_verified':False,'whole_check_verified':False}


class ProfilerTraceOriginalExecutor(ConfigUseReplayExecutor):
    name='profiler_observation'
    implementation='sglang-owned-profiler-trace-originals-v1'
    version='0.1.0+sglang-profiler-trace-originals'
    artifact_schema='guard-sglang-profiler-trace-original-artifacts/1'
    artifact_name='profiler-trace-originals.json'
    artifact_directory='profiler-trace-originals'
    reason_prefix='SGLANG_PROFILER_TRACE'
    persistence_gap='protected_profiler_trace_originals_not_persisted'
    missing_observation='activation_missing'
    policy_keys=frozenset({'profiler_backend_kind','profiler_required_ranks','profiler_case',
        'profiler_control_scope','profiler_control_owner_ref'})

    def __init__(self,**inputs):
        required={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256','trace_config_raw','trace_config_sha256',
            'trace_envelope_raw','trace_envelope_sha256','reader_template','asset_inventory_template','environment_ref',
            'target_sha256','binding_sha256','capture_attempt_sha256','policy_values_sha256'}
        if set(inputs)!=required or not _hash(inputs['policy_values_sha256']):
            raise ValueError('SGLANG_PROFILER_ORIGINAL_EXECUTOR_INPUT_UNVERIFIED')
        self.inputs=deepcopy(inputs)

    def prepare(self,check,env,values):
        if (check.id!='LIF-14' or check.executor!=self.name or env.engine.name!='sglang'
                or {p.key for p in check.policy_params}!=self.policy_keys
                or env.engine.version not in ('0.5.22','0.5.23') or not env.hash_ok()
                or env.ref().model_dump(mode='json')!=self.inputs['environment_ref']
                or (env.model.id,env.model.revision)!=(startup_inputs.MODEL,startup_inputs.REVISION)):
            raise ValueError('SGLANG_PROFILER_ORIGINAL_EXECUTOR_SELECTION_UNVERIFIED')
        from guard.core.select import check_policy_value
        if type(values) is not dict or not self.policy_keys<=set(values):
            raise ValueError('SGLANG_PROFILER_ORIGINAL_POLICY_MISSING')
        policy={k:values[k] for k in self.policy_keys}
        for param in check.policy_params:check_policy_value(check.id,param.key,param.type,policy[param.key])
        # Passive replay has no live-control window or authority. Upstream's
        # full control normalizer requires those independent live inputs; do
        # not fabricate them to call it, or infer permission from a replay.
        owner=policy['profiler_control_owner_ref']
        if (policy['profiler_backend_kind']!='torch' or policy['profiler_case']!='normal'
                or policy['profiler_required_ranks']!=['0']
                or policy['profiler_control_scope']!='dedicated-owned-profiler'
                or type(owner) is not str or not 3<=len(owner)<=512
                or any(ord(c)<32 or ord(c)==127 for c in owner)
                or re.fullmatch(r'(?:[A-Za-z][A-Za-z0-9+.-]*:[^\s]+|[A-Z][A-Z0-9_]*-[A-Za-z0-9][^\s]*)',owner) is None
                or sha256_hex(canonical_json(policy))!=self.inputs['policy_values_sha256']):
            raise ValueError('SGLANG_PROFILER_ORIGINAL_POLICY_SCOPE_UNVERIFIED')
        result=replay_profiler_trace_originals(**{k:v for k,v in self.inputs.items() if k!='policy_values_sha256'})
        if result['version']!=env.engine.version:raise ValueError('SGLANG_PROFILER_ORIGINAL_EXECUTOR_VERSION_UNVERIFIED')
        result['policy_values_sha256']=self.inputs['policy_values_sha256']
        result['policy_declaration_is_actual_authorization_or_backend_proof']=False
        return result

    def _originals(self):
        return {name:self.inputs[name] for name in ('receipt_raw','envelope_raw','trace_config_raw',
            'trace_envelope_raw','reader_template','asset_inventory_template')}


def profiler_trace_original_factory(config):
    """Selected Guard config -> existing protected profiler original reader.

    Scope and policy digest come from the current caller, never a saved
    review. The executor repeats original source/actor/session/trace checks.
    This factory performs no control request, engine import or device call.
    """
    section=config.get('profiler_observation') if type(config) is dict else None
    settings=section.get('trace_originals') if type(section) is dict else None
    required={'directory','manifest_sha256','environment_ref','target_sha256','binding_sha256',
        'capture_attempt_sha256','policy_values_sha256'}
    if (type(settings) is not dict or set(settings)!=required
            or type(settings['directory']) is not str or not settings['directory']):
        raise ValueError('SGLANG_PROFILER_ORIGINAL_FACTORY_CONFIG_UNVERIFIED')
    from .original_inputs import make_original_executor
    return make_original_executor(kind='profiler_trace',**deepcopy(settings))
