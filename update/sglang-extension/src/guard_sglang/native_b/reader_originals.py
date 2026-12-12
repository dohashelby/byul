"""Exact SUP12 reader/header originals and current selection -> Guard draft.

Reuses native producers, source/actor/transport gates, accounting and private
writer. Header controls remain distinct from actual loader calls, fallback,
content/device consumption and file/network/code effects. No reader is run.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex,DataOrigin
from . import live,reader_trial_analysis as trial,startup_inputs
from .config_replay import _original,MAX_ENVELOPE
from .config_executor import ConfigUseReplayExecutor
from .recording import _hash


def replay_reader_trial_originals(*,receipt_raw,receipt_sha256,envelope_raw,envelope_sha256,
        trial_config_raw,trial_config_sha256,trial_envelope_raw,trial_envelope_sha256,
        reader_template,asset_inventory_template,environment_ref,target_sha256,binding_sha256,
        capture_attempt_sha256,stage_bundle=None):
    if not _hash(capture_attempt_sha256):raise ValueError('SGLANG_READER_ORIGINAL_ATTEMPT_REQUIRED')
    receipt=_original(receipt_raw,receipt_sha256,262144)
    envelope=_original(envelope_raw,envelope_sha256,MAX_ENVELOPE)
    config=_original(trial_config_raw,trial_config_sha256,65536)
    trial_envelope=_original(trial_envelope_raw,trial_envelope_sha256,262144)
    trial.trial.validate_input(config)
    if (config['version']!=receipt.get('version') or config['session']!=receipt.get('session')
            or config['environment_ref']!=environment_ref or config['target_sha256']!=target_sha256
            or config['binding_sha256']!=binding_sha256 or config['attempt_sha256']!=capture_attempt_sha256):
        raise ValueError('SGLANG_READER_ORIGINAL_TRIAL_SCOPE_UNVERIFIED')
    def capture(selected_receipt,selected_envelope,slot):
        recipe=live.live_capture_contract(selected_receipt,reader_template=reader_template,
            asset_inventory_template=asset_inventory_template,environment_ref=environment_ref,
            target_sha256=target_sha256,binding_sha256=binding_sha256,data_origin='EXAMPLE')
        if recipe['frame']['component']!=slot:raise ValueError('SGLANG_READER_ORIGINAL_SLOT_UNVERIFIED')
        return recipe['project'](selected_envelope)
    native=capture(receipt,envelope,'sup12');candidate=trial.project_header_trial(trial_envelope,config=config)
    originals={'receipt':receipt_sha256,'envelope':envelope_sha256,
        'trial_config':trial_config_sha256,'trial_envelope':trial_envelope_sha256}
    stages=None
    if stage_bundle is not None:
        if type(stage_bundle) is not dict or set(stage_bundle)!={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256'}:
            raise ValueError('SGLANG_READER_ORIGINAL_STAGE_BUNDLE_UNVERIFIED')
        r=_original(stage_bundle['receipt_raw'],stage_bundle['receipt_sha256'],262144)
        e=_original(stage_bundle['envelope_raw'],stage_bundle['envelope_sha256'],MAX_ENVELOPE)
        if r.get('version')!=receipt['version']:raise ValueError('SGLANG_READER_ORIGINAL_STAGE_VERSION_UNVERIFIED')
        stages=capture(r,e,'stages')
        originals['stages']={k:stage_bundle[k+'_sha256'] for k in ('receipt','envelope')}
    gaps=set(native['collection_gaps'])|set(candidate['collection_gaps']);analysis=None
    if stages is not None:gaps.update('stages:'+g for g in stages['collection_gaps'])
    if native['collection_usable']:
        analysis=trial.header_trial_evidence_inputs(native,trial_envelope,config=config,environment_ref=environment_ref,
            target_sha256=target_sha256,capture_attempt_sha256=capture_attempt_sha256,
            stages_capture=stages if stages is not None and stages['collection_usable'] else None)
        observations=deepcopy(analysis['observations']);gaps.update(observations['supply_boot_missing']['value'])
    else:
        # The independently verified header record is not discarded because
        # the separate normal-model capture failed. No model/reader join is
        # attempted and no primary source/actor/collection gate is bypassed.
        gaps.add('original_model_reader_capture_not_eligible_for_correspondence')
        observations={'supply_boot_sessions':{'value':[{'step':'native-header-controls','candidate':candidate,
            'normal_reader_implementation_correspondences':[],'trial_record_is_not_normal_model_session':True,
            'normal_model_loader_consumption_verified':False}],'collected':True}}
    for k in ('supply_boot_normal_verified','supply_boot_change_applied','supply_boot_change','supply_boot_violations',
            'supply_boot_native_consumption'):
        observations.setdefault(k,{'value':None,'collected':False})
    gaps.update({'actual_engine_reader_fallback_effects','independent_reader_file_network_code_side_effects',
        'whole_supply_scope'})
    observations.update(supply_boot_missing={'value':sorted(gaps),'collected':True},
        supply_boot_complete={'value':False,'collected':True},supply_boot_record_authenticated={'value':False,'collected':True})
    return {'schema':'guard-sglang-reader-trial-original-replay/1','version':receipt['version'],'data_origin':'EXAMPLE',
        'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,'binding_sha256':binding_sha256,
        'capture_attempt_sha256':capture_attempt_sha256,'original_sha256':originals,'native_capture':native,
        'header_capture':candidate,'stage_capture':stages,'analysis':analysis,'analysis_available':analysis is not None,
        'collection_gaps':sorted(gaps),'observations':observations,'capture_attempt_association_authenticated':False,
        'attempt_source':'Selected original-capture argument, not a native model journal field',
        'new_live_execution':False,'policy_enforcement_verified':False,'whole_check_verified':False}


def validate_reader_selection(check,env,values,*,inputs):
    if (check.id!='SUP-12' or check.executor!=ReaderTrialOriginalExecutor.name or {p.key for p in check.policy_params}!=ReaderTrialOriginalExecutor.policy_keys
            or env.engine.name!='sglang' or env.engine.version not in ('0.5.22','0.5.23') or not env.hash_ok()
            or env.ref().model_dump(mode='json')!=inputs['environment_ref']
            or (env.model.id,env.model.revision)!=(startup_inputs.MODEL,startup_inputs.REVISION)):
        raise ValueError('SGLANG_READER_ORIGINAL_EXECUTOR_SELECTION_UNVERIFIED')
    from guard.core.select import check_policy_value
    if type(values) is not dict or not ReaderTrialOriginalExecutor.policy_keys<=set(values):raise ValueError('SGLANG_READER_ORIGINAL_POLICY_MISSING')
    policy={k:values[k] for k in ReaderTrialOriginalExecutor.policy_keys}
    for param in check.policy_params:check_policy_value(check.id,param.key,param.type,policy[param.key])
    config=_original(inputs['trial_config_raw'],inputs['trial_config_sha256'],65536)
    trial.trial.validate_input(config)
    if (config['supply_allowed_readers']!=policy['supply_allowed_readers']
            or sha256_hex(canonical_json(policy))!=inputs['policy_values_sha256']
            or config['extension_sha256']!=inputs['expected_extension_sha256']
            or config['package_version']!=inputs['expected_package_version']):
        raise ValueError('SGLANG_READER_ORIGINAL_POLICY_OR_NATIVE_SELECTION_UNVERIFIED')
    return config


class ReaderTrialOriginalExecutor(ConfigUseReplayExecutor):
    version='0.1.0+sglang-reader-trial-originals'
    implementation='sglang-owned-reader-trial-originals-v1'
    artifact_schema='guard-sglang-reader-trial-original-artifacts/1'
    artifact_name='reader-trial-originals.json'
    artifact_directory='reader-trial-originals'
    reason_prefix='SGLANG_READER_TRIAL'
    persistence_gap='protected_reader_trial_originals_not_persisted'
    policy_keys=frozenset({'supply_allowed_readers'})

    def __init__(self,**inputs):
        required={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256','trial_config_raw',
            'trial_config_sha256','trial_envelope_raw','trial_envelope_sha256','reader_template','asset_inventory_template',
            'environment_ref','target_sha256','binding_sha256','capture_attempt_sha256','policy_values_sha256',
            'expected_extension_sha256','expected_package_version'}
        if (not required<=set(inputs) or set(inputs)-required-{'stage_bundle'}
                or not _hash(inputs['policy_values_sha256']) or not _hash(inputs['expected_extension_sha256'])
                or type(inputs['expected_package_version']) is not str or not 0<len(inputs['expected_package_version'])<=128):
            raise ValueError('SGLANG_READER_ORIGINAL_EXECUTOR_INPUT_UNVERIFIED')
        self.inputs=deepcopy(inputs)

    def prepare(self,check,env,values):
        validate_reader_selection(check,env,values,inputs=self.inputs)
        selection={'policy_values_sha256','expected_extension_sha256','expected_package_version'}
        result=replay_reader_trial_originals(**{k:v for k,v in self.inputs.items() if k not in selection})
        if result['version']!=env.engine.version:raise ValueError('SGLANG_READER_ORIGINAL_EXECUTOR_VERSION_UNVERIFIED')
        result['original_sha256'].update(selected_policy_values_sha256=self.inputs['policy_values_sha256'],
            selected_extension_sha256=self.inputs['expected_extension_sha256'],
            selected_package_version_sha256=sha256_hex(canonical_json(self.inputs['expected_package_version'])))
        result['declaration_is_actual_native_approval_or_policy_enforcement']=False
        return result

    def _originals(self):
        result={k:self.inputs[k] for k in ('receipt_raw','envelope_raw','trial_config_raw','trial_envelope_raw',
            'reader_template','asset_inventory_template')}
        if self.inputs.get('stage_bundle') is not None:
            result.update({'stage_'+k:self.inputs['stage_bundle'][k] for k in ('receipt_raw','envelope_raw')})
        return result


def reader_trial_original_factory(config):
    """Provider config -> exact reader/header archive and current selection."""
    section=config.get('supply_boot') if type(config) is dict else None
    settings=section.get('reader_trial_originals') if type(section) is dict else None
    required={'directory','manifest_sha256','environment_ref','target_sha256',
        'binding_sha256','capture_attempt_sha256','policy_values_sha256',
        'expected_extension_sha256','expected_package_version'}
    if (type(settings) is not dict or set(settings)!=required
            or type(settings['directory']) is not str or not settings['directory']):
        raise ValueError('SGLANG_READER_TRIAL_FACTORY_CONFIG_UNVERIFIED')
    from .original_inputs import make_original_executor
    return make_original_executor(kind='reader_trial',**deepcopy(settings))
