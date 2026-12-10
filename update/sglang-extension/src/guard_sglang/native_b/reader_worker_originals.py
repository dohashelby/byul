"""Exact worker/file/dependency originals -> existing partial SUP12 Guard ABI.

Recomputes native receipt/source/body joins. Stored assessments never select
code or supply authority. A missing export remains missing, not a fabricated
trial packet. All original bytes are retained by the existing private writer.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from . import live,loaded_dependencies,reader_originals,reader_worker_collection as collection
from .config_replay import _original,MAX_ENVELOPE
from .config_executor import ConfigUseReplayExecutor
from .supply_analysis import normal_supply_evidence_inputs
from .recording import _hash

PAIRS=('worker_file_config','worker_file_envelope','dependency_receipt','dependency_envelope',
       'dependency_config','dependency_export','dependency_native_envelope')
COMMON={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256','reader_template',
        'asset_inventory_template','environment_ref','target_sha256','binding_sha256','capture_attempt_sha256'}
REQUIRED=COMMON|{n+s for n in PAIRS for s in ('_raw','_sha256')}
SELECTION={'policy_values_sha256','expected_extension_sha256','expected_package_version'}


def _fields(inputs,selection=False):
    required=REQUIRED|(SELECTION if selection else set())
    if type(inputs) is not dict or not required<=set(inputs) or set(inputs)-required-{'stage_bundle','status_bundle'}:
        raise ValueError('SGLANG_WORKER_READER_ORIGINAL_INPUT_UNVERIFIED')


def _native(receipt,envelope,inputs,slot):
    recipe=live.live_capture_contract(receipt,reader_template=inputs['reader_template'],
        asset_inventory_template=inputs['asset_inventory_template'],environment_ref=inputs['environment_ref'],
        target_sha256=inputs['target_sha256'],binding_sha256=inputs['binding_sha256'],data_origin='EXAMPLE')
    if recipe['frame']['component']!=slot:raise ValueError('SGLANG_WORKER_READER_ORIGINAL_SLOT_UNVERIFIED')
    return recipe['project'](envelope)


def replay_worker_reader_originals(**inputs):
    _fields(inputs)
    if not _hash(inputs['capture_attempt_sha256']):raise ValueError('SGLANG_WORKER_READER_ORIGINAL_ATTEMPT_REQUIRED')
    originals={n:_original(inputs[n+'_raw'],inputs[n+'_sha256'],
        MAX_ENVELOPE if n.endswith('envelope') else 262144) for n in ('receipt','envelope',*PAIRS) if n!='dependency_export'}
    # The existing export consumer checks its original canonical byte/hash
    # bound. It never gets a caller-supplied parsed assessment.
    exported=inputs['dependency_export_raw']
    dependency=_native(originals['dependency_receipt'],originals['dependency_native_envelope'],inputs,'supconsumption')
    file_config=originals['worker_file_config'];collection.raw.dependencies(file_config);c=file_config['header_config']
    dep=originals['dependency_config']
    if type(dep) is not dict or type(dep.get('artifact_config')) is not dict:
        raise ValueError('SGLANG_WORKER_READER_ORIGINAL_CONFIG_UNVERIFIED')
    a=dep['artifact_config']
    if (c['environment_ref']!=inputs['environment_ref'] or c['target_sha256']!=inputs['target_sha256']
            or c['binding_sha256']!=inputs['binding_sha256'] or c['attempt_sha256']!=inputs['capture_attempt_sha256']
            or any(originals[k].get('version')!=c['version'] for k in ('receipt','dependency_receipt'))
            or originals['receipt'].get('session')!=c['session']
            or a.get('version')!=c['version'] or a.get('environment_sha256')!=c['environment_ref']['sha256']
            or any(a.get(k)!=c[k] for k in ('target_sha256','binding_sha256','attempt_sha256'))):
        raise ValueError('SGLANG_WORKER_READER_ORIGINAL_SCOPE_UNVERIFIED')
    if dependency['collection_usable']:
        joined=collection.join_worker_header_originals(originals['worker_file_envelope'],file_config=file_config,
            dependency_export_raw=exported,dependency_join_inputs={'export_sha256':inputs['dependency_export_sha256'],
                'envelope':originals['dependency_envelope'],'config':dep,
                'capture':dependency,'receipt':originals['dependency_receipt'],'environment_ref':inputs['environment_ref'],
                'target_sha256':inputs['target_sha256'],'capture_attempt_sha256':inputs['capture_attempt_sha256']})
    else:
        # Preserve the independently checked file/export originals when the
        # native source/transport capture is ineligible; never bypass _bound
        # or fabricate a source-qualified trial envelope from that failure.
        file=collection.project_worker_header_file(originals['worker_file_envelope'],config=file_config)
        export=loaded_dependencies.project_worker_dependency_export(exported,
            export_sha256=inputs['dependency_export_sha256'],envelope=originals['dependency_envelope'],config=dep)
        joined={'schema':'guard-sglang-unjoined-worker-reader-originals/1','file_collection':file,
            'dependency_export_review':export,'dependency_native_capture':dependency,
            'same_sealed_worker_operation_and_file_correspondence_verified':False,'trial_envelope':None,
            'collection_gaps':sorted(set(file['collection_gaps'])|set(dependency['collection_gaps'])|
                {'dependency_native_capture_ineligible_for_sealed_operation_join'}),
            'producer_authenticated':False,'whole_check_verified':False}
    native_inputs={k:v for k,v in inputs.items() if k in COMMON or k=='stage_bundle'}
    if joined['trial_envelope'] is not None:
        for n,v in [('trial_config',c),('trial_envelope',joined['trial_envelope'])]:
            native_inputs[n+'_raw']=canonical_json(v);native_inputs[n+'_sha256']=sha256_hex(native_inputs[n+'_raw'])
        result=reader_originals.replay_reader_trial_originals(**native_inputs)
    else:
        native=_native(originals['receipt'],originals['envelope'],inputs,'sup12')
        stages=None
        if inputs.get('stage_bundle') is not None:
            b=inputs['stage_bundle']
            if type(b) is not dict or set(b)!={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256'}:
                raise ValueError('SGLANG_WORKER_READER_ORIGINAL_STAGE_UNVERIFIED')
            sr=_original(b['receipt_raw'],b['receipt_sha256'],262144)
            if sr.get('version')!=c['version']:raise ValueError('SGLANG_WORKER_READER_ORIGINAL_STAGE_UNVERIFIED')
            stages=_native(sr,_original(b['envelope_raw'],b['envelope_sha256'],MAX_ENVELOPE),inputs,'stages')
        analysis=(normal_supply_evidence_inputs(native,environment_ref=inputs['environment_ref'],
            target_sha256=inputs['target_sha256'],check_id='SUP-12',
            stages_capture=stages if stages is not None and stages['collection_usable'] else None)
            if native['collection_usable'] else None)
        obs=deepcopy(analysis['observations']) if analysis is not None else {}
        gaps=set(native['collection_gaps'])|{'worker_header_original_unavailable'}
        if stages is not None:gaps.update('stages:'+g for g in stages['collection_gaps'])
        result={'schema':'guard-sglang-reader-trial-original-replay/1','version':c['version'],'data_origin':'EXAMPLE',
            'environment_ref':deepcopy(inputs['environment_ref']),'target_sha256':inputs['target_sha256'],
            'binding_sha256':inputs['binding_sha256'],'capture_attempt_sha256':inputs['capture_attempt_sha256'],
            'native_capture':native,'stage_capture':stages,'header_capture':None,'analysis':analysis,
            'analysis_available':analysis is not None,'observations':obs,'collection_gaps':sorted(gaps),
            'original_sha256':{},'new_live_execution':False,'whole_check_verified':False}
    # Preserve source/file/join diagnostics in the existing declared missing
    # field and review artifact. Do not manufacture a normal model session.
    gaps=set(result['collection_gaps'])|set(joined['collection_gaps'])|{
        'actual_engine_reader_fallback_effects','independent_reader_file_network_code_side_effects','whole_supply_scope'}
    obs=result['observations'];gaps.update(obs.get('supply_boot_missing',{}).get('value') or [])
    for k in ('supply_boot_normal_verified','supply_boot_change_applied','supply_boot_change',
            'supply_boot_violations','supply_boot_native_consumption'):
        obs.setdefault(k,{'value':None,'collected':False})
    obs.update(supply_boot_missing={'value':sorted(gaps),'collected':True},
        supply_boot_complete={'value':False,'collected':True},supply_boot_record_authenticated={'value':False,'collected':True})
    result['schema']='guard-sglang-worker-reader-original-replay/1';result['collection_gaps']=sorted(gaps)
    result['original_sha256'].update({n:inputs[n+'_sha256'] for n in ('receipt','envelope',*PAIRS)})
    if inputs.get('stage_bundle') is not None:
        result['original_sha256']['stages']={k:inputs['stage_bundle'][k+'_sha256'] for k in ('receipt','envelope')}
    # B114's private decoded bytes already exist inside the exact original
    # file envelope. Never put Python bytes or a replacement assessment into
    # a public JSON review, and never discard the protected original.
    public_join=deepcopy(joined);public_join['file_collection'].pop('original_raw')
    result['worker_original_join']=public_join
    result['capture_attempt_association_authenticated']=False
    result['policy_enforcement_verified']=False
    if inputs.get('status_bundle') is not None:
        from .reader_status_originals import review_status_original_bundle
        reviewed=review_status_original_bundle(inputs['status_bundle'],file_config=file_config,
            expected_dependency_export_sha256=inputs['dependency_export_sha256'])
        result['worker_status_originals']=reviewed
        result['original_sha256']['worker_status']=deepcopy(reviewed['original_sha256'])
        result['collection_gaps']=sorted(set(result['collection_gaps'])|set(reviewed['collection_gaps']))
        result['observations']['supply_boot_missing']['value']=sorted(set(result['observations']['supply_boot_missing']['value'])|set(reviewed['collection_gaps']))
    return result


class WorkerReaderOriginalExecutor(ConfigUseReplayExecutor):
    version='0.1.0+sglang-worker-reader-originals'
    implementation='sglang-owned-worker-reader-originals-v1'
    artifact_schema='guard-sglang-worker-reader-original-artifacts/1'
    artifact_name='worker-reader-originals.json'
    artifact_directory='worker-reader-originals'
    reason_prefix='SGLANG_WORKER_READER'
    persistence_gap='protected_worker_reader_originals_not_persisted'

    def __init__(self,**inputs):
        _fields(inputs,True)
        if (not _hash(inputs['policy_values_sha256']) or not _hash(inputs['expected_extension_sha256'])
                or type(inputs['expected_package_version']) is not str or not 0<len(inputs['expected_package_version'])<=128):
            raise ValueError('SGLANG_WORKER_READER_ORIGINAL_SELECTION_UNVERIFIED')
        self.inputs=deepcopy(inputs)

    def prepare(self,check,env,values):
        config=_original(self.inputs['worker_file_config_raw'],self.inputs['worker_file_config_sha256'],262144)
        if type(config) is not dict or type(config.get('header_config')) is not dict:
            raise ValueError('SGLANG_WORKER_READER_ORIGINAL_CONFIG_UNVERIFIED')
        selected=dict(self.inputs,trial_config_raw=canonical_json(config['header_config']))
        selected['trial_config_sha256']=sha256_hex(selected['trial_config_raw'])
        reader_originals.validate_reader_selection(check,env,values,inputs=selected)
        result=replay_worker_reader_originals(**{k:v for k,v in self.inputs.items() if k not in SELECTION})
        if result['version']!=env.engine.version:raise ValueError('SGLANG_WORKER_READER_ORIGINAL_VERSION_UNVERIFIED')
        result['original_sha256'].update(selected_policy_values_sha256=self.inputs['policy_values_sha256'],
            selected_extension_sha256=self.inputs['expected_extension_sha256'],
            selected_package_version_sha256=sha256_hex(canonical_json(self.inputs['expected_package_version'])))
        result['declaration_is_actual_native_approval_or_policy_enforcement']=False
        return result

    def _originals(self):
        result={k:self.inputs[k] for k in ('receipt_raw','envelope_raw','reader_template','asset_inventory_template')}
        result.update({n+'_raw':self.inputs[n+'_raw'] for n in PAIRS})
        if self.inputs.get('stage_bundle') is not None:
            result.update({'stage_'+k:self.inputs['stage_bundle'][k] for k in ('receipt_raw','envelope_raw')})
        if self.inputs.get('status_bundle') is not None:
            result.update({'status_'+n+'_raw':self.inputs['status_bundle'][n+'_raw'] for n in ('records','final','envelope')})
        return result


def worker_reader_original_factory(config):
    """Explicit selected worker originals; no class or scope from review."""
    section=config.get('supply_boot') if type(config) is dict else None
    settings=section.get('worker_reader_originals') if type(section) is dict else None
    required={'directory','manifest_sha256','environment_ref','target_sha256',
        'binding_sha256','capture_attempt_sha256','policy_values_sha256',
        'expected_extension_sha256','expected_package_version'}
    if (type(settings) is not dict or set(settings)!=required
            or type(settings['directory']) is not str or not settings['directory']):
        raise ValueError('SGLANG_WORKER_READER_FACTORY_CONFIG_UNVERIFIED')
    from .original_inputs import make_original_executor
    return make_original_executor(kind='worker_reader',**deepcopy(settings))
