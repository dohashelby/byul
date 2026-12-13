"""Existing sealed cache calls and bounded file hashes, never integrity effect.

Reuses the original artifacts reader and private writer. No cache is written,
loaded, imported or executed. A later file sample is not its bytes at load,
an authorized writer, enforcement, native consumption or device completion.
"""
from copy import deepcopy
import hashlib,hmac,types
from guard.models import DataOrigin,canonical_json,sha256_hex
from . import artifacts,cache_lineage,cache_policy,live,supply,startup_inputs
from .config_replay import _original,MAX_ENVELOPE
from .config_executor import ConfigUseReplayExecutor


def _private_key(raw,receipt):
    # Exact unchanged helper ABI. Do not retain/emit another copy of the key.
    module=types.ModuleType('_guard_sglang_cache_key_decoder')
    source=supply._resource('sglang_request_identity_sensor.py.txt')
    exec(compile(source,'guard_request_identity_sensor.py','exec',dont_inherit=True,optimize=0),vars(module))
    session,key,digest=module.decode_key(raw)
    if session!=receipt['session'] or digest!=receipt['private_files']['sup07-supply-key.json']['sha256']:
        raise ValueError('SGLANG_CACHE_ARTIFACT_PRIVATE_KEY_UNVERIFIED')
    return key


def _paths(config):
    artifacts.artifact_contract(config)
    values=[]
    for selected in config['artifacts']:
        path=config['roots'][selected['root']]+'/'+selected['relative']
        if selected['role']!='native_dependency' or not path.startswith('/cache/') or len(path)>1024:
            raise ValueError('SGLANG_CACHE_ARTIFACT_SELECTION_UNVERIFIED')
        values.append(path)
    return values


def review_cache_artifact_correspondence(capture,receipt,*,artifact_config,artifact_envelope,private_key_raw,
        environment_ref,target_sha256,capture_attempt_sha256,cache_policy_value=None):
    supply.validate_supply_receipt(receipt)
    if (type(capture) is not dict or receipt['slot']!='sup07' or capture.get('receipt_sha256')!=sha256_hex(canonical_json(receipt))
            or capture.get('projection',{}).get('session')!=receipt['session']):
        raise ValueError('SGLANG_CACHE_ARTIFACT_RECEIPT_UNVERIFIED')
    paths=_paths(artifact_config);key=_private_key(private_key_raw,receipt)
    scope={'version':receipt['version'],'environment_sha256':environment_ref['sha256'],
        'target_sha256':target_sha256,'binding_sha256':capture['binding_sha256'],
        'attempt_sha256':capture_attempt_sha256,'input_kind':'EXAMPLE' if capture['data_origin']=='EXAMPLE' else 'FIELD'}
    if any(artifact_config[k]!=v for k,v in scope.items()):raise ValueError('SGLANG_CACHE_ARTIFACT_SCOPE_UNVERIFIED')
    sample=artifacts.project_artifacts(artifact_envelope,config=artifact_config)
    native=cache_lineage.analyze_cache_publication(capture,environment_ref=environment_ref,target_sha256=target_sha256)
    if native['version']!=receipt['version']:raise ValueError('SGLANG_CACHE_ARTIFACT_SCOPE_UNVERIFIED')
    packet=sample['packet'];rows=[];missing=set(native['correspondence_gaps'])|set(sample['collection_gaps'])
    tokens=[hmac.new(key,b'guard-sglang-supply/1\0path\0'+path.encode(),hashlib.sha256).hexdigest() for path in paths]
    for lineage in native['lineages']:
        candidates=[]
        for index,(selected,path_token) in enumerate(zip(artifact_config['artifacts'],tokens,strict=True)):
            if index>=len(packet['artifacts']):continue
            item=packet['artifacts'][index];file=item['file']
            same=bool(file is not None and path_token==lineage['selected_file_path_hmac_sha256']
                and lineage['selected_file_identity']['identity']==file['identity'][:8]
                and packet['actor_before']==packet['actor_after']==lineage['context']
                and artifact_config['expected_context']==lineage['context'])
            ordered=lineage['loader_return_seq']>lineage['loader_call_seq'] and lineage['loader_operation'] is not None
            # Source wrapper interval is retrieved from its exact recording,
            # never inferred from a count or a similarly named file.
            calls=[c for r in capture['projection']['recordings'] if r['sha256']==lineage['recording_sha256']
                for c in r['summary']['calls'] if c['operation']==lineage['loader_operation']]
            ordered=bool(ordered and len(calls)==1 and calls[0]['finished_ns']<=packet['started_ns'])
            qualified=bool(sample['collection_usable'] and same and ordered and file['complete_file_hashed'])
            if path_token==lineage['selected_file_path_hmac_sha256']:
                candidates.append({'artifact_index':index,'path_hmac_sha256':path_token,
                    'same_process_path_and_identity_observed':same,'sample_after_loader_return_observed':ordered,
                    'eligible_post_load_file_sample_correspondence':qualified,
                    'sample_sha256':None if file is None else file['sha256'],
                    'sample_bytes':None if file is None else file['bytes_hashed'],
                    'declared_digest_matches':bool(qualified and item['declared_digest_matches']),
                    'group_or_other_writable':None if file is None else file['group_or_other_writable'],
                    'mapped_through_collection':item['mapped_through_collection'],
                    'bytes_at_original_loader_call_verified':False,'native_load_mount_namespace_correspondence_verified':False})
        if len(candidates)!=1 or not candidates[0]['eligible_post_load_file_sample_correspondence']:
            missing.add('cache_selected_file_to_post_load_hash_sample_unverified')
        rows.append({'recording_sha256':lineage['recording_sha256'],'loader_operation':lineage['loader_operation'],
            'context':deepcopy(lineage['context']),'candidates':candidates,'unique_candidate':len(candidates)==1,
            'content_at_actual_load_verified':False,'policy_enforcement_verified':False})
    if not rows:missing.add('cache_source_loader_file_lineage_unobserved')
    missing.update({'cache_content_at_original_loader_read_not_measured','independent_cache_approval_and_writer_policy_effect',
        'actual_cache_key_and_atomic_publication_writer','whole_cache_scope'})
    generation=cache_policy.engine_generation(version=receipt['version'],environment_ref=environment_ref,
        target_sha256=target_sha256,binding_sha256=capture['binding_sha256'])
    policy_review=cache_policy.review_cache_policy(policy=cache_policy_value,version=receipt['version'],
        engine_generation=generation,lineages=native['lineages'],
        operation_returns=native['operation_returns'],correspondences=rows)
    missing.update(policy_review['missing'])
    observations=deepcopy(native['observations'])
    if rows or cache_policy_value is not None:
        previous=observations['supply_boot_sessions']['value'] if observations['supply_boot_sessions']['collected'] else []
        observations['supply_boot_sessions']={'value':[*(previous or []),
            *([{'step':'cache-post-load-file-hash-sample','correspondences':rows}] if rows else []),
            *([{'step':'cache-policy-review','review':policy_review}] if cache_policy_value is not None else [])],
            'collected':True}
    observations['supply_boot_missing']['value']=sorted(set(observations['supply_boot_missing']['value'])|missing)
    return {'schema':'guard-sglang-cache-artifact-correspondence/1','version':receipt['version'],
        'engine_generation':generation,'source_pins':deepcopy(native['source_pins']),
        'same_process_generation':native['same_process_generation'],
        'process_generations':deepcopy(native['process_generations']),
        'native_analysis':native,'artifact_analysis':sample,
        'correspondences':rows,'cache_policy_review':policy_review,'observations':observations,
        'private_key_material_in_result_or_artifacts':False,'cache_policy_enforcement_verified':False,'whole_check_verified':False}


def replay_cache_artifact_originals(*,receipt_raw,receipt_sha256,envelope_raw,envelope_sha256,artifact_config_raw,
        artifact_config_sha256,artifact_envelope_raw,artifact_envelope_sha256,private_key_raw,reader_template,
        asset_inventory_template,environment_ref,target_sha256,binding_sha256,capture_attempt_sha256,
        cache_policy_raw=None,cache_policy_sha256=None,selected_policy_sha256=None,normal_launch_plan_sha256=None):
    receipt=_original(receipt_raw,receipt_sha256,262144);supply.validate_supply_receipt(receipt)
    if receipt['slot']!='sup07':raise ValueError('SGLANG_CACHE_ARTIFACT_SLOT_UNVERIFIED')
    envelope=_original(envelope_raw,envelope_sha256,MAX_ENVELOPE)
    config=_original(artifact_config_raw,artifact_config_sha256,131072)
    sample=_original(artifact_envelope_raw,artifact_envelope_sha256,1048576)
    recipe=live.live_capture_contract(receipt,reader_template=reader_template,asset_inventory_template=asset_inventory_template,
        environment_ref=environment_ref,target_sha256=target_sha256,binding_sha256=binding_sha256,data_origin='EXAMPLE')
    capture=recipe['project'](envelope)
    # Preserve malformed/source failures as explicit exceptions; only a valid
    # but unusable native collection becomes a partial retained observation.
    _paths(config);artifacts.project_artifacts(sample,config=config);_private_key(private_key_raw,receipt)
    selected={'version':receipt['version'],'environment_sha256':environment_ref['sha256'],'target_sha256':target_sha256,
        'binding_sha256':binding_sha256,'attempt_sha256':capture_attempt_sha256,'input_kind':'EXAMPLE'}
    if any(config[k]!=v for k,v in selected.items()):raise ValueError('SGLANG_CACHE_ARTIFACT_SCOPE_UNVERIFIED')
    if (cache_policy_raw is None)!=(cache_policy_sha256 is None) or (
            cache_policy_raw is None)!=(selected_policy_sha256 is None) or (
            cache_policy_raw is None)!=(normal_launch_plan_sha256 is None):
        raise ValueError('SGLANG_CACHE_POLICY_INPUT_UNVERIFIED')
    policy_scope={'environment_sha256':environment_ref['sha256'],'target_sha256':target_sha256,
        'binding_sha256':binding_sha256,'attempt_sha256':capture_attempt_sha256,
        'policy_sha256':selected_policy_sha256,'normal_launch_plan_sha256':normal_launch_plan_sha256}
    policy=(cache_policy.validate_cache_policy(cache_policy_raw,cache_policy_sha256,
        version=receipt['version'],scope=policy_scope) if cache_policy_raw is not None else None)
    hashes={'receipt':receipt_sha256,'envelope':envelope_sha256,'artifact_config':artifact_config_sha256,
        'artifact_envelope':artifact_envelope_sha256}
    if not capture['collection_usable']:
        missing=sorted(set(capture['collection_gaps'])|{'cache_native_original_collection_unverified','whole_cache_scope'})
        return {'schema':'guard-sglang-cache-artifact-replay/1','version':receipt['version'],'analysis_available':False,
            'original_sha256':hashes,'analysis':None,'cache_policy_review':None,'observations':{
                'supply_boot_sessions':{'value':None,'collected':False},'supply_boot_missing':{'value':missing,'collected':True},
                'supply_boot_complete':{'value':False,'collected':True},'supply_boot_violations':{'value':None,'collected':False},
                'supply_boot_record_authenticated':{'value':False,'collected':True}},'whole_check_verified':False}
    result=review_cache_artifact_correspondence(capture,receipt,artifact_config=config,artifact_envelope=sample,
        private_key_raw=private_key_raw,environment_ref=environment_ref,target_sha256=target_sha256,
        capture_attempt_sha256=capture_attempt_sha256,cache_policy_value=policy)
    return {'schema':'guard-sglang-cache-artifact-replay/1','version':receipt['version'],'analysis_available':True,
        'original_sha256':hashes,'analysis':result,'observations':result['observations'],'whole_check_verified':False}


class CacheArtifactOriginalExecutor(ConfigUseReplayExecutor):
    version='0.1.0+sglang-cache-artifact-originals'
    implementation='sglang-owned-cache-artifact-originals-v1'
    artifact_schema='guard-sglang-cache-artifact-originals/1';artifact_name='cache-artifact-originals.json'
    artifact_directory='cache-artifact-originals';reason_prefix='SGLANG_CACHE_ARTIFACT'
    persistence_gap='protected_cache_artifact_originals_not_persisted'

    def __init__(self,**inputs):
        required={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256','artifact_config_raw','artifact_config_sha256',
            'artifact_envelope_raw','artifact_envelope_sha256','private_key_raw','reader_template','asset_inventory_template',
            'environment_ref','target_sha256','binding_sha256','capture_attempt_sha256'}
        if set(inputs)!=required:raise ValueError('SGLANG_CACHE_ARTIFACT_EXECUTOR_INPUT_UNVERIFIED')
        self.inputs=deepcopy(inputs)

    def prepare(self,check,env,values):
        if (check.id!='SUP-07' or check.executor!=self.name or check.policy_params or env.engine.name!='sglang'
                or env.engine.version not in ('0.5.22','0.5.23') or not env.hash_ok()
                or env.ref().model_dump(mode='json')!=self.inputs['environment_ref']
                or (env.model.id,env.model.revision)!=(startup_inputs.MODEL,startup_inputs.REVISION)):
            raise ValueError('SGLANG_CACHE_ARTIFACT_EXECUTOR_SELECTION_UNVERIFIED')
        result=replay_cache_artifact_originals(**self.inputs)
        if result['version']!=env.engine.version:raise ValueError('SGLANG_CACHE_ARTIFACT_VERSION_UNVERIFIED')
        return result

    def _originals(self):
        # The existing selected private key stays with its original owner.
        return {k:self.inputs[k] for k in ('receipt_raw','envelope_raw','artifact_config_raw',
            'artifact_envelope_raw','reader_template','asset_inventory_template')}
