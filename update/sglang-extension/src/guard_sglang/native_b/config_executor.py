"""SUP05 original-byte replay -> existing Guard executor EvidenceDraft ABI."""
from copy import deepcopy
from pathlib import Path
from guard.executors.base import DraftArtifact,EvidenceDraft
from guard.models import DataOrigin,ExecStatus,canonical_json,sha256_hex
from . import config_replay,parser_evidence,supply,startup_inputs

IMPLEMENTATION='sglang-owned-config-use-originals-v1'


class ConfigUseReplayExecutor:
    name='supply_boot'
    version='0.1.0+sglang-config-use-originals'
    implementation=IMPLEMENTATION
    artifact_schema='guard-sglang-config-use-replay-artifacts/1'
    artifact_name='config-use-originals.json'
    artifact_directory='config-use-originals'
    reason_prefix='SGLANG_CONFIG_USE'
    persistence_gap='protected_config_use_originals_not_persisted'
    missing_observation='supply_boot_missing'

    def __init__(self,**original_inputs):
        required={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256','approved_raw','approved_sha256',
            'reader_template','asset_inventory_template','environment_ref','target_sha256','binding_sha256','capture_attempt_sha256'}
        optional={'stage_bundle','decision_policy','decision_source_bundle','changed_bundle',
            'official_run_selection_raw','official_run_selection_sha256','approval_authentication_raw',
            'approval_authentication_sha256','approval_authentication_key'}
        if not required<=set(original_inputs) or set(original_inputs)-required-optional:
            raise ValueError('SGLANG_CONFIG_REPLAY_EXECUTOR_INPUT_UNVERIFIED')
        self.inputs=deepcopy(original_inputs)
        for name in ('official_run_selection','approval_authentication'):
            raw,hashed=self.inputs.get(name+'_raw'),self.inputs.get(name+'_sha256')
            if (raw is None)!=(hashed is None):
                raise ValueError('SGLANG_CONFIG_REPLAY_EXECUTOR_INPUT_UNVERIFIED')
        if self.inputs.get('approval_authentication_raw') is not None and type(self.inputs.get('approval_authentication_key')) is not bytes:
            raise ValueError('SGLANG_CONFIG_REPLAY_EXECUTOR_INPUT_UNVERIFIED')

    def prepare(self,check,env,values):
        if (check.id!='SUP-05' or check.executor!=self.name or check.policy_params or env.engine.name!='sglang'
                or env.engine.version not in ('0.5.22','0.5.23') or not env.hash_ok()
                or env.ref().model_dump(mode='json')!=self.inputs.get('environment_ref')
                or (env.model.id,env.model.revision)!=(startup_inputs.MODEL,startup_inputs.REVISION)):
            raise ValueError('SGLANG_CONFIG_REPLAY_EXECUTOR_SELECTION_UNVERIFIED')
        result=config_replay.replay_config_use_evidence(**self.inputs)
        if result['version']!=env.engine.version:raise ValueError('SGLANG_CONFIG_REPLAY_EXECUTOR_VERSION_UNVERIFIED')
        return result

    def _originals(self):
        originals={name:self.inputs[name] for name in ('receipt_raw','envelope_raw','approved_raw','reader_template','asset_inventory_template')}
        if self.inputs.get('stage_bundle'):
            originals.update({'stage_'+key:self.inputs['stage_bundle'][key] for key in ('receipt_raw','envelope_raw')})
        if self.inputs.get('changed_bundle'):
            originals.update({'changed_'+key:self.inputs['changed_bundle'][key] for key in ('receipt_raw','envelope_raw')})
        if self.inputs.get('official_run_selection_raw') is not None:
            originals['official_run_selection_raw']=self.inputs['official_run_selection_raw']
        if self.inputs.get('approval_authentication_raw') is not None:
            originals['approval_authentication_raw']=self.inputs['approval_authentication_raw']
        if self.inputs.get('decision_policy') is not None:originals['decision_policy']=canonical_json(self.inputs['decision_policy'])
        if self.inputs.get('decision_source_bundle') is not None:
            from .config_approval_originals import config_approval_original_payloads
            originals.update(config_approval_original_payloads(self.inputs['decision_source_bundle']))
        return originals

    def _payloads(self,result):
        originals=self._originals()
        originals['review']=canonical_json(result)
        chunks={};index={}
        for name,raw in originals.items():
            if type(raw) is not bytes or not raw:raise ValueError('SGLANG_CONFIG_REPLAY_PERSISTENCE_INPUT_UNVERIFIED')
            parts=[]
            for offset in range(0,len(raw),parser_evidence.MAX_FILE_BYTES):
                leaf=f'{name}-{len(parts):03d}.bin';content=raw[offset:offset+parser_evidence.MAX_FILE_BYTES]
                chunks[leaf]=content;parts.append({'name':leaf,'bytes':len(content),'sha256':sha256_hex(content)})
            index[name]={'bytes':len(raw),'sha256':sha256_hex(raw),'ordered_parts':parts}
        receipt={'schema':self.artifact_schema,'originals':index,'data_origin':'EXAMPLE','whole_check_verified':False}
        public={self.artifact_name:canonical_json(receipt)}
        parser_evidence._limits({**public,**chunks}) # unchanged existing private writer/file budget
        return public,chunks

    def _persist(self,result,workdir):
        public,private=self._payloads(result);directory=Path(workdir)/self.artifact_directory
        supply.write_assets_bundle(public,private,directory)
        return [DraftArtifact(name=name,path=directory/name,collector=self.implementation) for name in sorted({**public,**private})]

    def run(self,check,env,values,adapter,workdir):
        result=self.prepare(check,env,values);Path(workdir).mkdir(parents=True,exist_ok=True);artifacts=[]
        reason=self.reason_prefix+('_ORIGINAL_SCOPE_PARTIAL' if result['analysis_available'] else '_ORIGINAL_COLLECTION_UNVERIFIED')
        cleanup=[]
        try:artifacts=self._persist(result,workdir)
        except (ValueError,OSError) as error:
            known={'SGLANG_SUPPLY_PRIVATE_OUTPUT_REQUIRES_POSIX','SGLANG_CLI_EPISODE_ARCHIVE_BOUND',
                'SGLANG_NATIVE_BUNDLE_ASSETS_INVALID','SGLANG_SUPPLY_OUTPUT_PARENT_UNVERIFIED',
                'SGLANG_SUPPLY_OUTPUT_NOT_PRIVATE','SGLANG_SUPPLY_KEY_NOT_PRIVATE'}
            if not isinstance(error,OSError) and str(error) not in known:raise
            private_unavailable=str(error)=='SGLANG_SUPPLY_PRIVATE_OUTPUT_REQUIRES_POSIX'
            reason=self.reason_prefix+('_PRIVATE_OUTPUT_UNAVAILABLE' if private_unavailable else '_PERSISTENCE_UNVERIFIED')
            if not private_unavailable:cleanup=['private_artifact_persistence_not_confirmed']
            result['observations'][self.missing_observation]['value']=sorted(set(result['observations'][self.missing_observation]['value'])|{self.persistence_gap})
        return EvidenceDraft(status=ExecStatus.ABORTED,data_origin=DataOrigin.EXAMPLE,normal_control={'attempted':False,'succeeded':None},
            observations=result['observations'],artifacts=artifacts,abort_reason=reason,cleanup_errors=cleanup,
            config={'implementation':self.implementation,'original_sha256':result['original_sha256'],
                'capture_attempt_sha256':self.inputs['capture_attempt_sha256'],'new_live_execution':False,
                'originals_persisted':bool(artifacts),'whole_check_verified':False})
