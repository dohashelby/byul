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

    def __init__(self,**original_inputs):
        required={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256','approved_raw','approved_sha256',
            'reader_template','asset_inventory_template','environment_ref','target_sha256','binding_sha256','capture_attempt_sha256'}
        if not required<=set(original_inputs) or set(original_inputs)-required-{'stage_bundle'}:
            raise ValueError('SGLANG_CONFIG_REPLAY_EXECUTOR_INPUT_UNVERIFIED')
        self.inputs=deepcopy(original_inputs)

    def prepare(self,check,env,values):
        if (check.id!='SUP-05' or check.executor!=self.name or check.policy_params or env.engine.name!='sglang'
                or env.engine.version not in ('0.5.22','0.5.23') or env.data_origin!=DataOrigin.EXAMPLE or not env.hash_ok()
                or env.ref().model_dump(mode='json')!=self.inputs.get('environment_ref')
                or (env.model.id,env.model.revision)!=(startup_inputs.MODEL,startup_inputs.REVISION)):
            raise ValueError('SGLANG_CONFIG_REPLAY_EXECUTOR_SELECTION_UNVERIFIED')
        result=config_replay.replay_config_use_evidence(**self.inputs)
        if result['version']!=env.engine.version:raise ValueError('SGLANG_CONFIG_REPLAY_EXECUTOR_VERSION_UNVERIFIED')
        return result

    def _payloads(self,result):
        originals={name:self.inputs[name] for name in ('receipt_raw','envelope_raw','approved_raw','reader_template','asset_inventory_template')}
        if self.inputs.get('stage_bundle'):
            originals.update({'stage_'+key:self.inputs['stage_bundle'][key] for key in ('receipt_raw','envelope_raw')})
        originals['review']=canonical_json(result)
        chunks={};index={}
        for name,raw in originals.items():
            if type(raw) is not bytes or not raw:raise ValueError('SGLANG_CONFIG_REPLAY_PERSISTENCE_INPUT_UNVERIFIED')
            parts=[]
            for offset in range(0,len(raw),parser_evidence.MAX_FILE_BYTES):
                leaf=f'{name}-{len(parts):03d}.bin';content=raw[offset:offset+parser_evidence.MAX_FILE_BYTES]
                chunks[leaf]=content;parts.append({'name':leaf,'bytes':len(content),'sha256':sha256_hex(content)})
            index[name]={'bytes':len(raw),'sha256':sha256_hex(raw),'ordered_parts':parts}
        receipt={'schema':'guard-sglang-config-use-replay-artifacts/1','originals':index,'data_origin':'EXAMPLE','whole_check_verified':False}
        public={'config-use-originals.json':canonical_json(receipt)}
        parser_evidence._limits({**public,**chunks}) # unchanged existing private writer/file budget
        return public,chunks

    def _persist(self,result,workdir):
        public,private=self._payloads(result);directory=Path(workdir)/'config-use-originals'
        supply.write_assets_bundle(public,private,directory)
        return [DraftArtifact(name=name,path=directory/name,collector=IMPLEMENTATION) for name in sorted({**public,**private})]

    def run(self,check,env,values,adapter,workdir):
        result=self.prepare(check,env,values);Path(workdir).mkdir(parents=True,exist_ok=True);artifacts=[]
        reason='SGLANG_CONFIG_USE_ORIGINAL_SCOPE_PARTIAL' if result['analysis_available'] else 'SGLANG_CONFIG_USE_ORIGINAL_COLLECTION_UNVERIFIED'
        cleanup=[]
        try:artifacts=self._persist(result,workdir)
        except (ValueError,OSError) as error:
            known={'SGLANG_SUPPLY_PRIVATE_OUTPUT_REQUIRES_POSIX','SGLANG_CLI_EPISODE_ARCHIVE_BOUND',
                'SGLANG_NATIVE_BUNDLE_ASSETS_INVALID','SGLANG_SUPPLY_OUTPUT_PARENT_UNVERIFIED',
                'SGLANG_SUPPLY_OUTPUT_NOT_PRIVATE','SGLANG_SUPPLY_KEY_NOT_PRIVATE'}
            if not isinstance(error,OSError) and str(error) not in known:raise
            reason=('SGLANG_CONFIG_USE_PRIVATE_OUTPUT_UNAVAILABLE' if str(error)=='SGLANG_SUPPLY_PRIVATE_OUTPUT_REQUIRES_POSIX'
                else 'SGLANG_CONFIG_USE_PERSISTENCE_UNVERIFIED')
            if reason=='SGLANG_CONFIG_USE_PERSISTENCE_UNVERIFIED':cleanup=['private_artifact_persistence_not_confirmed']
            result['observations']['supply_boot_missing']['value']=sorted(set(result['observations']['supply_boot_missing']['value'])|{'protected_config_use_originals_not_persisted'})
        return EvidenceDraft(status=ExecStatus.ABORTED,data_origin=DataOrigin.EXAMPLE,normal_control={'attempted':False,'succeeded':None},
            observations=result['observations'],artifacts=artifacts,abort_reason=reason,cleanup_errors=cleanup,
            config={'implementation':IMPLEMENTATION,'original_sha256':result['original_sha256'],
                'capture_attempt_sha256':self.inputs['capture_attempt_sha256'],'new_live_execution':False,
                'originals_persisted':bool(artifacts),'whole_check_verified':False})
