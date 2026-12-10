"""Explicit retrospective OBS04 file activation evidence, never full absence."""
from pathlib import Path
from guard.models import Policy,Plan,DataOrigin,ExecStatus,canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import strict_json
from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.base import EvidenceDraft,DraftArtifact
from .sglang_audit_auth_saved_store_executor import retain_originals
from .usage_activity_collection import project_activity_packet
from .trial_scope import _scope
from .log_collection import prepare_log_outputs,publish_log_original

PROFILE='sglang-file-export-activity-originals/1'


class SavedFileActivityExecutor:
    name='boundary_egress';version='0.1.0+sglang-file-activation-originals'
    def __init__(self,config):self.config=config
    def prepare(self,check,env,values):
        _scope(env);c=self.config
        if (check.id!='OBS-04' or check.executor!=self.name or type(c) is not dict or set(c)!={'profile',
                'policy','policy_sha256','selected_plan','selected_plan_raw_sha256','target','target_raw_sha256',
                'prepared','prepared_sha256','packet','packet_sha256'} or c['profile']!=PROFILE):
            raise ValueError('C_FILE_ACTIVITY_EXPLICIT_SELECTION_REQUIRED')
        def doc(path,pin,cap):return strict_json(dependency(c[path],c[pin]),limit=cap)
        policy=Policy.model_validate(doc('policy','policy_sha256',65536))
        plan=Plan.model_validate(doc('selected_plan','selected_plan_raw_sha256',2*1024**2))
        target=doc('target','target_raw_sha256',262144);prepared=doc('prepared','prepared_sha256',65536)
        s=prepared['scope'];selected=plan.item(check.id)
        if (not policy.hash_ok() or policy.data_origin is not DataOrigin.EXAMPLE or values!=policy.values.get('OBS-04')
                or type(values) is not dict or values.get('usage_allowed') is not False
                or not plan.hash_ok() or plan.data_origin is not DataOrigin.EXAMPLE or plan.inputs.policy!=policy.ref()
                or env.ref() not in plan.inputs.environments or not selected.selected or selected.check_revision!=check.revision
                or selected.executor!=self.name or type(target) is not dict
                or target.get('schema')!='guard-kubernetes-request-binding-target/1' or target.get('environment_ref')!=env.ref().model_dump(mode='json')
                or s['environment_sha256']!=env.content_sha256 or s['policy_sha256']!=policy.content_sha256
                or s['plan_sha256']!=plan.content_sha256 or s['target_sha256']!=sha256_hex(canonical_json(target))):
            raise ValueError('C_FILE_ACTIVITY_ENV_PLAN_POLICY_TARGET_MISMATCH')
        packet=doc('packet','packet_sha256',8*1024**2)
        return project_activity_packet(packet,prepared,env=env,policy=policy),policy,plan
    def run(self,check,env,values,adapter,workdir):
        output='file-export-activation-review.json'
        outputs=prepare_log_outputs(workdir,[output])
        originals=Path(workdir)/'source-originals'
        if originals.exists() or originals.is_symlink():
            raise ValueError('C_FILE_ACTIVITY_OUTPUT_NOT_FRESH')
        started=utcnow();report,policy,plan=self.prepare(check,env,values);c=self.config
        refs=[]
        for key in ('prepared','packet'):
            raw=dependency(c[key],c[key+'_sha256'])
            refs.append({'name':'file-activity-'+key+'.json','path':c[key],'sha256':c[key+'_sha256'],'bytes':len(raw)})
        artifacts=retain_originals(refs,workdir)
        path=outputs[output];publish_log_original(path,canonical_json(report))
        artifacts.append(DraftArtifact(name=path.name,path=path,collector=self.name+'/'+self.version))
        observations={o.key:{'value':None,'collected':False} for o in check.required_observations}
        if 'usage_policy_forbidden' in observations:observations['usage_policy_forbidden']={'value':True,'collected':True}
        # No original global reporting field is inferred from file-only events.
        return EvidenceDraft(status=ExecStatus.COMPLETED,data_origin=DataOrigin.EXAMPLE,
            normal_control={'attempted':False,'succeeded':None},challenges=[{'step':step,'attempted':False} for step in check.challenge_steps],
            observations=observations,artifacts=artifacts,started_at=started,finished_at=utcnow(),
            config={'profile':PROFILE,'selected_policy_ref':policy.ref().model_dump(mode='json'),'selected_plan_ref':plan.ref().model_dump(mode='json'),
                'scope':'Source/selection/activation metadata for manager-controlled FILE request-completion exporter only',
                'full_reporting_path_observations_available':False,'actual_JSON_sender_verified':False,'whole_check_verified':False})


def file_activity_factory(config):
    if type(config) is not dict or type(config.get('boundary_egress')) is not dict:raise ValueError('C_FILE_ACTIVITY_EXPLICIT_SELECTION_REQUIRED')
    return SavedFileActivityExecutor(config['boundary_egress'])


def file_activity_recipe_files():
    from . import usage_activity,usage_activity_sensor,usage_activity_collection,usage_selection,usage_settings,usage_settings_sensor
    from .asset_sources import vllm_lifecycle_sensor
    from .log_collection import recipe_files as originals_recipe
    return originals_recipe()|{Path(__file__),*[Path(m.__file__) for m in (usage_activity,usage_activity_sensor,usage_activity_collection,usage_selection,usage_settings,usage_settings_sensor,vllm_lifecycle_sensor)],
        Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt'}
