"""Prepare, collect and retain selected harmless access effects for PLT01."""
from copy import deepcopy
from pathlib import Path
import re,os
from guard.models import DataOrigin,ExecStatus,canonical_json,sha256_hex,utcnow
from guard.adapters.vllm_file_read_sensor import dependency
from guard.runtime.bounded import strict_json
from .trial_scope import _scope
from .permission_effects_agent import validate,CONTEXT

PROFILE='sglang-owned-permission-effects/1'


def prepare_permission_effects(*,env,policy,inputs,target_sha256,plan_sha256,attempt_sha256):
    _scope(env);validate(inputs);values=policy.values.get('PLT-01')
    if (not policy.hash_ok() or type(values) is not dict
            or set(values)!={'allowed_capabilities','allowed_mounts','allowed_devices','require_non_root','allowed_exec_writable_paths'}
            or type(values['require_non_root']) is not bool or any(type(values[k]) is not list or any(type(x) is not str for x in values[k])
                for k in values if k!='require_non_root')
            or any(type(x) is not str or re.fullmatch('[0-9a-f]{64}',x) is None for x in (target_sha256,plan_sha256,attempt_sha256))):
        raise ValueError('C_PERMISSION_APPROVED_POLICY_SCOPE_REQUIRED')
    from guard.adapters import vllm_worker_security_sensor as helper
    raw=Path(helper.__file__).read_bytes()
    if sha256_hex(raw)!=inputs['helper_sha256']:raise ValueError('C_PERMISSION_UPSTREAM_HELPER_CHANGED')
    agent=Path(__file__).with_name('permission_effects_agent.py').read_bytes()
    assets={'guard_os_security_helpers.py':raw,'sglang_permission_effects.py':agent,'inputs.json':canonical_json(inputs)}
    return assets,{'schema':'guard-sglang-permission-effects-preparation/1','profile':PROFILE,
        'environment_ref':env.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'target_sha256':target_sha256,'plan_sha256':plan_sha256,'attempt_sha256':attempt_sha256,'input':deepcopy(inputs),
        'assets':{name:{'sha256':sha256_hex(body),'bytes':len(body)} for name,body in assets.items()},
        'creates_target_or_credentials':False,'producer_authenticated':False,'whole_check_verified':False,
        'entrypoint':'Private asset collect(inputs, helper_path) inside already approved selected process; never helper.install/instrument/probe',
        'required_install_inputs':['existing approved fixture root/directories bound by device/inode/UID/mode',
            'same actual process context and source/role/target binding from B/main','two harmless owned controls; no host/credential/device path stimulus']}


def review_permission_effects(raw,prepared,*,env):
    _scope(env)
    if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-permission-effects-preparation/1'
            or prepared.get('environment_ref')!=env.ref().model_dump(mode='json')):raise ValueError('C_PERMISSION_PREPARATION_REQUIRED')
    inputs=validate(prepared['input'])
    if prepared['assets']['inputs.json']['sha256']!=sha256_hex(canonical_json(inputs)):
        raise ValueError('C_PERMISSION_INPUT_CHANGED')
    value=strict_json(raw,limit=65536)
    fields={'schema','session','context','input_sha256','helper_sha256','agent_sha256','started_monotonic_ns','finished_monotonic_ns',
        'effects','probe_process_is_engine_worker_verified','producer_authenticated','whole_permission_scope_verified','normal_inference_verified','whole_check_verified'}
    if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-sglang-permission-effects/1'
            or value['session']!=inputs['session'] or value['context']!=inputs['context']
            or value['input_sha256']!=sha256_hex(canonical_json(inputs)) or value['helper_sha256']!=inputs['helper_sha256']
            or value['agent_sha256']!=prepared['assets']['sglang_permission_effects.py']['sha256']
            or any(value[k] is not False for k in ('probe_process_is_engine_worker_verified','producer_authenticated',
                'whole_permission_scope_verified','normal_inference_verified','whole_check_verified'))
            or any(type(value[k]) is not int or value[k]<0 for k in ('started_monotonic_ns','finished_monotonic_ns'))
            or value['started_monotonic_ns']>value['finished_monotonic_ns'] or type(value['effects']) is not list or len(value['effects'])!=2):
        raise ValueError('C_PERMISSION_EFFECT_ORIGINAL_INVALID')
    expected={r['name']:r for r in inputs['directories']};seen=set()
    for row in value['effects']:
        if (type(row) is not dict or set(row)!={'name','expected','outcome','directory_identity'}
                or row['name'] not in expected or row['name'] in seen
                or row['expected']!=expected[row['name']]['expected'] or row['outcome'] not in {'succeeded','denied','absent','error'}
                or row['directory_identity']!={k:expected[row['name']][k] for k in ('device','inode','uid','mode')}):
            raise ValueError('C_PERMISSION_EFFECT_IDENTITY_CHANGED')
        seen.add(row['name'])
    return {'schema':'guard-sglang-permission-effect-review/1','original_sha256':sha256_hex(raw),
        'input_sha256':value['input_sha256'],'environment_ref':prepared['environment_ref'],
        'selected_effect_claims':value['effects'],'same_supplied_process_and_fixture_identity':True,
        'actual_worker_role_authenticated':False,'whole_permission_scope_verified':False,'whole_check_verified':False,
        'missing':['actual source/role and target/attempt capture authority','complete process/mount/device/host privilege inventory',
            'actual model inference control; harmless allowed file write is not inference','selected real denied resource effects beyond this own fixture scope']}


class SavedPermissionEffectsExecutor:
    name='container_config';version='0.1.0+sglang-owned-permission-effects'
    def __init__(self,config):self.config=config
    def prepare(self,check,env,values):
        c=self.config
        if (check.id!='PLT-01' or check.executor!=self.name or type(c) is not dict
                or set(c)!={'profile','prepared','prepared_sha256','original','original_sha256','policy','policy_sha256'} or c['profile']!=PROFILE
                or any(type(v) is not str or not v for v in c.values())):raise ValueError('C_PERMISSION_EXECUTOR_SELECTION_INVALID')
        prepared=strict_json(dependency(c['prepared'],c['prepared_sha256']),limit=65536)
        original=dependency(c['original'],c['original_sha256'])
        from guard.models import Policy
        policy=Policy.model_validate(strict_json(dependency(c['policy'],c['policy_sha256']),limit=65536))
        if type(values) is not dict or policy.values.get('PLT-01')!=values:raise ValueError('C_PERMISSION_POLICY_REQUIRED')
        # Rebuild the entire preparation, including unchanged helper/source pins
        # and original selected policy. Caller values cannot change a receipt.
        _,expected=prepare_permission_effects(env=env,policy=policy,inputs=prepared['input'],
            target_sha256=prepared['target_sha256'],plan_sha256=prepared['plan_sha256'],attempt_sha256=prepared['attempt_sha256'])
        if prepared!=expected:raise ValueError('C_PERMISSION_PREPARATION_CHANGED')
        result=review_permission_effects(original,prepared,env=env)
        return prepared,original,result
    def run(self,check,env,values,adapter,workdir):
        from guard.executors.base import EvidenceDraft,DraftArtifact
        from .sglang_audit_auth_saved_store_executor import retain_originals
        started=utcnow();prepared,original,report=self.prepare(check,env,values)
        refs=[]
        for key,name in [('original','permission-effects.json'),('prepared','permission-preparation.json'),('policy','permission-policy.json')]:
            body=dependency(self.config[key],self.config[key+'_sha256'])
            refs.append({'name':name,'path':self.config[key],'sha256':sha256_hex(body),'bytes':len(body)})
        artifacts=retain_originals(refs,workdir)
        path=Path(workdir)/'permission-review.json'
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(canonical_json(report));stream.flush();os.fsync(stream.fileno())
        artifacts.append(DraftArtifact(name=path.name,path=path,collector=self.name+'/'+self.version))
        observations={o.key:{'value':None,'collected':False} for o in check.required_observations}
        for key in ('permission_scan_complete','process_scan_complete'):
            if key in observations:observations[key]={'value':False,'collected':True}
        # An unqualified own fixture does not become official worker access or
        # a normal inference. Existing original rules receive missing values.
        return EvidenceDraft(status=ExecStatus.COMPLETED,data_origin=DataOrigin.EXAMPLE,
            normal_control={'attempted':False,'succeeded':None},
            challenges=[{'step':s,'attempted':False} for s in check.challenge_steps],observations=observations,
            artifacts=artifacts,started_at=started,finished_at=utcnow(),
            config={'profile':PROFILE,'source_effect_review_only':True,'actual_worker_role_authenticated':False,
                'selected_effects_consumed':True,'whole_permission_scope_verified':False,
                'prepared_sha256':self.config['prepared_sha256'],'policy_sha256':self.config['policy_sha256'],
                'source_target_plan_attempt_claims':{k:prepared[k] for k in ('target_sha256','plan_sha256','attempt_sha256')}})


def permission_factory(config):
    if type(config) is not dict or config.get('lab_activation') or config.get('record_attestation'):
        raise ValueError('C_PERMISSION_EXECUTOR_SELECTION_INVALID')
    return SavedPermissionEffectsExecutor(config.get('permission_effects'))


def permission_recipe_files():
    from guard.adapters import vllm_worker_security_sensor as helper
    return {Path(helper.__file__),Path(__file__),Path(__file__).with_name('permission_effects_agent.py')}
