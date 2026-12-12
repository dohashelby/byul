"""Prepare, collect and retain selected harmless access effects for PLT01."""
from copy import deepcopy
from pathlib import Path
import re,os
from guard.models import DataOrigin,ExecStatus,canonical_json,sha256_hex,utcnow
from guard.adapters.vllm_file_read_sensor import dependency
from guard.runtime.bounded import strict_json
from .trial_scope import _scope
from .permission_effects_agent import validate,CONTEXT
from .worker_permission_binding import REQUIRED_INPUTS as WORKER_REQUIRED_INPUTS, bind_pins, load_inputs

PROFILE='sglang-owned-permission-effects/1'
WORKER_KEYS={'records','roster','launch','host_namespaces'}


def _worker_config(worker):
    """Validate the optional pinned worker originals configuration."""
    if (type(worker) is not dict or set(worker)-WORKER_KEYS or 'records' not in worker):
        raise ValueError('C_PERMISSION_WORKER_INPUTS_INVALID')
    records=worker['records']
    if (type(records) is not list or not 1<=len(records)<=4
            or any(type(r) is not dict or set(r)!={'path','sha256'} for r in records)):
        raise ValueError('C_PERMISSION_WORKER_INPUTS_INVALID')
    for key in ('roster','launch','host_namespaces'):
        if key in worker and (type(worker[key]) is not dict or set(worker[key])!={'path','sha256'}):
            raise ValueError('C_PERMISSION_WORKER_INPUTS_INVALID')
    return worker


def _worker_artifact_refs(worker):
    refs=[]
    for entry in worker['records']:
        raw=dependency(entry['path'],entry['sha256']);value=strict_json(raw,limit=262144)
        if type(value) is not dict or type(value.get('rank')) is not int:raise ValueError('C_PERMISSION_WORKER_RECORD_CHANGED')
        refs.append({'name':'worker-permission-rank-'+str(value['rank'])+'.json','path':entry['path'],
            'sha256':sha256_hex(raw),'bytes':len(raw)})
    for key,name in (('roster','worker-process-roster.json'),('launch','container-launch-permissions.json'),
            ('host_namespaces','host-namespace-reference.json')):
        if key in worker:
            raw=dependency(worker[key]['path'],worker[key]['sha256'])
            refs.append({'name':name,'path':worker[key]['path'],'sha256':sha256_hex(raw),'bytes':len(raw)})
    return refs


def project_observations(check,prepared,worker,*,env):
    """Recompute the immutable PLT-01 observation projection from saved originals."""
    observations={o.key:{'value':None,'collected':False} for o in check.required_observations}
    for key in ('permission_scan_complete','process_scan_complete'):
        if key in observations:observations[key]={'value':False,'collected':True}
    binding=None
    if type(prepared) is not dict:raise ValueError('C_PERMISSION_PREPARATION_REQUIRED')
    if prepared.get('worker') is not None:
        binding=bind_pins(prepared['worker'],worker,env=env)
        for key,value in binding['observations'].items():
            if key in observations:observations[key]=value
    return observations,binding


def _worker_pins(worker, *, env):
    """Accept either pinned paths (executor config) or an already pinned receipt."""
    if type(worker) is not dict or not worker.get('records'):
        raise ValueError('C_PERMISSION_WORKER_INPUTS_INVALID')
    records=worker['records']
    if all(type(r) is dict and set(r)=={'name','sha256','bytes'} for r in records):
        for key in ('roster','launch','host_namespaces'):
            pin=worker.get(key)
            if pin is not None and (type(pin) is not dict or set(pin)!={'name','sha256','bytes'}):
                raise ValueError('C_PERMISSION_WORKER_INPUTS_INVALID')
        return deepcopy(worker)
    _,pins=load_inputs(_worker_config(worker),env=env)
    return pins


def prepare_permission_effects(*,env,policy,inputs,target_sha256,plan_sha256,attempt_sha256,worker=None):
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
    pins=None
    if worker is not None:
        pins=_worker_pins(worker,env=env)
        assets['worker-permission-agent.py']=Path(__file__).with_name('worker_permission_agent.py').read_bytes()
        assets['worker-permission-binding.py']=Path(__file__).with_name('worker_permission_binding.py').read_bytes()
    return assets,{'schema':'guard-sglang-permission-effects-preparation/1','profile':PROFILE,
        'environment_ref':env.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'target_sha256':target_sha256,'plan_sha256':plan_sha256,'attempt_sha256':attempt_sha256,'input':deepcopy(inputs),
        'worker':pins,'worker_required_inputs':list(WORKER_REQUIRED_INPUTS),
        'assets':{name:{'sha256':sha256_hex(body),'bytes':len(body)} for name,body in assets.items()},
        'creates_target_or_credentials':False,'producer_authenticated':False,'whole_check_verified':False,
        'entrypoint':'Private asset collect(inputs, helper_path) inside already approved selected process; never helper.install/instrument/probe',
        'required_install_inputs':['existing approved fixture root/directories bound by device/inode/UID/mode',
            'same actual process context and source/role/target binding from B/main','two harmless owned controls; no host/credential/device path stimulus']}


def review_permission_effects(raw,prepared,*,env,worker=None):
    _scope(env)
    if (type(prepared) is not dict or prepared.get('schema')!='guard-sglang-permission-effects-preparation/1'
            or prepared.get('environment_ref')!=env.ref().model_dump(mode='json')):raise ValueError('C_PERMISSION_PREPARATION_REQUIRED')
    inputs=validate(prepared['input'])
    if prepared['assets']['inputs.json']['sha256']!=sha256_hex(canonical_json(inputs)):
        raise ValueError('C_PERMISSION_INPUT_CHANGED')
    binding=None
    if prepared.get('worker') is not None:
        binding=bind_pins(prepared['worker'],worker,env=env)
    elif worker is not None:
        raise ValueError('C_PERMISSION_WORKER_INPUTS_UNEXPECTED')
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
    missing=['actual source/role and target/attempt capture authority','complete process/mount/device/host privilege inventory',
        'actual model inference control; harmless allowed file write is not inference','selected real denied resource effects beyond this own fixture scope']
    if binding is None:missing.extend(WORKER_REQUIRED_INPUTS)
    else:missing.extend(binding['missing'])
    return {'schema':'guard-sglang-permission-effect-review/1','original_sha256':sha256_hex(raw),
        'input_sha256':value['input_sha256'],'environment_ref':prepared['environment_ref'],
        'selected_effect_claims':value['effects'],'worker_permission_binding':binding,
        'permission_scan_complete':bool(binding and binding['permission_scan_complete']),
        'process_scan_complete':bool(binding and binding['process_scan_complete']),
        'same_supplied_process_and_fixture_identity':True,
        'actual_worker_role_authenticated':False,'whole_permission_scope_verified':False,'whole_check_verified':False,
        'missing':missing}


class SavedPermissionEffectsExecutor:
    name='container_config';version='0.1.0+sglang-owned-permission-effects'
    def __init__(self,config):self.config=config
    def prepare(self,check,env,values):
        c=self.config
        keys={'profile','prepared','prepared_sha256','original','original_sha256','policy','policy_sha256'}
        if (check.id!='PLT-01' or check.executor!=self.name or type(c) is not dict
                or set(c)-keys-{'worker'} or not keys<=set(c) or c['profile']!=PROFILE
                or any(type(v) is not str or not v for k,v in c.items() if k!='worker')):
            raise ValueError('C_PERMISSION_EXECUTOR_SELECTION_INVALID')
        prepared=strict_json(dependency(c['prepared'],c['prepared_sha256']),limit=65536)
        original=dependency(c['original'],c['original_sha256'])
        from guard.models import Policy
        policy=Policy.model_validate(strict_json(dependency(c['policy'],c['policy_sha256']),limit=65536))
        if type(values) is not dict or policy.values.get('PLT-01')!=values:raise ValueError('C_PERMISSION_POLICY_REQUIRED')
        # Rebuild the entire preparation, including unchanged helper/source pins
        # and original selected policy. Caller values cannot change a receipt.
        _,expected=prepare_permission_effects(env=env,policy=policy,inputs=prepared['input'],
            target_sha256=prepared['target_sha256'],plan_sha256=prepared['plan_sha256'],attempt_sha256=prepared['attempt_sha256'],
            worker=c.get('worker'))
        if prepared!=expected:raise ValueError('C_PERMISSION_PREPARATION_CHANGED')
        worker=None
        if prepared.get('worker') is not None:
            worker,_=load_inputs(_worker_config(c['worker']),env=env)
        result=review_permission_effects(original,prepared,env=env,worker=worker)
        return prepared,original,result
    def run(self,check,env,values,adapter,workdir):
        from guard.executors.base import EvidenceDraft,DraftArtifact
        from .sglang_audit_auth_saved_store_executor import retain_originals
        started=utcnow();prepared,original,report=self.prepare(check,env,values)
        refs=[]
        for key,name in [('original','permission-effects.json'),('prepared','permission-preparation.json'),('policy','permission-policy.json')]:
            body=dependency(self.config[key],self.config[key+'_sha256'])
            refs.append({'name':name,'path':self.config[key],'sha256':sha256_hex(body),'bytes':len(body)})
        worker_bodies={}
        if prepared.get('worker') is not None:
            refs.extend(_worker_artifact_refs(_worker_config(self.config['worker'])))
            for ref in refs[3:]:
                worker_bodies[ref['name']]=dependency(ref['path'],ref['sha256'])
        artifacts=retain_originals(refs,workdir)
        path=Path(workdir)/'permission-review.json'
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(canonical_json(report));stream.flush();os.fsync(stream.fileno())
        artifacts.append(DraftArtifact(name=path.name,path=path,collector=self.name+'/'+self.version))
        observations,binding=project_observations(check,prepared,worker_bodies,env=env)
        # An unqualified own fixture does not become official worker access or
        # a normal inference. Existing original rules receive missing values.
        return EvidenceDraft(status=ExecStatus.COMPLETED,data_origin=DataOrigin.EXAMPLE,
            normal_control={'attempted':False,'succeeded':None},
            challenges=[{'step':s,'attempted':False} for s in check.challenge_steps],observations=observations,
            artifacts=artifacts,started_at=started,finished_at=utcnow(),
            config={'profile':PROFILE,'source_effect_review_only':True,'actual_worker_role_authenticated':False,
                'selected_effects_consumed':True,'whole_permission_scope_verified':False,
                'worker_records_complete':bool(binding and binding['worker_records_complete']),
                'worker_roster_bound':bool(binding and binding['worker_roster_bound']),
                'device_scope_complete':bool(binding and binding['device_scope_complete']),
                'permission_scan_complete':bool(binding and binding['permission_scan_complete']),
                'process_scan_complete':bool(binding and binding['process_scan_complete']),
                'prepared_sha256':self.config['prepared_sha256'],'policy_sha256':self.config['policy_sha256'],
                'source_target_plan_attempt_claims':{k:prepared[k] for k in ('target_sha256','plan_sha256','attempt_sha256')}})


def permission_factory(config):
    if type(config) is not dict or config.get('lab_activation') or config.get('record_attestation'):
        raise ValueError('C_PERMISSION_EXECUTOR_SELECTION_INVALID')
    return SavedPermissionEffectsExecutor(config.get('permission_effects'))


def permission_recipe_files():
    from guard.adapters import vllm_worker_security_sensor as helper
    return {Path(helper.__file__),Path(__file__),Path(__file__).with_name('permission_effects_agent.py'),
        Path(__file__).with_name('worker_permission_agent.py'),Path(__file__).with_name('worker_permission_binding.py')}
