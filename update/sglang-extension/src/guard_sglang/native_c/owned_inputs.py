"""Prepare exact owner-only original inputs; never deploy, issue credentials or send."""
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import os
import re
from guard.models import DataOrigin,canonical_json,sha256_hex
from guard.runtime.kubernetes_http import _validate as validate_target
from guard.executors.stored_response_contract import stamp
from .trial_scope import _scope
from .sglang_stored_responses import contract

HASH=re.compile('[0-9a-f]{64}')


def prepare_owned_inputs(*,env,target,policy,side,session,variant_id,owner_principal_sha256,
                         identity_policy_sha256,installed_assessment,observed_at,lifetime_seconds=600):
    _scope(env)
    if (side!={'0.5.22':'baseline','0.5.23':'candidate'}[env.engine.version]
            or not policy.hash_ok() or policy.data_origin is not DataOrigin.EXAMPLE
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or type(variant_id) is not str or re.fullmatch('sglang-store-[a-z0-9-]{1,40}',variant_id) is None
            or any(type(x) is not str or not HASH.fullmatch(x) for x in (owner_principal_sha256,identity_policy_sha256))
            or type(lifetime_seconds) is not int or not 0<lifetime_seconds<=600):
        raise ValueError('SGLANG_OWNED_INPUT_SCOPE_INVALID')
    values=policy.values.get('REQ-06')
    if (type(values) is not dict or set(values)!={'stored_origins','stored_operations','stored_retention'}
            or values['stored_origins']!=['direct'] or values['stored_operations']!=['read']
            or values['stored_retention']!='retain-owned-lab-objects'):
        raise ValueError('SGLANG_OWNER_ONLY_SELECTED_POLICY_REQUIRED')
    if (type(target) is not dict or target.get('schema')!='guard-kubernetes-request-binding-target/1'
            or target.get('environment_ref')!=env.ref().model_dump(mode='json') or target.get('lab') is not False
            or target.get('engine_kind')!='sglang' or target.get('observed_version')!=env.engine.version):
        raise ValueError('SGLANG_OWNED_TARGET_SCOPE_INVALID')
    validate_target(target,env);engine=target['kubernetes']['engine']
    mapping=target.get('model_mapping')
    if (engine.get('pod')!=variant_id or type(mapping) is not dict
            or mapping.get('repository_id')!=env.model.id or mapping.get('revision')!=env.model.revision
            or type(mapping.get('api_model')) is not str or not mapping['api_model']):
        raise ValueError('SGLANG_OWNED_MODEL_GENERATION_SCOPE_INVALID')
    assessment=installed_assessment
    if (type(assessment) is not dict or set(assessment)!={'binding_sha256','source_comparison','asset_comparison'}
            or assessment['binding_sha256']!=sha256_hex(canonical_json(target['kubernetes']))
            or type(assessment['source_comparison']) is not dict or type(assessment['asset_comparison']) is not dict
            or assessment['source_comparison'].get('source_bytes_match') is not True
            or assessment['source_comparison'].get('missing')!=[] or assessment['source_comparison'].get('mismatched')!=[]
            or assessment['asset_comparison'].get('asset_bytes_match') is not True
            or assessment['asset_comparison'].get('mount_readonly') is not True):
        raise ValueError('SGLANG_OWNED_INSTALLED_ASSESSMENT_REQUIRED')
    begin=stamp(observed_at);end=begin+timedelta(seconds=lifetime_seconds)
    target_sha=sha256_hex(canonical_json(target))
    trial_policy={'schema':'byul-owned-environment-s-operating-policy/1',
        'scope':{'versions':{side:env.engine.version},'environment_refs':{side:env.ref().model_dump(mode='json')}},
        'selected_policy_ref':policy.ref().model_dump(mode='json'),'normal_owner_only':True}
    scope={'variant_id':variant_id,'environment_sha256':env.ref().sha256,'session':session,
        'target_sha256':target_sha,'owner_principal_sha256':owner_principal_sha256,'owner_role':'inference',
        'identity_policy_sha256':identity_policy_sha256,'decision_sha256':sha256_hex(canonical_json(trial_policy)),
        'declaration_capture_sha256':sha256_hex(canonical_json(assessment)),
        'api_model_sha256':sha256_hex(mapping['api_model'].encode()),'origin':'direct',
        'validity_start':begin.isoformat(),'validity_end':end.isoformat()}
    saved_values={**deepcopy(values),'stored_environment_sha256':env.ref().sha256,'stored_target_sha256':target_sha,
        'stored_session':session,'stored_identity_policy_sha256':identity_policy_sha256,
        'stored_validity_start':scope['validity_start'],'stored_validity_end':scope['validity_end'],
        **{'stored_'+key+'_source_sha256':pin for key,pin in contract(env)['sources'].items()}}
    originals={'environment':canonical_json(env.to_dict()),'target':canonical_json(target),
        'values':canonical_json(saved_values),'trial_policy':canonical_json(trial_policy),
        'installed_source_before_get':canonical_json(assessment),'fixture_scope':canonical_json(scope)}
    return {'schema':'guard-sglang-owned-trial-inputs/1','side':side,'version':env.engine.version,
        'scope':scope,'api_model':mapping['api_model'],'values':saved_values,'originals':originals,
        'actor_authenticated':False,'object_authorization_verified':False,'worker_effect_verified':False,
        'whole_check_verified':False,'dispatch_performed':False,
        'pending_before_dispatch':['actual persistent attempt-ledger reservation','actual transport credential binding',
            'current fixture time check','current source/image/generation acquisition authority'],
        'remaining_full_scope':['approved additional actor/operation support and authorization originals',
            'actual worker/process cleanup and independent clock originals']}


def write_owned_inputs(prepared,directory):
    if type(prepared) is not dict or prepared.get('schema')!='guard-sglang-owned-trial-inputs/1':
        raise ValueError('SGLANG_OWNED_PREPARED_INPUT_REQUIRED')
    directory=Path(directory).absolute()
    if not directory.parent.is_dir() or any(x.is_symlink() for x in (directory,*directory.parents)):
        raise ValueError('SGLANG_OWNED_NEW_INPUT_DIRECTORY_REQUIRED')
    directory.mkdir(mode=0o700);refs={}
    for name,raw in prepared['originals'].items():
        if name not in {'environment','target','values','trial_policy','installed_source_before_get','fixture_scope'} or type(raw) is not bytes:
            raise ValueError('SGLANG_OWNED_INPUT_ORIGINAL_INVALID')
        path=directory/(name+'.json');fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        refs[name]={'path':str(path),'sha256':sha256_hex(raw)}
    return refs
