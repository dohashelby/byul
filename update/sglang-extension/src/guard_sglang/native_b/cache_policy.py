"""Approved cache-file policy comparison over existing cache observations.

A returned path, a later file hash sample or a stable stat identity is not the
cache key, the bytes read by the loader, the publication writer/replace or a
pre-use refusal effect. Approval is supplied independently and is never
inferred from an observation.
"""
from copy import deepcopy

from guard.models import sha256_hex
from guard.runtime.bounded import strict_json

from .recording import _hash

SCHEMA='guard-sglang-cache-policy-approval/1'
SCOPE=('environment_sha256','target_sha256','binding_sha256','attempt_sha256',
    'policy_sha256','normal_launch_plan_sha256')
CONTROLS=('exclusive_cache_root_writer','atomic_publication_rename',
    'pre_use_content_verification','normal_and_modified_trial_comparison')
MAX_FILES=64
MAX_BYTES=16*1024*1024
REQUIRED_ORIGINALS={
    'exclusive_cache_root_writer':'actual_publication_writer_and_exclusive_root_original',
    'atomic_publication_rename':'actual_atomic_publication_rename_original',
    'pre_use_content_verification':'actual_pre_use_content_verification_or_refusal_effect_original',
    'normal_and_modified_trial_comparison':'actual_normal_and_modified_cache_trial_pair'}
FIXED_GAPS=(
    'actual_cache_key_derivation_and_approval',
    'actual_cache_content_bytes_at_loader_read',
    'actual_native_dependency_and_inductor_cache_path')


def _file(value):
    if (type(value) is not dict or set(value) not in (
                {'sha256','bytes'},{'path_hmac_sha256','sha256','bytes'})
            or 'path_hmac_sha256' in value and not _hash(value['path_hmac_sha256'])
            or not _hash(value['sha256'])
            or type(value['bytes']) is not int or not 0<value['bytes']<=MAX_BYTES):
        raise ValueError('SGLANG_CACHE_POLICY_FILE_UNVERIFIED')
    return deepcopy(value)


def validate_cache_policy(raw, pin, *, version, scope):
    """Validate one explicitly approved file-list original, never an observation."""
    if (type(raw) is not bytes or not 0<len(raw)<=262144 or not _hash(pin)
            or sha256_hex(raw)!=pin or type(version) is not str
            or version not in ('0.5.22','0.5.23') or type(scope) is not dict
            or set(scope)!=set(SCOPE) or any(not _hash(scope[key]) for key in SCOPE)):
        raise ValueError('SGLANG_CACHE_POLICY_ORIGINAL_UNVERIFIED')
    value=strict_json(raw,limit=262144)
    fields={'schema','version','data_origin','scope','approved_files','controls',
        'normal_consumption_required'}
    if (type(value) is not dict or set(value)!=fields or value['schema']!=SCHEMA
            or value['version']!=version or value['data_origin']!='EXAMPLE'
            or value['scope']!=scope or type(value['approved_files']) is not list
            or not 1<=len(value['approved_files'])<=MAX_FILES
            or type(value['controls']) is not list or len(value['controls'])>len(CONTROLS)
            or len(set(value['controls']))!=len(value['controls'])
            or any(type(control) is not str or control not in CONTROLS
                for control in value['controls'])
            or type(value['normal_consumption_required']) is not bool):
        raise ValueError('SGLANG_CACHE_POLICY_VALUE_UNVERIFIED')
    files=[_file(item) for item in value['approved_files']]
    paths=[item['path_hmac_sha256'] for item in files if 'path_hmac_sha256' in item]
    contents=[(item['sha256'],item['bytes']) for item in files if 'path_hmac_sha256' not in item]
    if len(paths)!=len(set(paths)) or len(contents)!=len(set(contents)):
        raise ValueError('SGLANG_CACHE_POLICY_APPROVAL_AMBIGUOUS')
    return {'schema':SCHEMA,'version':version,'data_origin':'EXAMPLE',
        'scope':deepcopy(scope),'approved_files':files,
        'controls':list(value['controls']),
        'normal_consumption_required':value['normal_consumption_required'],
        'policy_sha256':pin}


def engine_generation(*, version, environment_ref, target_sha256, binding_sha256):
    if (type(version) is not str or version not in ('0.5.22','0.5.23')
            or type(environment_ref) is not dict or not _hash(environment_ref.get('sha256'))
            or not _hash(target_sha256) or not _hash(binding_sha256)):
        raise ValueError('SGLANG_CACHE_ENGINE_GENERATION_UNVERIFIED')
    return {'version':version,'environment_sha256':environment_ref['sha256'],
        'target_sha256':target_sha256,'binding_sha256':binding_sha256}


def _unavailable(version, generation, lineages, operation_returns):
    missing=sorted(set(FIXED_GAPS)|{'approved_cache_key_and_content_policy'})
    return {'schema':'guard-sglang-cache-policy-review/1','version':version,
        'engine_generation':deepcopy(generation),'policy_sha256':None,
        'approval_policy_available':False,'approved_files':[],
        'lineages':[],'operation_returns':[],
        'files':[],'approved_content_sample_observed':False,
        'unapproved_content_sample_observed':False,
        'approved_content_mismatch_observed':False,
        'controls':[{'control':control,'required_original':REQUIRED_ORIGINALS[control],
            'verified':False} for control in CONTROLS],
        'normal_consumption_verified':False,'policy_effect_verified':False,
        'pre_use_refusal_effect_verified':False,
        'cache_policy_enforcement_verified':False,'whole_scope_complete':False,
        'missing':missing}


def review_cache_policy(*, policy, version, engine_generation, lineages, operation_returns,
        correspondences=None):
    """Compare approved paths/content samples; every actual effect stays separate."""
    if policy is None:
        return _unavailable(version,engine_generation,lineages,operation_returns)
    if (type(policy) is not dict or policy.get('schema')!=SCHEMA or policy.get('version')!=version
            or type(policy.get('scope')) is not dict):
        raise ValueError('SGLANG_CACHE_POLICY_REVIEW_INPUT_UNVERIFIED')
    if (policy['scope']['environment_sha256']!=engine_generation['environment_sha256']
            or policy['scope']['target_sha256']!=engine_generation['target_sha256']
            or policy['scope']['binding_sha256']!=engine_generation['binding_sha256']):
        raise ValueError('SGLANG_CACHE_POLICY_ENGINE_GENERATION_UNVERIFIED')
    approved_paths={item['path_hmac_sha256']:item for item in policy['approved_files']
        if 'path_hmac_sha256' in item}
    approved_contents=[item for item in policy['approved_files']
        if 'path_hmac_sha256' not in item]
    samples={}
    for row in correspondences or []:
        if type(row) is not dict or type(row.get('candidates')) is not list:continue
        for candidate in row['candidates']:
            if (type(candidate) is not dict
                    or candidate.get('eligible_post_load_file_sample_correspondence') is not True
                    or not _hash(candidate.get('path_hmac_sha256'))):continue
            samples.setdefault(candidate['path_hmac_sha256'],candidate)
    files=[]
    for lineage in lineages:
        if type(lineage) is not dict or not _hash(lineage.get('selected_file_path_hmac_sha256')):
            continue
        path=lineage['selected_file_path_hmac_sha256']
        target=approved_paths.get(path);sample=samples.get(path)
        content=[item for item in approved_contents if sample is not None
            and item['sha256']==sample.get('sample_sha256')
            and item['bytes']==sample.get('sample_bytes')]
        matched=bool(sample and (target is not None and sample.get('sample_sha256')==target['sha256']
            and sample.get('sample_bytes')==target['bytes'] or target is None and len(content)==1))
        mismatch=bool(sample and target is not None and not matched)
        files.append({'path_hmac_sha256':path,'approved_path_entry_present':target is not None,
            'approved_content_entry_present':bool(target is not None or content),
            'approval_match_scope':('PATH_AND_CONTENT' if target is not None and matched else
                'APPROVED_CONTENT' if target is None and matched else
                'PATH_WITH_OTHER_CONTENT' if mismatch else None),
            'post_load_sample_observed':sample is not None,
            'sample_sha256':None if sample is None else sample.get('sample_sha256'),
            'sample_bytes':None if sample is None else sample.get('sample_bytes'),
            'approved_sample_digest_match':matched,
            'approved_path_with_other_content_sample_observed':mismatch,
            'unapproved_path_sample_observed':bool(sample and target is None and not content),
            'bytes_at_actual_loader_read_verified':False,
            'source_qualified_lineage':lineage.get('source_qualified') is True,
            'cache_policy_enforcement_verified':False})
    outcomes=[]
    for row in operation_returns:
        if type(row) is not dict:continue
        path=row.get('scope_path_hmac_sha256')
        outcomes.append({'point':row.get('point'),'outcome':row.get('outcome'),
            'source_qualified':row.get('source_qualified') is True,
            'scope_path_hmac_sha256':path,
            'approved_path_entry_present':path in approved_paths if _hash(path) else None,
            'cold_cache_or_warm_hit_verified':False,
            'actual_publication_or_refusal_verified':False})
    missing=set(FIXED_GAPS)
    for control in policy['controls']:
        missing.add(REQUIRED_ORIGINALS[control])
    if not files:missing.add('source_qualified_cache_file_lineage_unobserved')
    if any(item['unapproved_path_sample_observed'] for item in files):
        missing.add('unapproved_cache_content_sample_observed')
    if any(item['approved_path_with_other_content_sample_observed'] for item in files):
        missing.add('approved_cache_path_with_unapproved_content_sample_observed')
    if not any(item['approved_sample_digest_match'] for item in files):
        missing.add('approved_content_post_load_sample_unobserved')
    if not any(row['source_qualified'] for row in outcomes):
        missing.add('source_qualified_cache_outcome_unobserved')
    return {'schema':'guard-sglang-cache-policy-review/1','version':version,
        'engine_generation':deepcopy(engine_generation),
        'policy_sha256':policy['policy_sha256'],'approval_policy_available':True,
        'approved_files':deepcopy(policy['approved_files']),
        'lineages':deepcopy(lineages),'operation_returns':deepcopy(operation_returns),
        'files':files,'outcomes':outcomes,
        'approved_content_sample_observed':any(item['approved_sample_digest_match'] for item in files),
        'unapproved_content_sample_observed':any(item['unapproved_path_sample_observed'] for item in files),
        'approved_content_mismatch_observed':any(
            item['approved_path_with_other_content_sample_observed'] for item in files),
        'controls':[{'control':control,'required_original':REQUIRED_ORIGINALS[control],
            'verified':False} for control in policy['controls']],
        'normal_consumption_verified':False,'policy_effect_verified':False,
        'pre_use_refusal_effect_verified':False,
        'cache_policy_enforcement_verified':False,'whole_scope_complete':False,
        'missing':sorted(missing)}
