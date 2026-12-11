"""Pinned Main common configuration reference, never current request admission.

No deployment lookup, target reconstruction, policy edit or credential/body
capture. Historical and saved/current bundle facts retain separate domains.
"""
import re
from datetime import datetime
from pathlib import Path
from guard.models import DataOrigin,canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .trial_scope import _scope,MODEL_ID,MODEL_REVISION
from ..catalog import CHECKS

OWNED=frozenset(['OBS-01','OBS-03','OBS-04','OBS-05','OBS-11','PLT-01','PLT-02','PLT-04','PLT-06',
    'PLT-07','PLT-08','PLT-09','PLT-12','REQ-01','REQ-03','REQ-06','REQ-13'])
VERSIONS={'0.5.22':'baseline','0.5.23':'candidate'}
ARTIFACT='sglang-environment-s-common-reference.json'


def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None

def _document(raw,pin,limit):
    if type(raw) is not bytes or not _hash(pin) or sha256_hex(raw)!=pin:
        raise ValueError('C_ENV_S_REFERENCE_BYTES_CHANGED')
    value=strict_json(raw,limit=limit)
    if type(value) is not dict:raise ValueError('C_ENV_S_REFERENCE_DOCUMENT_REQUIRED')
    return value

def _pairs(rows):
    if type(rows) is not list or len(rows)!=88:raise ValueError('C_ENV_S_REFERENCE_88_REQUIRED')
    pairs=[]
    for row in rows:
        if (type(row) is not dict or row.get('version') not in VERSIONS
                or type(row.get('check_id')) is not str or re.fullmatch('(LIF|REQ|OBS|PLT|SUP)-[0-9]{2}',row['check_id']) is None):
            raise ValueError('C_ENV_S_REFERENCE_ROW_CHANGED')
        pairs.append((row['check_id'],row['version']))
    if len(set(pairs))!=88 or any(sum(v==version for c,v in pairs)!=44 for version in VERSIONS):
        raise ValueError('C_ENV_S_REFERENCE_88_REQUIRED')
    if {c for c,v in pairs if v=='0.5.22'}!={c for c,v in pairs if v=='0.5.23'}:
        raise ValueError('C_ENV_S_REFERENCE_RELEASE_CHECKSETS_CHANGED')
    if set(pairs)!={(c,v) for c in CHECKS for v in VERSIONS}:
        raise ValueError('C_ENV_S_REFERENCE_CHECK_CATALOG_CHANGED')
    return set(pairs)


def _selected(check,env,policy,plan,attempt_id,target_sha256):
    _scope(env)
    if (check.id not in OWNED or not plan.hash_ok() or not policy.hash_ok()
            or plan.inputs.policy!=policy.ref() or env.ref() not in plan.inputs.environments
            or not plan.item(check.id).selected or plan.item(check.id).check_revision!=check.revision
            or plan.item(check.id).executor!=check.executor or not _hash(target_sha256)
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}',attempt_id) is None):
        raise ValueError('C_ENV_S_SELECTED_SCOPE_REQUIRED')
    return {'plan_ref':plan.ref().model_dump(mode='json'),'environment_ref':env.ref().model_dump(mode='json'),
        'product_policy_ref':policy.ref().model_dump(mode='json'),'check_id':check.id,'check_revision':check.revision,
        'attempt_id':attempt_id,'declared_request_binding_target_sha256':target_sha256}


def prepare_environment_s_reference(*,check,env,policy,plan,attempt_id,target_sha256,
        common_raw,common_sha256,reference_raw,reference_sha256,matrix_raw):
    scope=_selected(check,env,policy,plan,attempt_id,target_sha256)
    common=_document(common_raw,common_sha256,262144)
    reference=_document(reference_raw,reference_sha256,262144)
    if (common.get('schema')!='guard-sglang-env-s-common-reference/1'
            or reference.get('schema')!='guard-sglang-env-s-common-reference-88/1'
            or reference.get('common_record_sha256')!=common_sha256
            or common.get('secrets_or_raw_requests_included') is not False):
        raise ValueError('C_ENV_S_REFERENCE_KIND_OR_SCOPE_CHANGED')
    matrix=_document(matrix_raw,reference.get('source_matrix_sha256'),8*1024**2)
    if _pairs(reference.get('rows'))!=_pairs(matrix.get('rows')):
        raise ValueError('C_ENV_S_SOURCE_MATRIX_SCOPE_CHANGED')
    source_rows={(r['check_id'],r['version']):r for r in matrix['rows']}
    if reference.get('counts_unchanged')!=matrix.get('counts'):
        raise ValueError('C_ENV_S_MATRIX_COUNTS_CHANGED')
    for row in reference['rows']:
        if (row.get('configuration_ref')!=reference.get('common_record') or row.get('configuration_only') is not True
                or type(row.get('current_engine_running')) is not bool
                or type(row.get('whole_check_verified_unchanged')) is not bool
                or row['whole_check_verified_unchanged'] is not source_rows[(row['check_id'],row['version'])].get('whole_check_verified')):
            raise ValueError('C_ENV_S_CONFIGURATION_REFERENCE_UPGRADED')
    captured=common.get('captured_utc')
    try:
        if type(captured) is not str or not 0<len(captured)<=40 or datetime.fromisoformat(captured.replace('Z','+00:00')).tzinfo is None:raise ValueError()
    except ValueError:raise ValueError('C_ENV_S_CAPTURE_TIME_REQUIRED') from None
    expected=common.get('expected')
    if (type(expected) is not dict or set(expected.get('versions',[]))!=set(VERSIONS)
            or expected.get('model_repository')!=MODEL_ID or expected.get('model_revision')!=MODEL_REVISION
            or type(expected.get('gpu_count')) is not int or expected['gpu_count']!=1
            or type(expected.get('tp')) is not int or expected['tp']!=1
            or expected.get('policy_mode')!='strict EXAMPLE' or expected.get('input_mode')!='text chat'):
        raise ValueError('C_ENV_S_FIXED_EXPECTATION_CHANGED')
    history=common.get('historical_two_release_observations');current=common.get('observed_current')
    if type(history) is not dict or set(history)!=set(VERSIONS) or type(current) is not dict:
        raise ValueError('C_ENV_S_VERSION_REFERENCE_REQUIRED')
    bundles=current.get('bundle_files');engine=current.get('engine_deployment');gw=current.get('gateway_deployment')
    if type(bundles) is not dict or set(bundles)!=set(VERSIONS) or type(engine) is not dict or type(gw) is not dict:
        raise ValueError('C_ENV_S_CURRENT_DECLARATION_REQUIRED')
    for key in ('desired','ready'):
        if type(engine.get(key)) is not int or engine[key]<0:raise ValueError('C_ENV_S_ENGINE_DECLARATION_INVALID')
    loaded=[]
    for version,side in VERSIONS.items():
        observed=history[version];bundle=bundles[version]
        if (type(observed) is not dict or type(bundle) is not dict or observed.get('side')!=side
                or observed.get('observed_version')!=version or type(observed.get('model_mapping')) is not dict
                or observed['model_mapping'].get('repository_id')!=MODEL_ID
                or observed['model_mapping'].get('revision')!=MODEL_REVISION
                or type(observed['model_mapping'].get('api_model')) is not str or not observed['model_mapping']['api_model']
                or type(bundle.get('loaded_now')) is not bool):raise ValueError('C_ENV_S_HISTORICAL_VERSION_CHANGED')
        old=observed.get('bundle')
        if (type(old) is not dict or any(not _hash(bundle.get(k)) for k in ('bundle_sha256','policy_sha256','target_sha256'))
                or old.get('bundle_sha256')!=bundle['bundle_sha256'] or old.get('runtime_policy_sha256')!=bundle['policy_sha256']
                or old.get('target_sha256')!=bundle['target_sha256'] or old.get('image_digest')!=bundle.get('target_image_digest')
                or type(bundle.get('target_image_digest')) is not str or re.fullmatch('sha256:[0-9a-f]{64}',bundle['target_image_digest']) is None
                or type(observed.get('engine_image_id')) is not str
                or observed['engine_image_id'].rsplit('@',1)[-1]!=bundle['target_image_digest']
                or not _hash(observed.get('selected_target_source_sha256'))):
            raise ValueError('C_ENV_S_BUNDLE_OR_HISTORICAL_IMAGE_CHANGED')
        if bundle['loaded_now']:
            if gw.get('current_symlink')!=old.get('bundle_id'):raise ValueError('C_ENV_S_LOADED_BUNDLE_REFERENCE_CHANGED')
            loaded.append(version)
    if len(loaded)>1:raise ValueError('C_ENV_S_LOADED_BUNDLE_AMBIGUOUS')
    version=env.engine.version;bundle=bundles[version];old=history[version]
    if env.engine.image_digest.rsplit('@',1)[-1]!=bundle['target_image_digest']:
        raise ValueError('C_ENV_S_SELECTED_ENV_IMAGE_REFERENCE_MISMATCH')
    selected_row,=[r for r in reference['rows'] if r['check_id']==check.id and r['version']==version]
    present=engine.get('actual_engine_pod') is not None
    if selected_row['current_engine_running'] and not present:
        raise ValueError('C_ENV_S_CURRENT_ENGINE_REFERENCE_INCONSISTENT')
    return {'schema':'guard-sglang-C-env-s-configuration-input/1','selected_scope':scope,
        'reference_hash_domains':{'common_record_sha256':common_sha256,'reference_88_sha256':reference_sha256,
            'source_matrix_sha256':reference['source_matrix_sha256'],'saved_runtime_bundle_file_sha256':bundle['bundle_sha256'],
            'saved_runtime_target_file_sha256':bundle['target_sha256'],'saved_runtime_policy_file_sha256':bundle['policy_sha256'],
            'historical_selected_target_file_sha256':old['selected_target_source_sha256']},
        'reference_captured_utc':common.get('captured_utc'),'version':version,'input_mode':'text chat',
        'historical_api_model_sha256':sha256_hex(old['model_mapping']['api_model'].encode()),'historical_image_digest':bundle['target_image_digest'],
        'recorded_loaded_bundle_version':loaded[0] if loaded else None,
        'selected_version_bundle_reported_loaded':bundle['loaded_now'],
        'recorded_engine_pod_present':present,'configuration_only':True,
        'recorded_engine_running_for_selected_row':selected_row['current_engine_running'],
        'source_record_ec2_final_sha256':sha256_hex(canonical_json(common.get('ec2_final'))),
        'historical_pod_identity_reused_for_current_target':False,'runtime_policy_is_product_field_policy':False,
        'actual_settings_or_source_authenticated':False,'actual_request_generation_verified':False,
        'actual_actor_or_receiver_verified':False,'dispatch_admitted':False,'whole_check_verified':False}


def attach_environment_s_reference(draft,*,prepared,workdir):
    from guard.executors.base import DraftArtifact
    from .log_collection import prepare_log_outputs,publish_log_original
    flags={'historical_pod_identity_reused_for_current_target','runtime_policy_is_product_field_policy',
        'actual_settings_or_source_authenticated','actual_request_generation_verified',
        'actual_actor_or_receiver_verified','dispatch_admitted','whole_check_verified'}
    fields={'schema','selected_scope','reference_hash_domains','reference_captured_utc','version','input_mode',
        'historical_api_model_sha256','historical_image_digest','recorded_loaded_bundle_version',
        'selected_version_bundle_reported_loaded','recorded_engine_pod_present','configuration_only',
        'recorded_engine_running_for_selected_row','source_record_ec2_final_sha256',*flags}
    if (type(prepared) is not dict or set(prepared)!=fields
            or prepared.get('schema')!='guard-sglang-C-env-s-configuration-input/1'
            or prepared.get('configuration_only') is not True or any(prepared.get(k) is not False for k in flags)
            or prepared.get('version') not in VERSIONS or prepared.get('input_mode')!='text chat'
            or any(a.name==ARTIFACT for a in draft.artifacts)):
        raise ValueError('C_ENV_S_CONFIGURATION_ATTACHMENT_REQUIRED')
    scope=prepared['selected_scope'];hashes=prepared['reference_hash_domains']
    if (type(scope) is not dict or set(scope)!={'plan_ref','environment_ref','product_policy_ref','check_id',
            'check_revision','attempt_id','declared_request_binding_target_sha256'} or scope['check_id'] not in OWNED
            or type(hashes) is not dict or set(hashes)!={'common_record_sha256','reference_88_sha256',
                'source_matrix_sha256','saved_runtime_bundle_file_sha256','saved_runtime_target_file_sha256',
                'saved_runtime_policy_file_sha256','historical_selected_target_file_sha256'}
            or any(not _hash(v) for v in hashes.values()) or not _hash(scope['declared_request_binding_target_sha256'])
            or not _hash(prepared['historical_api_model_sha256']) or not _hash(prepared['source_record_ec2_final_sha256'])):
        raise ValueError('C_ENV_S_CONFIGURATION_ATTACHMENT_REQUIRED')
    if (type(scope['check_revision']) is not int or scope['check_revision']<1
            or type(scope['attempt_id']) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}',scope['attempt_id']) is None
            or type(prepared['historical_image_digest']) is not str or re.fullmatch('sha256:[0-9a-f]{64}',prepared['historical_image_digest']) is None
            or prepared['recorded_loaded_bundle_version'] is not None and prepared['recorded_loaded_bundle_version'] not in VERSIONS
            or any(type(prepared[k]) is not bool for k in ('selected_version_bundle_reported_loaded','recorded_engine_pod_present','recorded_engine_running_for_selected_row'))):
        raise ValueError('C_ENV_S_CONFIGURATION_ATTACHMENT_REQUIRED')
    try:
        t=prepared['reference_captured_utc']
        if type(t) is not str or not 0<len(t)<=40 or datetime.fromisoformat(t.replace('Z','+00:00')).tzinfo is None:raise ValueError()
    except ValueError:raise ValueError('C_ENV_S_CONFIGURATION_ATTACHMENT_REQUIRED') from None
    from guard.models import Ref
    for key,kind in [('plan_ref','PLAN'),('environment_ref','ENV'),('product_policy_ref','POL')]:
        if Ref.model_validate(scope[key]).kind!=kind:raise ValueError('C_ENV_S_CONFIGURATION_ATTACHMENT_REQUIRED')
    path=prepare_log_outputs(workdir,[ARTIFACT])[ARTIFACT];publish_log_original(path,canonical_json(prepared))
    draft.artifacts.append(DraftArtifact(name=ARTIFACT,path=path,collector=prepared['schema']))
    return draft


def review_environment_s_reference_report(store,report_ref,evidence_ref,*,common_raw,common_sha256,
        reference_raw,reference_sha256,matrix_raw):
    from guard.store.packs import get_pack
    from .field_originals import _report_graph,_reader_for_report,_result_for_report,_original
    report,plan,results=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    result=_result_for_report(report,results,evd);raw,artifact=_original(store,evd,ARTIFACT,262144)
    saved=strict_json(raw,limit=262144)
    if type(saved) is not dict or type(saved.get('selected_scope')) is not dict:
        raise ValueError('C_ENV_S_CONFIGURATION_ARTIFACT_CHANGED')
    check=get_pack(store,plan.inputs.pack).checks[evd.check_id]
    expected=prepare_environment_s_reference(check=check,env=store.resolve(evd.environment),
        policy=store.resolve(plan.inputs.policy),plan=plan,attempt_id=evd.execution.attempt_id,
        target_sha256=saved['selected_scope'].get('declared_request_binding_target_sha256'),
        common_raw=common_raw,common_sha256=common_sha256,reference_raw=reference_raw,
        reference_sha256=reference_sha256,matrix_raw=matrix_raw)
    if saved!=expected:raise ValueError('C_ENV_S_CONFIGURATION_ARTIFACT_CHANGED')
    return {'schema':'guard-sglang-C-env-s-reference-report/1','source_report_ref':report.ref().model_dump(mode='json'),
        'evidence_ref':evd.ref().model_dump(mode='json'),'original_result_ref':result.ref().model_dump(mode='json'),
        'original_security_verdict':result.verdicts.security.value,'source_artifact_sha256':artifact.sha256,
        'same_selected_configuration_graph_replayed':True,'configuration':expected,
        'original_observations_and_verdict_preserved':True,'official_report':False,'whole_check_verified':False}


def recipe_files():
    from . import trial_scope
    from .. import catalog
    from .log_collection_report import recipe_files as parent
    return parent()|{Path(__file__),Path(trial_scope.__file__),Path(catalog.__file__)}
