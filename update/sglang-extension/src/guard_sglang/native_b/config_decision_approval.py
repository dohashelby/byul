"""Independent SUP04 file/module selection -> existing import decision input.

Observed file hashes never become approval here. Reuses the original bounded
approval/current probe validator and the fixed decision-source contract.
This review does not install the decision observer or import selected code.
"""
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from . import config_decision,config_import_observation as source,config_decision_observation as probe
from .worker_dependency_batch import prepare_approved_worker_dependencies

MODULES=(source.HF,source.AUTO,probe.RESOLVER_MODULE)


def prepare_approved_config_decision(probe_envelope,*,probe_config,approved_raw,approved_sha256,
        modules_raw,modules_sha256,batch_total_file_bytes,total_file_bytes,supply_session_receipt=None):
    """Approval fields come from the independently selected document bytes.

    A planning actor cannot establish the identity at a later engine call.
    The file probe and approval origin remain separate qualifications.
    """
    planned=prepare_approved_worker_dependencies(probe_envelope,probe_config=probe_config,
        approved_raw=approved_raw,approved_sha256=approved_sha256,modules_raw=modules_raw,
        modules_sha256=modules_sha256,batch_total_file_bytes=batch_total_file_bytes,total_file_bytes=total_file_bytes)
    approved=strict_json(approved_raw,limit=2097152);modules=strict_json(modules_raw,limit=2097152)
    files={(e['root'],e['relative']):e for e in approved['artifacts']}
    selected={e['module']:e for e in modules['modules']};pins={};missing=[];rows=[]
    expected_hf=config_decision.supply.release(probe_config['version'])['sources'][source.HF.replace('.','/')+'.py']['sha256']
    for name in MODULES:
        mapping=selected.get(name);entry=files.get((mapping['root'],mapping['relative'])) if mapping is not None else None
        if entry is None:
            missing.append('independent_source_approval_unavailable:'+name);continue
        if entry['role']!='source':
            missing.append('independent_source_approval_role_unqualified:'+name);continue
        if name==source.HF and entry['sha256']!=expected_hf:
            missing.append('hf_source_approval_differs_from_locked_sglang_source');continue
        pins[name]=entry['sha256']
        path=approved['roots'][mapping['root']]+'/'+mapping['relative']
        rows.append({'module':name,'selected_path_sha256':sha256_hex(path.encode()),
            'approved_source_sha256':entry['sha256'],'approved_max_bytes':entry['max_bytes'],
            'require_executable_mapping':entry['require_executable_mapping'],
            'actual_loaded_or_called_verified':False})
    policy=config_decision.prepare_config_decision_policy(probe_config['version'],**{
        k:probe_config[k] for k in ('environment_sha256','target_sha256','binding_sha256',
            'attempt_sha256','image_proof_sha256','input_kind')},
        auto_config_source_sha256=pins.get(source.AUTO),resolver_source_sha256=pins.get(probe.RESOLVER_MODULE))
    return {'schema':'guard-sglang-approved-config-decision-preparation/1','version':probe_config['version'],
        'artifact_approval_sha256':approved_sha256,'module_approval_sha256':modules_sha256,
        'source_selections':rows,'missing':sorted(missing),'required_source_selection_inputs_present':not missing,
        'policy':policy,'policy_sha256':sha256_hex(canonical_json(policy)),
        'bootstrap':config_decision.config_decision_bootstrap_contract(policy),
        'installation':(None if supply_session_receipt is None else
            config_decision.bind_config_decision_bootstrap(policy,supply_session_receipt)),
        'dependency_preparation':planned,'planning_actor_identity_discarded':True,
        'approval_origin_authenticated':False,'actual_selected_sources_verified':False,
        'actual_import_or_policy_effect_verified':False,'whole_check_verified':False}
