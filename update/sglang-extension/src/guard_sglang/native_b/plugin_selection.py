"""Reuse actual B45 loader returns for SUP10, not metadata-as-execution.

No plugin discovery/import/invocation is added. A source-qualified native
returned selection is distinct from complete discovered inventory, exact
entrypoint/import identity, successful hook invocation and approval/refusal.
"""
from copy import deepcopy
from guard.models import canonical_json, sha256_hex
from . import parser_support, parser_support_probe


def plugin_selection_evidence_inputs(envelope, *, preparation, case='normal_start', exit_bundle=None,
        collection_kind='cli_support', approval=None, installed=None):
    if type(collection_kind) is not str or collection_kind not in ('cli_support','source_actor'):
        raise ValueError('SGLANG_PLUGIN_COLLECTION_KIND_UNVERIFIED')
    if collection_kind=='source_actor' and case!='normal_start':
        raise ValueError('SGLANG_PLUGIN_ACTOR_NOT_CONFIGURATION_TRIAL')
    supported = (parser_support.project_parser_support(envelope,preparation=preparation,case=case,exit_bundle=exit_bundle)
        if collection_kind=='cli_support' else parser_support.project_plugin_actor_support(
            envelope,preparation=preparation,exit_bundle=exit_bundle))
    rows, _, _, _, _ = parser_support._rows(envelope['records_raw'],
        parser_support.prepare_parser_support_input(preparation, case))
    context = rows[0]['payload']['context']
    calls = supported['facts']['actual_plugin_calls']; roots = [call for call in calls if call['point']=='load_plugins']
    observations=[];missing=set(supported['collection_gaps'])
    for call in calls:
        if call['point']!='load_plugins_by_group':continue
        parent=[root for root in roots if root['operation']==call['parent_plugin_operation']
            and root['thread_id']==call['thread_id'] and root['started_ns']<=call['started_ns']
            and call['event_ns']<=root['event_ns']]
        eligible=bool(supported['collection_usable'] and call['source_pair_verified'] and call['phase']=='RETURN'
            and type(call['selected_total']) is int and call['group'] in ('sglang.srt.plugins','sglang.srt.platforms'))
        complete=bool(eligible and call['selected_details_omitted']==0)
        observations.append({'context':deepcopy(context),'recording_sha256':supported['original_sha256'],
            'source_module':parser_support_probe.PLUGINS,'source_sha256':parser_support.prepare_parser_support_input(
                preparation,case)['sources'][parser_support_probe.PLUGINS]['sha256'],
            'group':call['group'],'operation':call['operation'],'parent_plugin_operation':call['parent_plugin_operation'],
            'thread_id':call['thread_id'],'started_ns':call['started_ns'],'finished_ns':call['event_ns'],'phase':call['phase'],
            'selected_total':call['selected_total'],'selected_entries':deepcopy(call['selected_entries']),
            'selected_details_omitted':call['selected_details_omitted'],
            'eligible_source_group_return_observed':eligible,'returned_selection_details_complete':complete,
            'source_code_identity_revalidated_at_return':bool(eligible and
                envelope['source_before_sha256']==parser_support.SOURCE_SHA256),
            'same_source_root_call_encloses_group':bool(eligible and len(parent)==1 and parent[0]['source_pair_verified']),
            'source_root_returned':bool(len(parent)==1 and parent[0]['phase']=='RETURN'),
            'root_return_is_not_each_plugin_success':True,'returned_selection_is_not_complete_discovery_inventory':True,
            'entrypoint_value_or_installed_version_identity_verified':False,
            'source_worker_role_verified':False,'inherited_fork_worker_coverage_inferred':False,
            'actual_plugin_hook_invocation_verified':False,'plugin_approval_or_refusal_effect_verified':False})
        if not eligible:missing.add('plugin_group_return_source_or_collection_unverified')
        if eligible and not complete:missing.add('plugin_returned_selection_details_omitted')
        if call['group'] is None:missing.add('actual_plugin_group_not_identified')
    if not observations:missing.add('actual_source_plugin_group_return_unobserved')
    missing.update({'complete_current_discovered_entrypoint_inventory','actual_entrypoint_value_distribution_version_and_import_source_binding',
        'actual_worker_role_and_per_worker_installation_where_required',
        'actual_hook_registration_invocation_and_failure_meaning','independent_plugin_approval_and_preimport_refusal_policy_effect',
        'other_actual_reachable_plugin_group_source_and_applicability','original_SUP10_selected_trial_and_Guard_consumer'})
    scope={key:preparation[key] for key in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256','policy_sha256','normal_launch_plan_sha256')}
    review={'schema':'guard-sglang-source-plugin-selection-review/1','version':preparation['version'],'case':case,
        'data_origin':envelope['data_origin'],**scope,'preparation_sha256':sha256_hex(canonical_json(preparation)),
        'collection_kind':collection_kind,'original_actor_collection_review':supported,
        'original_cli_support_review':supported if collection_kind=='cli_support' else None,
        'group_returns':observations,'missing':sorted(missing),
        'selected_group_call_count':len(observations),'record_authenticated':False,'whole_scope_complete':False}
    sessions=[{'kind':'actual_source_plugin_selection','version':preparation['version'],**scope,
        'context':deepcopy(context),'raw_sha256':supported['original_sha256'],'facts':observations}]
    if (approval is None)!=(installed is None):
        raise ValueError('SGLANG_PLUGIN_POLICY_SELECTION_INPUT_UNVERIFIED')
    if approval is not None:
        from .plugin_policy import review_plugin_supply
        policy_review=review_plugin_supply(version=preparation['version'],scope=scope,
            selection_review=review,installed_review=installed,approval=approval)
        missing.update(policy_review['missing']);review['missing']=sorted(missing)
        review['policy_review']=policy_review
        sessions.append({'step':'plugin-supply-policy-review','review':policy_review})
    return {'review':review,'observations':{
        'supply_boot_sessions':{'value':sessions,'collected':True},
        'supply_boot_native_consumption':{'value':observations if observations else None,'collected':bool(observations)},
        'supply_boot_missing':{'value':sorted(missing),'collected':True},
        'supply_boot_violations':{'value':None,'collected':False},
        'supply_boot_complete':{'value':False,'collected':True},
        'supply_boot_normal_verified':{'value':None,'collected':False},
        'supply_boot_change_applied':{'value':None,'collected':False},
        'supply_boot_record_authenticated':{'value':False,'collected':True}},
        'new_plugin_execution':False,'whole_check_verified':False}
