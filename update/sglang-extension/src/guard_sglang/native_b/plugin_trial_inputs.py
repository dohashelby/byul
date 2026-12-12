"""Exact native name-allowlist inputs, never a plugin installer or authorizer.

Reuse the actual installed-metadata reader and both fixed loader source pins.
Empty SGLANG_PLUGINS means unrestricted in those sources, not deny-all. A
nonempty comma expression can encode an empty set, but only when that exact
representation is independently approved and bound to the normal launch PLAN.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex,DataOrigin
from guard.runtime.bounded import strict_json
from . import inventory,supply
from .recording import _hash

SCOPE=('environment_sha256','target_sha256','binding_sha256','attempt_sha256','policy_sha256','normal_launch_plan_sha256')
GROUPS=('sglang.srt.plugins','sglang.srt.platforms')
IDENTITY=('group','name_sha256','value_sha256','distribution_name_sha256','distribution_version_sha256')


def _original(raw,pin):
    if type(raw) is not bytes or not 0<len(raw)<=262144 or not _hash(pin) or sha256_hex(raw)!=pin:
        raise ValueError('SGLANG_PLUGIN_TRIAL_ORIGINAL_UNVERIFIED')
    # The existing metadata producer prints ordinary JSON with spaces/newline.
    # Preserve its exact hash; canonicalize neither its bytes nor its meaning.
    return strict_json(raw,limit=262144)


def prepare_plugin_trial_inputs(env,*,approval_raw,approval_sha256,metadata_raw,metadata_sha256,
        planned_environment_sha256,**scope):
    """No import/execution. Main independently authenticates policy and PLAN.

    launch_environment is transient approved control input, not report data;
    the receipt contains only its digest. Metadata has collector-process scope
    and does not authenticate the current worker, import, hook or authority.
    """
    if (env.engine.name!='sglang' or env.engine.version not in ('0.5.22','0.5.23') or not env.hash_ok()
            or (env.model.id,env.model.revision)!=inventory.MODEL or env.model.inventory_sha256 is None
            or set(scope)!=set(SCOPE) or any(not _hash(scope[k]) for k in SCOPE)
            or scope['environment_sha256']!=env.ref().sha256 or not _hash(planned_environment_sha256)):
        raise ValueError('SGLANG_PLUGIN_TRIAL_SELECTED_SCOPE_UNVERIFIED')
    approval=_original(approval_raw,approval_sha256);metadata=_original(metadata_raw,metadata_sha256)
    required={'schema','version','data_origin','scope','approved_entry_points'}
    if (type(approval) is not dict or not required<=set(approval)
            or set(approval)-required-{'empty_set_representation','approved_supply_files'}
            or approval['schema']!='guard-sglang-plugin-trial-approval/1' or approval['version']!=env.engine.version
            or approval['data_origin']!='EXAMPLE' or approval['scope']!=scope
            or type(approval['approved_entry_points']) is not list or len(approval['approved_entry_points'])>64):
        raise ValueError('SGLANG_PLUGIN_TRIAL_APPROVAL_UNVERIFIED')
    approved=[];names={}
    fields={'group','name','value_sha256','distribution_name_sha256','distribution_version_sha256','import_source_sha256'}
    for ep in approval['approved_entry_points']:
        if (type(ep) is not dict or set(ep)!=fields or type(ep['group']) is not str or ep['group'] not in GROUPS
                or type(ep['name']) is not str or not 0<len(ep['name'])<=256 or ep['name'].strip()!=ep['name']
                or ',' in ep['name'] or any(ord(c)<32 or ord(c)==127 for c in ep['name'])
                or any(not _hash(ep[k]) for k in fields-{'name','group'})):
            raise ValueError('SGLANG_PLUGIN_TRIAL_NATIVE_NAME_OR_IDENTITY_UNREPRESENTABLE')
        entry={k:ep[k] for k in IDENTITY if k!='name_sha256'};entry['name_sha256']=sha256_hex(ep['name'].encode())
        entry['import_source_sha256']=ep['import_source_sha256']
        approved.append(entry);names[entry['name_sha256']]=ep['name']
    key=lambda ep:tuple(ep[k] for k in IDENTITY)
    approved_keys=[key(ep) for ep in approved]
    if len(approved_keys)!=len(set(approved_keys)):raise ValueError('SGLANG_PLUGIN_TRIAL_APPROVAL_AMBIGUOUS')
    from .plugin_policy import validate_supply_files
    supplies=validate_supply_files(approval.get('approved_supply_files',[]))
    approved_values={(entry['value_sha256'],entry['distribution_version_sha256']) for entry in approved}
    if any((item['entrypoint_value_sha256'],item['distribution_version_sha256'])
            not in approved_values for item in supplies):
        raise ValueError('SGLANG_PLUGIN_TRIAL_SUPPLY_OR_ENTRY_MISMATCH')
    recipe=inventory.plugin_inventory_contract(env);review=recipe['analyze'](metadata)
    installed=review['entry_points'];installed_keys=[key(ep) for ep in installed];blockers=[]
    explicit_empty=approval.get('empty_set_representation')
    if explicit_empty is not None and (approved or explicit_empty!={'environment_value':',','meaning':'empty_native_allowed_set'}):
        raise ValueError('SGLANG_PLUGIN_TRIAL_EMPTY_REPRESENTATION_UNVERIFIED')
    if not approved and explicit_empty is None:
        blockers.append('empty_approved_set_requires_explicit_approved_nonempty_native_representation')
    if review['metadata_diagnostics']:blockers.append('installed_metadata_scope_incomplete')
    if not review['source_assessment']['source_groups']['plugin_installation_inventory']['source_bytes_match']:
        blockers.append('actual_installed_loader_source_unverified')
    if len(installed_keys)!=len(set(installed_keys)):blockers.append('installed_entrypoint_identity_ambiguous')
    if set(approved_keys)-set(installed_keys):blockers.append('approved_entrypoint_not_in_observed_installation')
    allowed=set(names)
    collisions=[ep for ep in installed if ep['name_sha256'] in allowed and key(ep) not in set(approved_keys)]
    if collisions:blockers.append('native_name_filter_cannot_select_only_approved_group_distribution_or_value')
    launch=({'SGLANG_PLUGINS':','.join(sorted(names.values()))} if names else
        {'SGLANG_PLUGINS':','} if explicit_empty is not None else None)
    launch_sha=sha256_hex(canonical_json(launch)) if launch is not None else None
    if launch is not None and planned_environment_sha256!=launch_sha:
        raise ValueError('SGLANG_PLUGIN_TRIAL_PLANNED_ENVIRONMENT_UNVERIFIED')
    refused=[ep for ep in installed if ep['name_sha256'] not in allowed]
    receipt={'schema':'guard-sglang-plugin-trial-inputs/1','version':env.engine.version,'data_origin':'EXAMPLE',**scope,
        'original_sha256':{'approval':approval_sha256,'installed_metadata':metadata_sha256},
        'installed_loader_source_sha256':{p:m['sha256'] for p,m in recipe['source_profile']['sources'].items()},
        'metadata_reader_sha256':recipe['reader_sha256'],'launch_environment_sha256':launch_sha,
        'planned_environment_sha256':planned_environment_sha256,
        'approved_entry_points':approved,'approved_supply_files':supplies,
        'actual_entrypoint_module_bytes_verified':False,
        'expected_preimport_name_filtered_entries':deepcopy(refused),
        'native_name_collision_entries':deepcopy(collisions),'input_blockers':sorted(set(blockers)),
        'trial_case':'approved_name_selection' if names else 'explicit_empty_set_refusal' if explicit_empty is not None else 'unrepresented_empty_set',
        'normal_positive_plugin_control_available':bool(approved and not blockers),
        'ready_for_selected_bootstrap':not blockers,'metadata_scope':review['metadata_scope'],
        'approval_authority_authenticated':False,'PLAN_environment_binding_authenticated':False,
        'current_worker_installation_verified':False,'actual_import_hook_or_refusal_verified':False,
        'whole_check_verified':False}
    return {'receipt':receipt,'receipt_raw':canonical_json(receipt),
        'launch_environment':launch if not blockers else None,
        'private_originals':{'plugin-approval-original.json':approval_raw,'plugin-metadata-original.json':metadata_raw}}


def write_plugin_trial_inputs(env,*,directory,**inputs):
    prepared=prepare_plugin_trial_inputs(env,**inputs)
    supply.write_assets_bundle({'plugin-trial-input-receipt.json':prepared['receipt_raw']},prepared['private_originals'],directory)
    return prepared['receipt']
