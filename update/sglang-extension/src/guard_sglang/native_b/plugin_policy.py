"""Approved plugin supply/selection comparison over existing native returns.

Installed metadata is collector-process metadata, not a same-attempt worker
inventory. A selected group return is not an import, hook call, refusal or
normal plugin consumption. Actual bytes/version/approval remain separate facts.
"""
from copy import deepcopy

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from . import inventory
from .recording import _hash

APPROVAL_SCHEMA='guard-sglang-plugin-trial-approval/1'
REVIEW_SCHEMA='guard-sglang-plugin-supply-policy-review/1'
PREFLIGHT_SCHEMA='guard-sglang-plugin-supply-preflight/1'
SCOPE=('environment_sha256','target_sha256','binding_sha256','attempt_sha256',
    'policy_sha256','normal_launch_plan_sha256')
GROUPS=('sglang.srt.plugins','sglang.srt.platforms')
ENTRY_FIELDS={'group','name','value_sha256','distribution_name_sha256',
    'distribution_version_sha256','import_source_sha256'}
SUPPLY_FIELDS={'entrypoint_value_sha256','distribution_version_sha256',
    'module_sha256','module_bytes'}
MAX_ENTRIES=64
MAX_MODULE_BYTES=16*1024*1024
FIXED_GAPS=(
    'same_attempt_worker_installed_plugin_metadata',
    'actual_installed_entrypoint_module_bytes',
    'actual_plugin_discovery_registration_import_hook_and_preimport_refusal_original',
    'actual_normal_and_unapproved_plugin_consumption_effect_original')


def _selection_scope(review):
    if (type(review) is not dict or review.get('schema')!='guard-sglang-source-plugin-selection-review/1'
            or type(review.get('version')) is not str
            or review.get('case')!='normal_start' or review.get('data_origin')!='EXAMPLE'
            or type(review.get('group_returns')) is not list
            or any(not _hash(review.get(key)) for key in SCOPE)):
        raise ValueError('SGLANG_PLUGIN_POLICY_SELECTION_UNVERIFIED')
    return {key:review[key] for key in SCOPE}


def _entry(value):
    if (type(value) is not dict or set(value)!=ENTRY_FIELDS
            or type(value['group']) is not str or value['group'] not in GROUPS
            or type(value['name']) is not str or not 0<len(value['name'])<=256
            or value['name'].strip()!=value['name'] or ',' in value['name']
            or any(ord(c)<32 or ord(c)==127 for c in value['name'])
            or any(not _hash(value[key]) for key in ENTRY_FIELDS-{'group','name'})):
        raise ValueError('SGLANG_PLUGIN_POLICY_ENTRY_UNVERIFIED')
    return deepcopy(value)


def _supply(value):
    if (type(value) is not dict or set(value)!=SUPPLY_FIELDS
            or any(not _hash(value[key]) for key in ('entrypoint_value_sha256',
                'distribution_version_sha256','module_sha256'))
            or type(value['module_bytes']) is not int
            or not 0<value['module_bytes']<=MAX_MODULE_BYTES):
        raise ValueError('SGLANG_PLUGIN_POLICY_SUPPLY_UNVERIFIED')
    return deepcopy(value)


def validate_supply_files(value):
    if (type(value) is not list or len(value)>MAX_ENTRIES):
        raise ValueError('SGLANG_PLUGIN_POLICY_SUPPLY_UNVERIFIED')
    supplies=[_supply(item) for item in value]
    identities={(item['entrypoint_value_sha256'],item['distribution_version_sha256'])
        for item in supplies}
    if len(identities)!=len(supplies):
        raise ValueError('SGLANG_PLUGIN_POLICY_SUPPLY_AMBIGUOUS')
    return supplies


def validate_approval(value, *, version, scope):
    """Validate the existing selected plugin approval; never create authorization."""
    required={'schema','version','data_origin','scope','approved_entry_points'}
    if (type(value) is not dict or not required<=set(value)
            or set(value)-required-{'empty_set_representation','approved_supply_files'}
            or value['schema']!=APPROVAL_SCHEMA or value['version']!=version
            or value['data_origin']!='EXAMPLE' or value['scope']!=scope
            or type(value['approved_entry_points']) is not list
            or len(value['approved_entry_points'])>MAX_ENTRIES):
        raise ValueError('SGLANG_PLUGIN_POLICY_APPROVAL_UNVERIFIED')
    approved=[_entry(entry) for entry in value['approved_entry_points']]
    keys=[(entry['group'],sha256_hex(entry['name'].encode()),
        entry['distribution_name_sha256'],entry['distribution_version_sha256'])
        for entry in approved]
    if len(keys)!=len(set(keys)):
        raise ValueError('SGLANG_PLUGIN_POLICY_APPROVAL_AMBIGUOUS')
    supplies=validate_supply_files(value.get('approved_supply_files',[]))
    approved_values={(entry['value_sha256'],entry['distribution_version_sha256'])
        for entry in approved}
    if any((item['entrypoint_value_sha256'],item['distribution_version_sha256'])
            not in approved_values for item in supplies):
        raise ValueError('SGLANG_PLUGIN_POLICY_SUPPLY_OR_ENTRY_MISMATCH')
    empty=value.get('empty_set_representation')
    if empty is not None and (approved or empty!={'environment_value':',',
            'meaning':'empty_native_allowed_set'}):
        raise ValueError('SGLANG_PLUGIN_POLICY_EMPTY_REPRESENTATION_UNVERIFIED')
    return {'schema':APPROVAL_SCHEMA,'version':version,'data_origin':'EXAMPLE',
        'scope':deepcopy(scope),'approved_entry_points':approved,
        'approved_supply_files':supplies,
        **({'empty_set_representation':deepcopy(empty)} if empty is not None else {})}


def validate_approval_original(raw, pin, *, version, scope):
    if (type(raw) is not bytes or not 0<len(raw)<=262144 or not _hash(pin)
            or sha256_hex(raw)!=pin):
        raise ValueError('SGLANG_PLUGIN_POLICY_ORIGINAL_UNVERIFIED')
    return validate_approval(strict_json(raw,limit=262144),version=version,scope=scope)


def _approved_key(entry):
    return (entry['group'],entry['name_sha256'],entry['distribution_name_sha256'],
        entry['distribution_version_sha256'])


def _approval_keys(approval):
    return {_approved_key({'group':entry['group'],
        'name_sha256':sha256_hex(entry['name'].encode()),
        'distribution_name_sha256':entry['distribution_name_sha256'],
        'distribution_version_sha256':entry['distribution_version_sha256']}):entry
        for entry in approval['approved_entry_points']} if approval is not None else {}


def _unavailable(version, scope, selection, installed):
    return {'schema':REVIEW_SCHEMA,'version':version,'scope':deepcopy(scope),
        'approval_policy_available':False,'approved_entry_points':[],
        'approved_supply_files':[],'selection':deepcopy(selection),
        'installed_metadata':deepcopy(installed),
        'same_attempt':True,'installed_metadata_same_attempt':False,
        'group_returns':[],'installed_entry_points':[],
        'selected_approved_entry_observed':False,'unapproved_selection_observed':False,
        'approved_entry_not_installed':False,'installed_entry_not_approved':False,
        'entrypoint_value_and_version_identity_verified':False,
        'approved_supply_identity_matches':False,
        'actual_entrypoint_module_bytes_verified':False,
        'actual_plugin_import_or_hook_verified':False,
        'preimport_refusal_effect_verified':False,
        'normal_plugin_consumption_verified':False,
        'policy_enforcement_verified':False,'whole_check_verified':False,
        'missing':sorted(set(FIXED_GAPS)|{'approved_plugin_supply_policy'})}


def review_plugin_supply(*, version, scope, selection_review, installed_review=None,
        approval=None):
    """Join source-qualified returns and installed metadata to one approval."""
    selected_scope=_selection_scope(selection_review)
    if (selected_scope!=scope or selection_review['version']!=version
            or type(version) is not str or version not in ('0.5.22','0.5.23')
            or type(scope) is not dict or set(scope)!=set(SCOPE)
            or any(not _hash(scope[key]) for key in SCOPE)):
        raise ValueError('SGLANG_PLUGIN_POLICY_SCOPE_UNVERIFIED')
    if approval is None:
        return _unavailable(version,scope,selection_review,installed_review)
    if (type(approval) is not dict or approval.get('version')!=version
            or approval.get('scope')!=scope):
        raise ValueError('SGLANG_PLUGIN_POLICY_APPROVAL_SCOPE_UNVERIFIED')
    approval=validate_approval(approval,version=version,scope=scope)
    approved=_approval_keys(approval)
    supplies={(item['entrypoint_value_sha256'],item['distribution_version_sha256']):item
        for item in approval['approved_supply_files']}
    groups=[];unapproved=False;approved_selected=False
    for row in selection_review['group_returns']:
        if type(row) is not dict:continue
        eligible=row.get('eligible_source_group_return_observed') is True
        entries=[]
        for entry in row.get('selected_entries') or []:
            if (type(entry) is not dict or not _hash(entry.get('name_sha256'))
                    or entry.get('distribution_sha256') is not None
                    and not _hash(entry.get('distribution_sha256'))):continue
            key=(row.get('group'),entry['name_sha256'],entry.get('distribution_sha256'),None)
            # The returned distribution is only its name digest; the approved
            # version digest is separate and is not invented from this return.
            match=next((value for approved_key,value in approved.items()
                if approved_key[:3]==key[:3]),None)
            present=bool(match)
            if eligible and present:approved_selected=True
            if eligible and not present:unapproved=True
            entries.append({'name_sha256':entry['name_sha256'],
                'distribution_sha256':entry.get('distribution_sha256'),
                'approved_entry_present':present,
                'approved_value_sha256':None if match is None else match['value_sha256'],
                'approved_version_sha256':None if match is None else match['distribution_version_sha256'],
                'entrypoint_value_observed_in_return':False,
                'actual_import_or_hook_verified':False})
        groups.append({'group':row.get('group'),'operation':row.get('operation'),
            'source_qualified':row.get('eligible_source_group_return_observed') is True,
            'same_attempt':True,'selected_total':row.get('selected_total'),
            'selected_entries':entries,'unapproved_selection_observed':any(
                not item['approved_entry_present'] for item in entries) if eligible else False})
    installed=[];installed_keys=set();value_version_match=False;supply_identity_match=False
    for entry in (installed_review or {}).get('entry_points',[]) or []:
        if (type(entry) is not dict or not _hash(entry.get('name_sha256'))
                or not _hash(entry.get('value_sha256'))
                or not _hash(entry.get('distribution_name_sha256'))
                or not _hash(entry.get('distribution_version_sha256'))):continue
        key=(entry.get('group'),entry['name_sha256'],entry['distribution_name_sha256'],
            entry['distribution_version_sha256'])
        match=approved.get(key);present=bool(match)
        value_match=bool(match and match['value_sha256']==entry['value_sha256'])
        version_match=bool(match and match['distribution_version_sha256']==entry['distribution_version_sha256'])
        supply=supplies.get((entry['value_sha256'],entry['distribution_version_sha256']))
        if present and value_match and version_match:value_version_match=True
        if present and supply is not None:supply_identity_match=True
        installed_keys.add(key)
        installed.append({'group':entry.get('group'),'name_sha256':entry['name_sha256'],
            'value_sha256':entry['value_sha256'],
            'distribution_name_sha256':entry['distribution_name_sha256'],
            'distribution_version_sha256':entry['distribution_version_sha256'],
            'approved_entry_present':present,'approved_value_matches':value_match,
            'approved_version_matches':version_match,
            'approved_supply_identity_present':supply is not None,
            'actual_module_bytes_observed':False,
            'actual_import_or_hook_verified':False})
    approved_not_installed=sorted(key[0] + ':' + key[1] for key in set(approved)-installed_keys)
    installed_not_approved=any(not item['approved_entry_present'] for item in installed)
    missing=set(FIXED_GAPS)
    if not installed:missing.add('same_attempt_installed_plugin_entry_point_metadata')
    if not any(row['source_qualified'] for row in groups):
        missing.add('actual_source_plugin_group_return_unobserved')
    if unapproved:missing.add('unapproved_plugin_selection_return_observed')
    if approved_not_installed:missing.add('approved_plugin_entry_not_in_observed_installation')
    if installed_not_approved:missing.add('unapproved_installed_plugin_entry_observed')
    if not value_version_match:
        missing.add('approved_plugin_entrypoint_value_and_installed_version_binding')
    if not supply_identity_match:
        missing.add('approved_plugin_supply_file_identity')
    if not installed:
        missing.add('actual_installed_entrypoint_module_bytes')
    return {'schema':REVIEW_SCHEMA,'version':version,'scope':deepcopy(scope),
        'approval_policy_available':True,
        'approved_entry_points':deepcopy(approval['approved_entry_points']),
        'approved_supply_files':deepcopy(approval['approved_supply_files']),
        'selection':deepcopy(selection_review),'installed_metadata':deepcopy(installed_review),
        'same_attempt':True,'installed_metadata_same_attempt':False,
        'group_returns':groups,'installed_entry_points':installed,
        'selected_approved_entry_observed':approved_selected,
        'unapproved_selection_observed':unapproved,
        'approved_entry_not_installed':bool(approved_not_installed),
        'approved_entry_not_installed_identities':approved_not_installed,
        'installed_entry_not_approved':installed_not_approved,
        'entrypoint_value_and_version_identity_verified':value_version_match,
        'approved_supply_identity_matches':supply_identity_match,
        'actual_entrypoint_module_bytes_verified':False,
        'actual_plugin_import_or_hook_verified':False,
        'preimport_refusal_effect_verified':False,
        'normal_plugin_consumption_verified':False,
        'policy_enforcement_verified':False,'whole_check_verified':False,
        'missing':sorted(missing)}


def plugin_supply_preflight(env, *, approval_raw, approval_sha256, metadata_raw,
        metadata_sha256, selection_review):
    """Selected group/entrypoint applicability preflight; no plugin execution."""
    recipe=inventory.plugin_inventory_contract(env)
    if (type(metadata_raw) is not bytes or not 0<len(metadata_raw)<=262144
            or not _hash(metadata_sha256) or sha256_hex(metadata_raw)!=metadata_sha256):
        raise ValueError('SGLANG_PLUGIN_POLICY_METADATA_ORIGINAL_UNVERIFIED')
    installed=recipe['analyze'](strict_json(metadata_raw,limit=262144))
    scope=_selection_scope(selection_review)
    if selection_review['version']!=env.engine.version:
        raise ValueError('SGLANG_PLUGIN_POLICY_SCOPE_UNVERIFIED')
    approval=validate_approval_original(approval_raw,approval_sha256,
        version=env.engine.version,scope=scope)
    review=review_plugin_supply(version=env.engine.version,scope=scope,
        selection_review=selection_review,installed_review=installed,approval=approval)
    return {'schema':PREFLIGHT_SCHEMA,'version':env.engine.version,
        'scope':deepcopy(scope),'approval_sha256':approval_sha256,
        'metadata_sha256':metadata_sha256,'selection_sha256':sha256_hex(
            canonical_json(selection_review)),'installed':installed,'review':review,
        'selection_source_qualified':any(row['source_qualified'] for row in review['group_returns']),
        'installed_loader_source_matches':bool(installed['source_assessment']['source_groups'][
            'plugin_installation_inventory']['source_bytes_match']),
        'new_plugin_execution':False,'whole_check_verified':False}
