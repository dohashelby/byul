"""Build the environment S trial policy and scoped declarations without a cluster."""
from datetime import timedelta, timezone
import re

from guard.collectors.file import load_bounded_json
from guard.core.select import check_policy_value
from guard.executors import credential_copy_contract as copy_contract, run_binding
from guard.executors.kubernetes_candidate_initialization import KubernetesCandidateInitializationExecutor
from guard.executors.kubernetes_candidate_model_selection import KubernetesCandidateModelSelectionExecutor
from guard.executors.kubernetes_candidate_profiler_control import KubernetesCandidateProfilerControlExecutor
from guard.models import DataOrigin, Environment, Policy, PolicyStatus, canonical_json, new_id, sha256_hex
from guard.runtime.bounded import strict_json
from tools import campaign_config, mvp_credential_copy_inputs, mvp_model_grant_inputs
from tools import sglang_campaign as campaign, sglang_env_s_sessions as sessions, sglang_env_s_workloads as workloads


SCHEMA = 'guard-env-s-trial-policy-declarations/1'
SGLANG_SCHEDULER_MARKER = 'sglang::schedul'


def _roles(value, pattern):
    if (type(value) is not dict or set(value) != {'allowed', 'denied'}
            or any(type(item) is not str or re.fullmatch(pattern, item) is None for item in value.values())
            or len(set(value.values())) != 2):
        raise ValueError('SGLANG_ENV_S_POLICY_ROLES_INVALID')
    return value


def _declarations(document):
    if (type(document) is not dict or set(document) != {'schema', 'startup_stage', 'model_principals',
            'model_key_env', 'audit_actors', 'copy_selection', 'profiler_control_owner_ref',
            'profiler_admin_key_env'} or document['schema'] != SCHEMA
            or document['startup_stage'] not in ('model-load', 'worker-ready')):
        raise ValueError('SGLANG_ENV_S_POLICY_DECLARATIONS_INVALID')
    _roles(document['model_principals'], '[0-9a-f]{64}')
    _roles(document['audit_actors'], '[0-9a-f]{64}')
    _roles(document['model_key_env'], '[A-Za-z_][A-Za-z0-9_]{0,127}')
    admin_key = document['profiler_admin_key_env']
    if (type(admin_key) is not str or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}', admin_key) is None
            or admin_key in document['model_key_env'].values()):
        raise ValueError('SGLANG_ENV_S_POLICY_PROFILER_ADMIN_REF_INVALID')
    copy = document['copy_selection']
    if type(copy) is not dict or set(copy) != {'started_at', 'credential_family_id', 'copies'}:
        raise ValueError('SGLANG_ENV_S_POLICY_COPY_DECLARATION_INVALID')
    return document


def _copy_rule():
    base = strict_json(campaign_config.ENTERPRISE_DECISIONS[0].read_bytes(), limit=256 * 1024)
    expected = {'rule': 'delete_all_owned_canary_credential_copies', 'deadline_from_start_ms': 30000,
                'retention_exception': None, 'require_bounded_owned_inventory': True}
    rules = [item['rule'] for item in base['runtime_materialization_required']
             if item['check_id'] == 'PLT-12' and item['key'] == copy_contract.DECISION_KEY]
    if rules != [expected]:
        raise ValueError('SGLANG_ENV_S_POLICY_COPY_RULE_UNSUPPORTED')
    return expected


def _example_environments(images, model_id, revision):
    return {side: Environment(id=new_id('ENV'), data_origin=DataOrigin.EXAMPLE,
        engine={'name': 'sglang', 'version': images[side]['version'], 'image_digest': images[side]['pinned_image']},
        runtime={'gpu_count': 1, 'gpu_model': 'NVIDIA L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1},
        model={'id': model_id, 'revision': revision},
        facts={'gateway': {'value': True, 'origin': DataOrigin.EXAMPLE, 'source': 'environment-s-trial-declaration'}}).seal()
        for side in sessions.RELEASES}


def _policy_values(pack, selected, values):
    run_inputs = {}
    for cid in selected:
        check = pack.checks[cid]
        owned = set(run_binding.owned_keys(check))
        params = {param.key: param for param in check.policy_params if param.key not in owned}
        row = values.get(cid, {})
        missing = {key for key, param in params.items() if param.required} - row.keys()
        if missing or row.keys() - params.keys():
            raise ValueError('SGLANG_ENV_S_POLICY_VALUE_SCOPE_INVALID:' + cid)
        for key, value in row.items():
            check_policy_value(cid, key, params[key].type, value)
        if owned:
            run_inputs[cid] = sorted(owned)
    return run_inputs


def build(pack, spec, declarations):
    """All business keys for the declared trial, with site bindings still unobserved."""
    sessions.validate_releases(spec)
    declarations = _declarations(declarations)
    selected = campaign.checks(pack, spec)
    values, chain_sha256 = campaign_config.enterprise_policy_values(pack, selected)
    images, lock_digests = workloads._locks(spec)
    model_id, revision = workloads.MODEL_ID, workloads.MODEL_REVISION
    rule = _copy_rule()
    start = copy_contract.stamp(declarations['copy_selection']['started_at']).astimezone(timezone.utc)
    deadline = start + timedelta(milliseconds=rule['deadline_from_start_ms'])
    inventory = mvp_credential_copy_inputs.declared_inventory(declarations['copy_selection'], deadline,
        rule['retention_exception'], policy_sha256=chain_sha256)
    values['PLT-12'][copy_contract.DECISION_KEY] = copy_contract.treatments(inventory)
    copy_contract.validate_declared_policy(values['PLT-12'])
    inventory['policy_sha256'] = run_binding.policy_document_sha256('PLT-12', 'copy_policy_sha256', values['PLT-12'])
    copy_contract.validate_inventory(inventory, expected_policy_sha256=inventory['policy_sha256'])

    principals = declarations['model_principals']
    values['REQ-05'].update(allowed_principal_sha256=principals['allowed'], denied_principal_sha256=principals['denied'],
        selected_model_grants=[mvp_model_grant_inputs.selected_grant(principals['allowed'], model_id, revision)])
    initialization = {'init_expected_ranks': ['0'], 'init_phase': 'normal', 'init_failure_rank': 0,
                      'init_failure_stage': declarations['startup_stage']}
    values['LIF-07'].update(initialization)
    profiler = {'profiler_required_ranks': ['0'], 'profiler_control_owner_ref': declarations['profiler_control_owner_ref']}
    values['LIF-14'].update(profiler)
    # Both pinned releases set the scheduler process title to sglang::scheduler.
    # The owned Linux reader uses the process name, which can be limited to 15 bytes.
    values['PLT-06']['worker_trust_group_markers'] = [SGLANG_SCHEDULER_MARKER]
    run_inputs = _policy_values(pack, selected, values)
    # Exercise the exact adapters' policy contracts without loading a target or a credential.
    KubernetesCandidateInitializationExecutor({'startup_admission_control_only': True}).validate_declared_policy(
        pack.checks['LIF-07'], values['LIF-07'])
    KubernetesCandidateModelSelectionExecutor({'model_selection_candidate_only': True, 'target': 'deferred-target',
        'prepared': 'deferred-prepared', 'roles': declarations['model_key_env']}).validate_declared_policy(
            pack.checks['REQ-05'], values['REQ-05'])
    KubernetesCandidateProfilerControlExecutor({}).validate_declared_policy(pack.checks['LIF-14'], values['LIF-14'])

    provenance = {'decision_chain_sha256': chain_sha256, **lock_digests,
                  'declarations_sha256': sha256_hex(canonical_json(declarations))}
    policy = Policy(id=new_id('POL'), status=PolicyStatus.DRAFT, data_origin=DataOrigin.EXAMPLE, pack=pack.ref(),
                    scope={'include': selected}, values=values,
                    source_document_sha256=sha256_hex(canonical_json(provenance))).seal()
    environments = _example_environments(images, model_id, revision)
    if campaign_config.selected_checks(pack, list(environments.values()), policy) != selected:
        raise ValueError('SGLANG_ENV_S_POLICY_SCOPE_MISMATCH')
    report = {'schema': 'guard-env-s-trial-policy-preparation/1', 'policy_ref': policy.ref().model_dump(mode='json'),
        'data_origin': 'EXAMPLE', 'status': 'DRAFT', 'selected_checks': selected, 'checks_per_side': len(selected),
        'execution_rows': len(selected) * len(environments), 'policy_provenance': provenance,
        'adapted_checks': {'LIF-07': sorted(initialization), 'LIF-14': sorted(profiler),
            'PLT-06': ['worker_trust_group_markers'], 'PLT-12': ['copy_treatments'],
            'REQ-05': ['allowed_principal_sha256', 'denied_principal_sha256', 'selected_model_grants']},
        'run_owned_keys': run_inputs, 'policy_approved_for_environment_s': False,
        'observed_copy_membership': False, 'observed_gateway_principals': False, 'gpu_execution': False}
    return policy, inventory, environments, report


def prepare(pack, spec, declarations_path, out):
    declarations = load_bounded_json(declarations_path)
    policy, inventory, environments, report = build(pack, spec, declarations)
    inventory_path = (out / 'copy-inventory.json').absolute()
    fragment = {'sides': {side: {'check_config': {'REQ-05': {'roles': declarations['model_key_env']},
                                  'LIF-14': {'admin_key_env': declarations['profiler_admin_key_env']},
                                  'PLT-12': {'copy_inventory': str(inventory_path)}},
                                  'run_binding': {'OBS-01': {'test_actors': declarations['audit_actors']}}}
                          for side in sessions.RELEASES}}
    documents = {'policy.json': policy.to_dict(), 'copy-inventory.json': inventory, 'policy-fragment.json': fragment,
                 **{side + '.example.env.json': env.to_dict() for side, env in environments.items()}}
    payloads = {name: canonical_json(value) for name, value in documents.items()}
    report['files'] = {name: sha256_hex(value) for name, value in payloads.items()}
    out.mkdir()
    for name, raw in payloads.items():
        with (out / name).open('xb') as stream:
            stream.write(raw)
    with (out / 'policy-preparation.json').open('xb') as stream:
        stream.write(canonical_json(report))
    return report
