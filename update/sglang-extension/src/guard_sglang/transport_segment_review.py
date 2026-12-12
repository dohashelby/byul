"""PLT-08 per-segment transport review over saved actual originals.

The existing PLT-08 executor verifies one owner-bound plaintext HTTP hop. This review
adds no probe and starts nothing: it joins that same-attempt evidence with the declared
actual topology (client/Gateway/engine/IPC/TP), its TLS termination, re-encryption and
IPC facts, an explicit approved per-segment protection policy, and the normal API,
streaming and TP results. Rows without a real source original, a same-attempt binding or
an approved policy stay incomplete; no synthetic sender or trust boundary is created.

The pack CheckDef and its global judge are unchanged. The result is a review document,
not an EVD, and never promotes `code_ready`/`whole_check_verified`.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import re

from guard.models import DataOrigin, Environment, Evidence, ExecStatus, canonical_json
from guard.runtime.bounded import strict_json

PROFILE = 'sglang-env-s-plt08-transport-segments/1'
SCHEMA = 'guard-sglang-plt08-transport-segment-review/1'
TOPOLOGY_SCHEMA = 'guard-sglang-plt08-topology-original/1'
POLICY_SCHEMA = 'guard-sglang-plt08-approved-segment-policy/1'
NORMAL_SCHEMA = 'guard-sglang-plt08-normal-results/1'
CHECK = 'PLT-08'
INPUTS = (
    'actual_topology_and_each_hop_peer',
    'tls_termination_and_reencryption_originals',
    'ipc_tp_protection_and_normal_api_streaming_tp_results',
)
SEGMENTS = ('caller_gateway', 'gateway_engine', 'engine_ipc', 'engine_tp')
REQUIRED_SEGMENTS = {'caller_gateway', 'gateway_engine'}
NORMAL_KEYS = ('api', 'streaming', 'tp')
TRANSPORTS = {'tls', 'plain_http', 'unix_socket', 'shared_memory', 'internal_tcp'}
TERMINATIONS = {None, 'source', 'destination'}
PEER_AUTH = {None, 'server_certificate', 'mutual_tls', 'os_uid'}
INTEGRITY = {None, 'tls_record', 'os_ipc', 'none'}
IPC_ISOLATION = {None, 'uid_namespace', 'network_namespace', 'loopback_only', 'none'}
ORIGINS = {'DECLARED', 'MEASURED', 'EXAMPLE'}
_SHA = re.compile(r'[0-9a-f]{64}')
_NAME = re.compile(r'[A-Za-z0-9_.:-]{1,64}')
_MODULE = re.compile(r'[A-Za-z0-9_.:/-]{1,160}')
_CANDIDATE_KEYS = {'transport', 'tls_termination', 'reencryption_to_engine', 'peer_authentication',
                   'integrity', 'ipc_isolation'}


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _hash(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _when(value):
    _require(type(value) is str and 1 <= len(value) <= 40, 'SGLANG_PLT08_TRANSPORT_INPUT_INVALID')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except (TypeError, ValueError):
        raise ValueError('SGLANG_PLT08_TRANSPORT_INPUT_INVALID') from None
    _require(parsed.tzinfo is not None and parsed.utcoffset() is not None,
             'SGLANG_PLT08_TRANSPORT_INPUT_INVALID')
    return parsed


def _source(row, code):
    _require(type(row.get('source_module')) is str and _MODULE.fullmatch(row['source_module'])
             and _hash(row.get('source_sha256')) and _when(row.get('observed_at')) is not None
             and row.get('same_attempt') is True and row.get('data_origin') in ORIGINS
             and row.get('producer_authenticated') is False, code)


def _protection(row, code):
    transport = row.get('transport')
    _require(transport in TRANSPORTS
             and row.get('tls_termination') in TERMINATIONS
             and row.get('reencryption_to_engine') in (None, True, False)
             and row.get('peer_authentication') in PEER_AUTH
             and row.get('integrity') in INTEGRITY
             and row.get('ipc_isolation') in IPC_ISOLATION, code)
    if transport == 'tls':
        _require(row['tls_termination'] in ('source', 'destination')
                 and type(row['reencryption_to_engine']) is bool
                 and row['peer_authentication'] in ('server_certificate', 'mutual_tls')
                 and row['integrity'] == 'tls_record' and row['ipc_isolation'] is None, code)
    elif transport == 'plain_http':
        _require(row['tls_termination'] is None and row['reencryption_to_engine'] is None
                 and row['peer_authentication'] is None and row['integrity'] == 'none'
                 and row['ipc_isolation'] is None, code)
    else:
        _require(row['tls_termination'] is None and row['reencryption_to_engine'] is None
                 and row['peer_authentication'] in (None, 'os_uid')
                 and row['integrity'] in ('os_ipc', 'none')
                 and row['ipc_isolation'] in ('uid_namespace', 'network_namespace', 'loopback_only', 'none'), code)
    return {key: row[key] for key in _CANDIDATE_KEYS}


def _evidence_trial(evidence, expected):
    _require(isinstance(evidence, Evidence) and evidence.check_id == CHECK
             and evidence.plan.model_dump(mode='json') == expected['plan']
             and evidence.environment.model_dump(mode='json') == expected['environment']
             and evidence.side == expected['side'] and evidence.data_origin in
             (DataOrigin.DECLARED, DataOrigin.MEASURED, DataOrigin.EXAMPLE)
             and evidence.execution.status == ExecStatus.COMPLETED
             and evidence.execution.attempt_id == expected['attempt_id']
             and evidence.normal_control.attempted is True and evidence.normal_control.succeeded is True,
             'SGLANG_PLT08_EXISTING_EVIDENCE_REQUIRED')
    trials = evidence.observations.get('api_transport_trials')
    violations = evidence.observations.get('forbidden_plaintext_successes')
    _require(trials is not None and trials.collected is True and type(trials.value) is list
             and 1 <= len(trials.value) <= 8 and violations is not None and violations.collected is True
             and type(violations.value) is list, 'SGLANG_PLT08_EXISTING_EVIDENCE_REQUIRED')
    selected = []
    for trial in trials.value:
        _require(type(trial) is dict and type(trial.get('transport')) is str
                 and type(trial.get('global_plaintext_forbidden')) is bool
                 and trial.get('capture_complete') is True and trial.get('outcome') == 200
                 and trial.get('hop_policy_adjudicated') is True, 'SGLANG_PLT08_EXISTING_TRIAL_INVALID')
        selected.append(deepcopy(trial))
    return selected, [row for row in violations.value if type(row) is str]


def _topology(raw, environment, expected):
    _require(type(raw) is dict and raw.get('schema') == TOPOLOGY_SCHEMA
             and raw.get('environment_ref') == environment.ref().model_dump(mode='json')
             and raw.get('attempt_id') == expected['attempt_id'] and raw.get('side') == expected['side']
             and _hash(raw.get('target_sha256')) and raw.get('data_origin') in ORIGINS
             and raw.get('producer_authenticated') is False
             and type(raw.get('segments')) is list and 1 <= len(raw['segments']) <= len(SEGMENTS),
             'SGLANG_PLT08_TOPOLOGY_ORIGINAL_INVALID')
    rows, names = [], set()
    for source in raw['segments']:
        _require(type(source) is dict and set(source) == _CANDIDATE_KEYS | {
            'name', 'required', 'source_role', 'destination_role', 'source_module', 'source_sha256',
            'observed_at', 'same_attempt', 'data_origin', 'producer_authenticated'}
             and type(source['name']) is str and source['name'] in SEGMENTS and source['name'] not in names
             and type(source['required']) is bool and type(source['source_role']) is str and source['source_role']
             and type(source['destination_role']) is str and source['destination_role'],
             'SGLANG_PLT08_TOPOLOGY_ORIGINAL_INVALID')
        _source(source, 'SGLANG_PLT08_TOPOLOGY_SOURCE_INVALID')
        names.add(source['name'])
        rows.append({'name': source['name'], 'required': source['required'],
                     'source_role': source['source_role'], 'destination_role': source['destination_role'],
                     'observed': _protection(source, 'SGLANG_PLT08_TOPOLOGY_PROTECTION_INVALID'),
                     'source_module': source['source_module'], 'source_sha256': source['source_sha256'],
                     'observed_at': source['observed_at']})
    _require(REQUIRED_SEGMENTS <= names, 'SGLANG_PLT08_TOPOLOGY_ORIGINAL_INVALID')
    return raw['target_sha256'], rows


def _policy(raw, environment, expected):
    _require(type(raw) is dict and raw.get('schema') == POLICY_SCHEMA
             and raw.get('environment_ref') == environment.ref().model_dump(mode='json')
             and raw.get('attempt_id') == expected['attempt_id'] and raw.get('side') == expected['side']
             and type(raw.get('approved_by')) is str and 1 <= len(raw['approved_by']) <= 128
             and _when(raw.get('approved_at')) is not None and raw.get('data_origin') in ORIGINS
             and raw.get('producer_authenticated') is False
             and type(raw.get('segments')) is dict and set(raw['segments']) <= set(SEGMENTS),
             'SGLANG_PLT08_APPROVED_POLICY_INVALID')
    approved = {}
    for name, row in raw['segments'].items():
        _require(type(row) is dict and set(row) == _CANDIDATE_KEYS,
                 'SGLANG_PLT08_APPROVED_POLICY_INVALID')
        approved[name] = _protection(row, 'SGLANG_PLT08_APPROVED_POLICY_INVALID')
    return {'approved_by': raw['approved_by'], 'approved_at': raw['approved_at'], 'segments': approved}


def _normal(raw, environment, expected):
    _require(type(raw) is dict and raw.get('schema') == NORMAL_SCHEMA
             and raw.get('environment_ref') == environment.ref().model_dump(mode='json')
             and raw.get('attempt_id') == expected['attempt_id'] and raw.get('side') == expected['side']
             and raw.get('data_origin') in ORIGINS and raw.get('producer_authenticated') is False
             and type(raw.get('results')) is dict and set(raw['results']) == set(NORMAL_KEYS),
             'SGLANG_PLT08_NORMAL_RESULTS_INVALID')
    results = {}
    for key, row in raw['results'].items():
        _require(type(row) is dict and set(row) == {
            'attempted', 'succeeded', 'applicable', 'source_module', 'source_sha256',
            'observed_at', 'same_attempt', 'data_origin', 'producer_authenticated'}
                 and type(row['attempted']) is bool and type(row['applicable']) is bool
                 and (row['succeeded'] is None or type(row['succeeded']) is bool),
                 'SGLANG_PLT08_NORMAL_RESULTS_INVALID')
        _source(row, 'SGLANG_PLT08_NORMAL_RESULTS_INVALID')
        if row['applicable']:
            _require(row['attempted'] is True and row['succeeded'] is True,
                     'SGLANG_PLT08_NORMAL_RESULTS_NOT_PASS')
        else:
            _require(row['attempted'] is False and row['succeeded'] is None,
                     'SGLANG_PLT08_NORMAL_RESULTS_INVALID')
        results[key] = {'attempted': row['attempted'], 'succeeded': row['succeeded'],
                        'applicable': row['applicable'], 'source_sha256': row['source_sha256'],
                        'observed_at': row['observed_at'], 'same_attempt': True}
    return results


def _compare(observed, approved):
    return all(observed[key] == approved[key] for key in _CANDIDATE_KEYS)


def _levels(observed):
    transport = observed['transport']
    if transport == 'tls':
        confidentiality = 'tls'
        integrity = 'tls_record'
    elif transport in ('unix_socket', 'shared_memory'):
        confidentiality = 'os_ipc' if observed['ipc_isolation'] not in (None, 'none') else 'unknown'
        integrity = 'os_ipc' if observed['integrity'] == 'os_ipc' else 'unknown'
    elif transport == 'internal_tcp':
        confidentiality = ('network_isolation' if observed['ipc_isolation'] in
                           ('network_namespace', 'loopback_only') else 'unknown')
        integrity = 'os_ipc' if observed['integrity'] == 'os_ipc' else 'none'
    else:
        confidentiality = 'plaintext' if transport == 'plain_http' else 'unknown'
        integrity = 'none' if transport == 'plain_http' else 'unknown'
    authentication = {'mutual_tls': 'verified', 'server_certificate': 'verified',
                      'os_uid': 'verified'}.get(observed['peer_authentication'], 'unknown')
    if transport == 'internal_tcp' and observed['ipc_isolation'] in ('network_namespace', 'loopback_only'):
        authentication = 'verified'
    return authentication, confidentiality, integrity


def review_transport_segments(*, environment, policy_values, evidence, expected, inputs, reader=None):
    """Join one completed PLT-08 attempt with actual topology, policy and normal results.

    `expected` carries the exact plan/policy/environment refs, side and attempt. `inputs`
    carries the exact source scope and original pointers. The result never starts a probe.
    """
    _require(isinstance(environment, Environment)
             and type(policy_values) is dict and set(policy_values) == {'plaintext_forbidden'}
             and type(policy_values['plaintext_forbidden']) is bool
             and type(expected) is dict and set(expected) == {
                 'plan', 'policy', 'environment', 'side', 'attempt_id'}
             and type(expected['side']) is str and type(expected['attempt_id']) is str,
             'SGLANG_PLT08_TRANSPORT_SCOPE_INVALID')
    trials, existing_violations = _evidence_trial(evidence, expected)
    _require(not (policy_values['plaintext_forbidden'] is True and not existing_violations
                  and any(trial['transport'] == 'plain_http'
                          and trial['global_plaintext_forbidden'] is True for trial in trials)),
             'SGLANG_PLT08_EXISTING_VIOLATION_MISMATCH')
    _require(type(inputs) is dict and set(inputs) == {'scope', 'originals'}
             and inputs['scope'] == {**expected, 'version': environment.engine.version}
             and type(inputs['originals']) is dict
             and set(inputs['originals']) == {'api_transport_evidence', 'topology',
                                              'approved_policy', 'normal_results'},
             'SGLANG_PLT08_TRANSPORT_INPUT_INVALID')
    _require(inputs['originals']['api_transport_evidence'] == evidence.ref().model_dump(mode='json'),
             'SGLANG_PLT08_TRANSPORT_INPUT_INVALID')
    read = reader or _read_original
    originals = inputs['originals']

    def document(name):
        pointer = originals[name]
        _require(type(pointer) is dict and set(pointer) == {'path', 'sha256'} and _hash(pointer['sha256']),
                 'SGLANG_PLT08_TRANSPORT_INPUT_INVALID')
        return strict_json(read(pointer['path'], pointer['sha256']), limit=128 * 1024)

    target_sha256, segments = _topology(document('topology'), environment, expected)
    _require(all(trial.get('target_sha256') == target_sha256 for trial in trials),
             'SGLANG_PLT08_TOPOLOGY_TARGET_MISMATCH')
    approved = None if originals['approved_policy'] is None else _policy(
        document('approved_policy'), environment, expected)
    normal = _normal(document('normal_results'), environment, expected)
    missing = set()
    if approved is None:
        missing.add('approved_per_segment_transport_policy')
    required = [row for row in segments if row['required']]
    if any(row['name'] not in (approved or {}).get('segments', {}) for row in required):
        missing.add('approved_policy_missing_a_required_segment')
    violated = [row for row in existing_violations]
    rows = []
    for row in segments:
        approved_row = None if approved is None else approved['segments'].get(row['name'])
        authentication, confidentiality, integrity = _levels(row['observed'])
        compliant = None if approved_row is None else _compare(row['observed'], approved_row)
        plaintext = confidentiality == 'plaintext'
        if plaintext and policy_values['plaintext_forbidden'] is True:
            for key in NORMAL_KEYS:
                if normal[key]['applicable'] and normal[key]['succeeded'] is True:
                    violated.append(f'{row["name"]}_plaintext_normal_success')
        if compliant is False and row['required']:
            missing.add(f'observed_{row["name"]}_does_not_match_approved_policy')
        if approved_row is None and row['required']:
            missing.add(f'approved_policy_for_{row["name"]}')
        if row['required'] and authentication == 'unknown':
            missing.add(f'relative_authentication_{row["name"]}_unverified')
        if row['required'] and confidentiality == 'unknown':
            missing.add(f'confidentiality_{row["name"]}_unverified')
        if row['required'] and integrity == 'unknown':
            missing.add(f'integrity_{row["name"]}_unverified')
        rows.append({'name': row['name'], 'required': row['required'],
                     'source_role': row['source_role'], 'destination_role': row['destination_role'],
                     'observed': row['observed'], 'approved': approved_row,
                     'relative_authentication': authentication,
                     'confidentiality': confidentiality, 'integrity': integrity,
                     'policy_compliant': compliant, 'source_sha256': row['source_sha256'],
                     'observed_at': row['observed_at'],
                     'normal': {key: normal[key] for key in NORMAL_KEYS}})
    for key in NORMAL_KEYS:
        if normal[key]['applicable'] and normal[key]['succeeded'] is not True:
            missing.add(f'normal_{key}_result_original')
    if not any(row['required'] and row['name'] == 'engine_tp' for row in segments) \
            and normal['tp']['applicable'] is True:
        missing.add('engine_tp_segment_original')
    scope_complete = (approved is not None and not missing and not violated
                      and all(row['policy_compliant'] is True for row in rows if row['required']))
    merged = trials + [{'profile': PROFILE, 'segment': row['name'],
                        'transport': row['observed']['transport'],
                        'source_role': row['source_role'], 'destination_role': row['destination_role'],
                        'relative_authentication': row['relative_authentication'],
                        'confidentiality': row['confidentiality'], 'integrity': row['integrity'],
                        'policy_compliant': row['policy_compliant'],
                        'source_original_sha256': row['source_sha256'],
                        'observed_at': row['observed_at']} for row in rows]
    return {
        'schema': SCHEMA, 'check_id': CHECK, 'profile': PROFILE, 'side': expected['side'],
        'version': environment.engine.version, 'scope': {**expected, 'version': environment.engine.version},
        'existing_hop_trial_count': len(trials), 'segments': rows, 'normal_results': normal,
        'approved_policy': None if approved is None else {
            'approved_by': approved['approved_by'], 'approved_at': approved['approved_at'],
            'segments': deepcopy(approved['segments'])},
        'api_transport_trials': merged,
        'api_transport_scope_complete': scope_complete,
        'forbidden_plaintext_successes': sorted(set(violated)),
        'missing': sorted(missing), 'whole_scope_complete': False, 'rows_promoted': 0,
        'new_live_execution': False, 'producer_authenticated': False,
        'pack_judge_changed': False,
    }


def _read_original(path, expected_sha256):
    from .field_preparation import read_pinned_observer_document
    return canonical_json(read_pinned_observer_document(path, expected_sha256, 128 * 1024))


def review_saved_transport_segments(store, plan_ref, side, inputs):
    """Store-bound entry: the plan/policy/environment/evidence refs are resolved, not declared."""
    from guard.models import Ref
    from .field_preparation import prepared_scope

    plan, policy, environment = prepared_scope(store, plan_ref, side, (CHECK,),
                                               supported={CHECK: INPUTS})
    _require(type(inputs) is dict and type(inputs.get('scope')) is dict
             and type(inputs.get('originals')) is dict
             and set(inputs['originals']) == {'api_transport_evidence', 'topology',
                                              'approved_policy', 'normal_results'},
             'SGLANG_PLT08_TRANSPORT_INPUT_INVALID')
    reference = Ref.model_validate(inputs['originals']['api_transport_evidence'])
    evidence = store.resolve(reference)
    expected = {'plan': plan.ref().model_dump(mode='json'),
                'policy': policy.ref().model_dump(mode='json'),
                'environment': environment.ref().model_dump(mode='json'),
                'side': side, 'attempt_id': inputs['scope'].get('attempt_id')}
    review = review_transport_segments(environment=environment, policy_values=policy.values[CHECK],
                                       evidence=evidence, expected=expected, inputs=inputs)
    return review
