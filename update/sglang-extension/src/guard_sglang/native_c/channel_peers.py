"""Selected kernel peer metadata, original inventory and same Guard attempt.

No IPC trial, access decision, TLS connection or payload is manufactured.
Existing IPC observations and their original verdict remain unchanged.
Selected endpoint class, policy subject and existing connect-trial rows are
joined without reading any other PID's environment or descriptor contents.
"""
from pathlib import Path
import base64
import re
from guard.models import DataOrigin, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.executors.base import DraftArtifact
from .channel_inventory import prepare_channel_inventory, review_channel_inventory
from . import channel_peer_agent
from .log_collection import prepare_log_outputs, publish_log_original
from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report

ARTIFACT = 'sglang-selected-channel-peer-originals.json'
LIMIT = 4 * 1024**2
POLICY_INPUT_SCHEMA = 'guard-sglang-channel-policy/1'
HASH = re.compile('[0-9a-f]{64}')


def _policy_input(protected_unix_paths,allowed_ipc_uids):
    if (type(protected_unix_paths) is not list or len(protected_unix_paths)>8
            or any(type(p) is not str or not 1<len(p)<=256
                or not (p.startswith('/') or p.startswith('@'))
                or any(part in {'','.','..'} for part in p.split('/')[1:] if not p.startswith('@'))
                or any(c in p for c in ('\0','\n','\r')) for p in protected_unix_paths)
            or type(allowed_ipc_uids) is not list or not 1<=len(allowed_ipc_uids)<=16
            or any(type(u) is not str or re.fullmatch('0|[1-9][0-9]{0,9}',u) is None for u in allowed_ipc_uids)):
        raise ValueError('C_PEER_POLICY_SCOPE_REQUIRED')
    hashes=sorted({sha256_hex(p.encode()) for p in protected_unix_paths})
    uids=sorted({int(u) for u in allowed_ipc_uids})
    if any(u>=2**31 for u in uids):raise ValueError('C_PEER_POLICY_SCOPE_REQUIRED')
    return {'protected_paths_sha256':hashes,'allowed_ipc_uids':uids}


def _prepare(*, env, context, network_namespace, session, target_sha256,
        plan_sha256, attempt_sha256, selected_fds, policy):
    assets, parent = prepare_channel_inventory(env=env, context=context, network_namespace=network_namespace,
        session=session, target_sha256=target_sha256, plan_sha256=plan_sha256, attempt_sha256=attempt_sha256)
    parameters = {'schema': 'guard-sglang-selected-channel-peer-input/2', 'channel_input': parent['input'],
        'selected_fds': selected_fds, 'inventory_source_sha256': parent['assets']['channel_inventory_agent.py']['sha256'],
        'policy': policy}
    channel_peer_agent.validate(parameters)
    assets.update({'channel-peer-agent.py': Path(channel_peer_agent.__file__).read_bytes(),
        'channel-peer-inputs.json': canonical_json(parameters)})
    return assets, {'schema': 'guard-sglang-selected-channel-peer-preparation/2', 'inventory_prepared': parent,
        'input': parameters, 'assets': {k: {'sha256': sha256_hex(v), 'bytes': len(v)} for k, v in assets.items()},
        'entrypoint': 'private peer.collect(parameters,inventory_path=existing_asset,helper_path=existing_helper_asset)',
        'network_operation': False, 'logical_protocol_peer_verified': False, 'whole_check_verified': False}


def prepare_channel_peers(*, env, context, network_namespace, session, target_sha256,
        plan_sha256, attempt_sha256, selected_fds, protected_unix_paths, allowed_ipc_uids):
    return _prepare(env=env, context=context, network_namespace=network_namespace, session=session,
        target_sha256=target_sha256, plan_sha256=plan_sha256, attempt_sha256=attempt_sha256,
        selected_fds=selected_fds, policy=_policy_input(protected_unix_paths, allowed_ipc_uids))


def _channel(row, prepared):
    policy = prepared['input']['policy']
    channel = row['channel']
    if (type(channel) is not dict or set(channel) != {'kind', 'socket_type', 'socket_kind', 'state', 'path_sha256',
            'path_class', 'protected'} or channel['kind'] != 'unix'
            or type(channel['socket_type']) is not int or channel['socket_kind'] not in {'stream', 'dgram', 'seqpacket', 'unknown'}
            or type(channel['state']) is not int or not 0 <= channel['state'] < 2**16
            or (channel['path_sha256'] is not None and not HASH.fullmatch(channel['path_sha256']))
            or channel['path_class'] not in {'pathname', 'abstract', 'unnamed'}
            or type(channel['protected']) is not bool
            or channel['protected'] != (channel['path_sha256'] in set(policy['protected_paths_sha256']))):
        raise ValueError('C_PEER_POLICY_SUBJECT_CHANGED')
    return channel


def _owner(row):
    owner, state = row['owner'], row['owner_state']
    if state == 'present':
        if (type(owner) is not dict or set(owner) != {'uid', 'gid', 'mode', 'device', 'inode'}
                or any(type(owner[k]) is not int or not 0 <= owner[k] < 2**63 for k in owner)):
            raise ValueError('C_PEER_OWNER_CHANGED')
    elif state == 'not_applicable':
        if owner is not None: raise ValueError('C_PEER_OWNER_CHANGED')
    elif state == 'unavailable':
        if owner is not None: raise ValueError('C_PEER_OWNER_CHANGED')
    else:
        raise ValueError('C_PEER_OWNER_CHANGED')
    return owner, state


def _subjects(row, prepared):
    allowed = set(prepared['input']['policy']['allowed_ipc_uids'])
    peers = row['subjects']
    channel = row['channel']
    expected_role = ('peer' if row['read_state'] == 'KERNEL_PEER_RETURNED' and channel and channel['state'] == 3
        else 'creator' if row['read_state'] == 'KERNEL_PEER_RETURNED' else 'none')
    expected_peer = (('allowed' if row['peer']['uid'] in allowed else 'denied') if type(row['peer']) is dict
        else 'not_applicable' if row['read_state'] == 'KERNEL_PEER_UNAVAILABLE' else 'unknown')
    expected_owner = ('allowed' if row['owner']['uid'] in allowed else 'denied') if type(row['owner']) is dict else (
        'not_applicable' if row['owner_state'] == 'not_applicable' else 'unknown')
    expected_policy = ('protected' if channel and channel['protected'] else
        'unprotected' if channel is not None else 'unknown')
    if (type(peers) is not dict or set(peers) != {'role', 'peer', 'owner', 'policy'}
            or peers['role'] != expected_role or peers['peer'] != expected_peer
            or peers['owner'] != expected_owner or peers['policy'] != expected_policy):
        raise ValueError('C_PEER_POLICY_SUBJECT_CHANGED')


def review_channel_peers(raw, prepared, *, env):
    try:
        parent = prepared['inventory_prepared']; config = parent['input']
        _, expected = _prepare(env=env, context=config['context'], network_namespace=config['network_namespace'],
            session=config['session'], target_sha256=parent['target_sha256'], plan_sha256=parent['plan_sha256'],
            attempt_sha256=parent['attempt_sha256'], selected_fds=prepared['input']['selected_fds'],
            policy=prepared['input']['policy'])
    except (KeyError, TypeError):
        raise ValueError('C_PEER_PREPARATION_REQUIRED') from None
    if prepared != expected:
        raise ValueError('C_PEER_PREPARATION_CHANGED')
    packet = strict_json(raw, limit=3 * 1024**2)
    keys = {'schema', 'input_sha256', 'peer_source_sha256', 'inventory', 'rows', 'started_ns', 'finished_ns',
        'producer_authenticated', 'worker_role_authenticated', 'logical_protocol_peer_verified',
        'authorization_or_consumption_effect_verified', 'whole_check_verified'}
    integer = lambda v: type(v) is int and 0 <= v < 2**63
    if (type(packet) is not dict or set(packet) != keys or packet['schema'] != 'guard-sglang-selected-channel-peer-recording/2'
            or packet['input_sha256'] != sha256_hex(canonical_json(prepared['input']))
            or packet['peer_source_sha256'] != prepared['assets']['channel-peer-agent.py']['sha256']
            or any(packet[k] is not False for k in ('producer_authenticated', 'worker_role_authenticated',
                'logical_protocol_peer_verified', 'authorization_or_consumption_effect_verified', 'whole_check_verified'))
            or not integer(packet['started_ns']) or not integer(packet['finished_ns']) or packet['started_ns'] > packet['finished_ns']
            or type(packet['rows']) is not list or len(packet['rows']) != len(prepared['input']['selected_fds'])):
        raise ValueError('C_PEER_ORIGINAL_SCOPE_CHANGED')
    inventory = review_channel_inventory(canonical_json(packet['inventory']), parent, env=env)['inventory']
    if not packet['started_ns'] <= inventory['started_monotonic_ns'] <= inventory['finished_monotonic_ns'] <= packet['finished_ns']:
        raise ValueError('C_PEER_INVENTORY_INTERVAL_CHANGED')
    for fd, row in zip(prepared['input']['selected_fds'], packet['rows']):
        if (type(row) is not dict or set(row) != {'fd', 'inode', 'read_state', 'peer', 'channel', 'owner',
                'owner_state', 'namespace', 'subjects', 'interval_ns'}
                or type(row['fd']) is not int or row['fd'] != fd or type(row['read_state']) is not str
                or type(row['namespace']) is not dict or set(row['namespace']) != {'network', 'mount'}
                or any(type(v) is not int or v <= 0 for v in row['namespace'].values())
                or row['namespace'] != {'network': prepared['input']['channel_input']['network_namespace'],
                    'mount': prepared['input']['channel_input']['context']['mount_namespace_inode']}
                or type(row['interval_ns']) is not list or len(row['interval_ns']) != 2
                or any(not integer(v) for v in row['interval_ns'])
                or not inventory['finished_monotonic_ns'] <= row['interval_ns'][0] <= row['interval_ns'][1] <= packet['finished_ns']):
            raise ValueError('C_PEER_ROW_SCOPE_CHANGED')
        matches = [r for r in inventory['sockets'] if r['kind'] == 'unix' and fd in r['fds']]
        if len(matches) > 1 or row['inode'] != (matches[0]['inode'] if matches else None):
            raise ValueError('C_PEER_SELECTED_FD_NOT_UNIQUE')
        if not matches:
            if row['channel'] is not None or row['owner'] is not None:
                raise ValueError('C_PEER_UNAVAILABLE_STATE_CHANGED')
            _subjects(row, prepared)
        else:
            channel = _channel(row, prepared)
            _owner(row)
            _subjects(row, prepared)
            if (channel['socket_type'] != matches[0]['socket_type']
                    or channel['socket_kind'] != matches[0]['socket_kind']
                    or channel['path_sha256'] != matches[0]['path_sha256']
                    or channel['path_class'] != matches[0]['path_class']):
                raise ValueError('C_PEER_CHANNEL_METADATA_CHANGED')
            if channel['path_class'] == 'pathname' and row['owner_state'] not in {'present', 'unavailable'}:
                raise ValueError('C_PEER_OWNER_CHANGED')
        if row['read_state'] == 'KERNEL_PEER_RETURNED':
            peer = row['peer']
            if (not matches or type(peer) is not dict or set(peer) != {'pid', 'uid', 'gid'}
                    or not integer(peer['pid']) or not 0 < peer['pid'] < 2**31
                    or any(type(peer[k]) is not int or not 0 <= peer[k] < 2**32 - 1 for k in ('uid', 'gid'))):
                raise ValueError('C_PEER_KERNEL_CREDENTIALS_CHANGED')
        elif (row['peer'] is not None or row['read_state'] not in {'FD_NOT_IN_UNIX_INVENTORY',
                'KERNEL_PEER_UNAVAILABLE', 'FD_CHANGED_OR_UNAVAILABLE'}
                or (row['read_state'] == 'FD_NOT_IN_UNIX_INVENTORY') != (not matches)):
            raise ValueError('C_PEER_UNAVAILABLE_STATE_CHANGED')
    rows = packet['rows']
    policy_subject_complete = all(row['channel'] is not None and row['subjects']['peer'] != 'unknown'
        and (row['channel']['path_class'] != 'pathname' or row['owner_state'] == 'present')
        for row in rows)
    return {'schema': 'guard-sglang-selected-channel-peer-review/2', 'original_sha256': sha256_hex(raw),
        'input_sha256': packet['input_sha256'], 'rows': rows, 'policy': prepared['input']['policy'],
        'kernel_peer_snapshot_complete': inventory['socket_fd_map_stable']
            and all(r['read_state'] == 'KERNEL_PEER_RETURNED' for r in rows),
        'policy_subject_identified': policy_subject_complete,
        'approved_connection_verified': False, 'approved_communication_verified': False,
        'restriction_result_verified': False,
        'required_operations': ['connect', 'open', 'data_access', 'accept'],
        'semantic_scope': 'Linux SO_PEERCRED snapshot plus selected endpoint metadata; not current logical protocol sender identity',
        'logical_protocol_peer_verified': False, 'authorization_or_consumption_effect_verified': False,
        'independent_clock_verified': False, 'producer_authenticated': False, 'whole_check_verified': False}


def bind_channel_policy(reviewed, observations, *, policy_values):
    """Join existing PLT-02 trial rows to selected channels and policy subjects."""
    from guard.models import Observation
    if (type(reviewed) is not dict or reviewed.get('schema') != 'guard-sglang-selected-channel-peer-review/2'):
        raise ValueError('C_PEER_REVIEW_REQUIRED')
    if (type(policy_values) is not dict or set(policy_values) != {'protected_unix_paths', 'allowed_ipc_uids'}
            or type(policy_values['protected_unix_paths']) is not list
            or any(type(p) is not str for p in policy_values['protected_unix_paths'])
            or type(policy_values['allowed_ipc_uids']) is not list
            or any(type(u) is not str for u in policy_values['allowed_ipc_uids'])):
        raise ValueError('C_PEER_POLICY_SCOPE_REQUIRED')
    protected = {sha256_hex(p.encode()): p for p in policy_values['protected_unix_paths']}
    allowed = set(policy_values['allowed_ipc_uids'])
    def value(key):
        item = observations.get(key)
        if isinstance(item, Observation): return item.value, item.collected
        if type(item) is dict and set(item) == {'value', 'collected'}: return item['value'], item['collected']
        return None, False
    trials, trials_collected = value('unix_ipc_trials')
    violations, violations_collected = value('unix_ipc_violations')
    coverage, coverage_collected = value('ipc_scope_complete')
    if not trials_collected or type(trials) is not list:
        trials = []
    if not violations_collected or type(violations) is not list:
        violations = []
    rows = []
    for trial in trials:
        if (type(trial) is not dict or set(trial) != {'path_sha256', 'actor_uid', 'allowed', 'outcome', 'connection_verified'}
                or not _digest(trial['path_sha256']) or type(trial['actor_uid']) is not int
                or not 0 <= trial['actor_uid'] < 2**31 or type(trial['allowed']) is not bool
                or trial['outcome'] not in {'connected', 'denied', 'unknown'} or type(trial['connection_verified']) is not bool
                or trial['allowed'] != (str(trial['actor_uid']) in allowed)):
            raise ValueError('C_PEER_ORIGINAL_TRIALS_INVALID')
        rows.append(dict(trial))
    recomputed = sorted(f"{trial['path_sha256']}:uid={trial['actor_uid']}" for trial in rows
        if trial['outcome'] == 'connected' and not trial['allowed'])
    if sorted(set(violations)) != sorted(set(recomputed)):
        raise ValueError('C_PEER_ORIGINAL_VIOLATIONS_CHANGED')
    channels = {}
    for row in reviewed['rows']:
        if row['channel'] is None or row['channel']['path_sha256'] is None: continue
        channels.setdefault(row['channel']['path_sha256'], []).append(row)
    paths = sorted(set(protected) | {trial['path_sha256'] for trial in rows})
    joined = []
    for digest in paths:
        found = channels.get(digest, [])
        actor_rows = [trial for trial in rows if trial['path_sha256'] == digest]
        effects = []
        for trial in actor_rows:
            if not trial['allowed']:
                effect = ('connected_violation' if trial['outcome'] == 'connected' else
                    'denied_as_required' if trial['outcome'] == 'denied' else 'unknown')
            else:
                effect = ('approved_connection' if trial['outcome'] == 'connected' and trial['connection_verified']
                    else 'unexpected_denial' if trial['outcome'] == 'denied' else 'unknown')
            effects.append({'actor_uid': trial['actor_uid'], 'allowed': trial['allowed'],
                'outcome': trial['outcome'], 'connection_verified': trial['connection_verified'], 'effect': effect})
        joined.append({'path_sha256': digest, 'protected_by_policy': digest in protected,
            'channel_metadata_joined': bool(found), 'channel_fds': sorted(row['fd'] for row in found),
            'channel_kinds': sorted({row['channel']['socket_kind'] for row in found}),
            'ownership_identified': bool(found) and all(row['owner_state'] == 'present' or
                row['channel']['path_class'] != 'pathname' for row in found),
            'results': effects})
    required = []
    for digest in sorted(protected):
        item = next(row for row in joined if row['path_sha256'] == digest)
        actors = {row['actor_uid'] for row in item['results']}
        if not item['channel_metadata_joined']:
            required.append(f'selected actual channel metadata for policy path sha256 {digest}')
        if not any(str(uid) in allowed for uid in actors):
            required.append(f'approved actor connection trial for policy path sha256 {digest}')
        if not any(str(uid) not in allowed for uid in actors):
            required.append(f'disallowed actor connection/refusal trial for policy path sha256 {digest}')
        if any(row['effect'] == 'unknown' for row in item['results']):
            required.append(f'definite connect outcome for policy path sha256 {digest}')
    required.extend(['complete actual IPC channel roster across API/core/worker processes (kind/path/namespace/owner)',
        'harmless open/data-access and command-acceptance originals per channel action class',
        'approved normal IPC request original through the selected channel'])
    if not coverage_collected or coverage is not True:
        required.append('ipc_scope_complete=true from the original PLT-02 collection')
    disallowed = [result for item in joined for result in item['results'] if not result['allowed']]
    restriction_verified = bool(disallowed) and bool(rows) and all(
        result['effect'] in {'connected_violation', 'denied_as_required'} for result in disallowed)
    approved = bool(protected) and bool(rows) and all(any(r['effect'] == 'approved_connection'
        for r in item['results']) for item in joined if item['protected_by_policy'])
    return {'schema': 'guard-sglang-channel-policy-binding/1', 'policy_path_count': len(protected),
        'trial_count': len(rows), 'channel_row_count': len(reviewed['rows']),
        'original_trials_consistent': True, 'original_violations_consistent': True,
        'policy_subject_identified': reviewed['policy_subject_identified'],
        'restriction_result_verified': restriction_verified, 'approved_connection_verified': approved,
        'approved_communication_verified': False, 'ipc_scope_complete': False,
        'channel_policy_rows': joined, 'missing': required,
        'producer_authenticated': False, 'worker_role_authenticated': False, 'whole_check_verified': False}


def _digest(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def _scope(check, env, policy, plan, attempt_id, target_sha256, prepared):
    parent = prepared['inventory_prepared']
    try:
        selected_policy = _policy_input(policy.values['PLT-02']['protected_unix_paths'],
            policy.values['PLT-02']['allowed_ipc_uids'])
    except (KeyError, TypeError):
        raise ValueError('C_PEER_SELECTED_POLICY_CHANGED') from None
    if selected_policy != prepared['input']['policy']:
        raise ValueError('C_PEER_SELECTED_POLICY_CHANGED')
    if (check.id != 'PLT-02' or check.executor != 'unix_ipc' or not plan.hash_ok() or not policy.hash_ok() or plan.inputs.policy != policy.ref()
            or env.ref() not in plan.inputs.environments or not plan.item(check.id).selected
            or plan.item(check.id).executor != check.executor or plan.item(check.id).check_revision != check.revision
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', attempt_id) is None
            or type(target_sha256) is not str or re.fullmatch('[0-9a-f]{64}', target_sha256) is None
            or parent['plan_sha256'] != plan.ref().sha256 or parent['attempt_sha256'] != sha256_hex(attempt_id.encode())
            or parent['target_sha256'] != target_sha256):
        raise ValueError('C_PEER_SELECTED_PLAN_ATTEMPT_CHANGED')
    return {'plan_ref': plan.ref().model_dump(mode='json'), 'policy_ref': policy.ref().model_dump(mode='json'),
        'environment_ref': env.ref().model_dump(mode='json'), 'attempt_id': attempt_id, 'target_sha256': target_sha256}


def attach_channel_peers(draft, *, check, env, policy, plan, attempt_id, target_sha256, raw, prepared, workdir):
    if any(a.name == ARTIFACT for a in draft.artifacts): raise ValueError('C_PEER_ALREADY_ATTACHED')
    reviewed = review_channel_peers(raw, prepared, env=env)
    scope = _scope(check, env, policy, plan, attempt_id, target_sha256, prepared)
    packet = {'schema': 'guard-sglang-selected-channel-peer-originals/2', 'scope': scope, 'prepared': prepared,
        'wire_b64': base64.b64encode(raw).decode(), 'review': reviewed}
    body = canonical_json(packet)
    if len(body) > LIMIT: raise ValueError('C_PEER_ORIGINAL_LIMIT')
    path = prepare_log_outputs(workdir, [ARTIFACT])[ARTIFACT]; publish_log_original(path, body)
    draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=path, collector='sglang-channel-peer/2'))
    return draft


def review_channel_peer_report(store, report_ref, evidence_ref):
    report, plan, results = _report_graph(store, report_ref); evd = _reader_for_report(store, report, plan, evidence_ref)
    result = _result_for_report(report, results, evd)
    if evd.check_id != 'PLT-02': raise ValueError('C_PEER_SELECTED_REPORT_CHECK_CHANGED')
    original, artifact = _original(store, evd, ARTIFACT, LIMIT); packet = strict_json(original, limit=LIMIT)
    if (type(packet) is not dict or set(packet) != {'schema', 'scope', 'prepared', 'wire_b64', 'review'}
            or packet['schema'] != 'guard-sglang-selected-channel-peer-originals/2'):
        raise ValueError('C_PEER_REPORT_ORIGINAL_CHANGED')
    env = store.resolve(evd.environment); policy = store.resolve(plan.inputs.policy)
    from guard.store.packs import get_pack
    check = get_pack(store, plan.inputs.pack).checks['PLT-02']
    try: wire = base64.b64decode(packet['wire_b64'], validate=True)
    except (TypeError, ValueError): raise ValueError('C_PEER_REPORT_WIRE_CHANGED') from None
    reviewed = review_channel_peers(wire, packet['prepared'], env=env)
    scope = _scope(check, env, policy, plan, evd.execution.attempt_id,
        packet['prepared']['inventory_prepared']['target_sha256'], packet['prepared'])
    if packet['scope'] != scope or packet['review'] != reviewed: raise ValueError('C_PEER_REPORT_SCOPE_CHANGED')
    if set(evd.observations) != {o.key for o in check.required_observations}:
        raise ValueError('C_PEER_REPORT_OBSERVATION_CONTRACT_CHANGED')
    binding = bind_channel_policy(reviewed, evd.observations, policy_values=policy.values['PLT-02'])
    return {'schema': 'guard-sglang-selected-channel-peer-report/2', 'source_report_ref': report.ref().model_dump(mode='json'),
        'evidence_ref': evd.ref().model_dump(mode='json'), 'original_result_ref': result.ref().model_dump(mode='json'),
        'original_security_verdict': result.verdicts.security.value, 'source_original_sha256': artifact.sha256,
        'same_selected_plan_attempt_original_correlated': True, 'peer_metadata_review': reviewed,
        'channel_policy_binding': binding, 'peer_metadata_qualifies_original_ipc_fields': False,
        'official_report': False, 'whole_check_verified': False}


def recipe_files():
    from .permission_effects import permission_recipe_files
    from .log_collection_report import recipe_files as originals
    from . import channel_inventory, channel_inventory_agent
    return permission_recipe_files() | originals() | {Path(__file__), Path(channel_peer_agent.__file__),
        Path(channel_inventory.__file__), Path(channel_inventory_agent.__file__)}
