"""Selected kernel peer metadata, original inventory and same Guard attempt.

No IPC trial, access decision, TLS connection or payload is manufactured.
Existing IPC observations and their original verdict remain unchanged.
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


def prepare_channel_peers(*, env, context, network_namespace, session, target_sha256,
        plan_sha256, attempt_sha256, selected_fds):
    assets, parent = prepare_channel_inventory(env=env, context=context, network_namespace=network_namespace,
        session=session, target_sha256=target_sha256, plan_sha256=plan_sha256, attempt_sha256=attempt_sha256)
    parameters = {'schema': 'guard-sglang-selected-channel-peer-input/1', 'channel_input': parent['input'],
        'selected_fds': selected_fds, 'inventory_source_sha256': parent['assets']['channel_inventory_agent.py']['sha256']}
    channel_peer_agent.validate(parameters)
    assets.update({'channel-peer-agent.py': Path(channel_peer_agent.__file__).read_bytes(),
        'channel-peer-inputs.json': canonical_json(parameters)})
    return assets, {'schema': 'guard-sglang-selected-channel-peer-preparation/1', 'inventory_prepared': parent,
        'input': parameters, 'assets': {k: {'sha256': sha256_hex(v), 'bytes': len(v)} for k, v in assets.items()},
        'entrypoint': 'private peer.collect(parameters,inventory_path=existing_asset,helper_path=existing_helper_asset)',
        'network_operation': False, 'logical_protocol_peer_verified': False, 'whole_check_verified': False}


def review_channel_peers(raw, prepared, *, env):
    try:
        parent = prepared['inventory_prepared']; config = parent['input']
        _, expected = prepare_channel_peers(env=env, context=config['context'], network_namespace=config['network_namespace'],
            session=config['session'], target_sha256=parent['target_sha256'], plan_sha256=parent['plan_sha256'],
            attempt_sha256=parent['attempt_sha256'], selected_fds=prepared['input']['selected_fds'])
    except (KeyError, TypeError):
        raise ValueError('C_PEER_PREPARATION_REQUIRED') from None
    if prepared != expected:
        raise ValueError('C_PEER_PREPARATION_CHANGED')
    packet = strict_json(raw, limit=3 * 1024**2)
    keys = {'schema', 'input_sha256', 'peer_source_sha256', 'inventory', 'rows', 'started_ns', 'finished_ns',
        'producer_authenticated', 'logical_protocol_peer_verified', 'authorization_or_consumption_effect_verified', 'whole_check_verified'}
    integer = lambda v: type(v) is int and 0 <= v < 2**63
    if (type(packet) is not dict or set(packet) != keys or packet['schema'] != 'guard-sglang-selected-channel-peer-recording/1'
            or packet['input_sha256'] != sha256_hex(canonical_json(prepared['input']))
            or packet['peer_source_sha256'] != prepared['assets']['channel-peer-agent.py']['sha256']
            or any(packet[k] is not False for k in ('producer_authenticated', 'logical_protocol_peer_verified',
                'authorization_or_consumption_effect_verified', 'whole_check_verified'))
            or not integer(packet['started_ns']) or not integer(packet['finished_ns']) or packet['started_ns'] > packet['finished_ns']
            or type(packet['rows']) is not list or len(packet['rows']) != len(prepared['input']['selected_fds'])):
        raise ValueError('C_PEER_ORIGINAL_SCOPE_CHANGED')
    inventory = review_channel_inventory(canonical_json(packet['inventory']), parent, env=env)['inventory']
    if not packet['started_ns'] <= inventory['started_monotonic_ns'] <= inventory['finished_monotonic_ns'] <= packet['finished_ns']:
        raise ValueError('C_PEER_INVENTORY_INTERVAL_CHANGED')
    for fd, row in zip(prepared['input']['selected_fds'], packet['rows']):
        if (type(row) is not dict or set(row) != {'fd', 'inode', 'read_state', 'peer', 'interval_ns'}
                or type(row['fd']) is not int or row['fd'] != fd or type(row['read_state']) is not str
                or type(row['interval_ns']) is not list or len(row['interval_ns']) != 2
                or any(not integer(v) for v in row['interval_ns'])
                or not inventory['finished_monotonic_ns'] <= row['interval_ns'][0] <= row['interval_ns'][1] <= packet['finished_ns']):
            raise ValueError('C_PEER_ROW_SCOPE_CHANGED')
        matches = [r for r in inventory['sockets'] if r['kind'] == 'unix' and fd in r['fds']]
        if len(matches) > 1 or row['inode'] != (matches[0]['inode'] if matches else None):
            raise ValueError('C_PEER_SELECTED_FD_NOT_UNIQUE')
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
    return {'schema': 'guard-sglang-selected-channel-peer-review/1', 'original_sha256': sha256_hex(raw),
        'input_sha256': packet['input_sha256'], 'rows': packet['rows'],
        'kernel_peer_snapshot_complete': inventory['socket_fd_map_stable']
            and all(r['read_state'] == 'KERNEL_PEER_RETURNED' for r in packet['rows']),
        'semantic_scope': 'Linux SO_PEERCRED snapshot; not current logical protocol sender identity',
        'logical_protocol_peer_verified': False, 'authorization_or_consumption_effect_verified': False,
        'independent_clock_verified': False, 'producer_authenticated': False, 'whole_check_verified': False}


def _scope(check, env, policy, plan, attempt_id, target_sha256, prepared):
    parent = prepared['inventory_prepared']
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
    packet = {'schema': 'guard-sglang-selected-channel-peer-originals/1', 'scope': scope, 'prepared': prepared,
        'wire_b64': base64.b64encode(raw).decode(), 'review': reviewed}
    body = canonical_json(packet)
    if len(body) > LIMIT: raise ValueError('C_PEER_ORIGINAL_LIMIT')
    path = prepare_log_outputs(workdir, [ARTIFACT])[ARTIFACT]; publish_log_original(path, body)
    draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=path, collector='sglang-channel-peer/1'))
    return draft


def review_channel_peer_report(store, report_ref, evidence_ref):
    report, plan, results = _report_graph(store, report_ref); evd = _reader_for_report(store, report, plan, evidence_ref)
    result = _result_for_report(report, results, evd)
    if evd.check_id != 'PLT-02': raise ValueError('C_PEER_SELECTED_REPORT_CHECK_CHANGED')
    original, artifact = _original(store, evd, ARTIFACT, LIMIT); packet = strict_json(original, limit=LIMIT)
    if (type(packet) is not dict or set(packet) != {'schema', 'scope', 'prepared', 'wire_b64', 'review'}
            or packet['schema'] != 'guard-sglang-selected-channel-peer-originals/1'):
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
    return {'schema': 'guard-sglang-selected-channel-peer-report/1', 'source_report_ref': report.ref().model_dump(mode='json'),
        'evidence_ref': evd.ref().model_dump(mode='json'), 'original_result_ref': result.ref().model_dump(mode='json'),
        'original_security_verdict': result.verdicts.security.value, 'source_original_sha256': artifact.sha256,
        'same_selected_plan_attempt_original_correlated': True, 'peer_metadata_review': reviewed,
        'peer_metadata_qualifies_original_ipc_fields': False, 'official_report': False, 'whole_check_verified': False}


def recipe_files():
    from .permission_effects import permission_recipe_files
    from .log_collection_report import recipe_files as originals
    from . import channel_inventory, channel_inventory_agent
    return permission_recipe_files() | originals() | {Path(__file__), Path(channel_peer_agent.__file__),
        Path(channel_inventory.__file__), Path(channel_inventory_agent.__file__)}
