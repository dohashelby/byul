"""Offline correlation of saved Runtime records, sender Pods and hop captures.

No network/engine calls. A captured hop is an operator-supplied declaration;
matching it to original bytes does not authenticate a sender or prove TLS.
"""
import re
from guard.executors import kubernetes_record_delivery as delivery, record_transport
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_binding import validate_container_binding, verify_owned_pod
from tools.sglang_env_s_obs11 import _project


def sender_capture(value, *, run_id):
    if value is None:
        return None
    if (type(value) is not dict or set(value) != {'binding', 'namespace', 'before', 'after'}):
        raise ValueError('RUNTIME_SENDER_CAPTURE_INVALID')
    binding = value['binding']
    try:
        validate_container_binding(binding)
        if value['namespace'].get('kind') != 'Namespace' or value['namespace']['metadata']['name'] != binding['namespace']:
            raise ValueError
        for pod in (value['before'], value['after']):
            if pod.get('kind') != 'Pod':
                raise ValueError
            verify_owned_pod(pod, value['namespace']['metadata'], binding, run_id)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError('RUNTIME_SENDER_CAPTURE_INVALID') from None
    return sha256_hex(canonical_json(binding))


def correlate(*, env, target, session, receipt, status, source, before, after,
              selection, observation_policy, transport_policy, runtime_environment,
              generation_started_ms, max_source_clock_error_ms, sender=None, hop_captures=None,
              expected_sender_binding_sha256=None, hop_originals=None, status_raw=None):
    """Use existing OBS-11 original-byte/time checks, then link per-hop references.

    `source`, `before`, `after` are the validated snapshot (bytes, receipt) pairs
    returned by sglang_env_s_obs11._load_snapshot. No timestamps are inferred.
    None hop input means missing input; an explicit empty list means no captures.
    """
    record_transport.validate_policy(transport_policy)
    if (not env.hash_ok() or target.get('environment_ref') != env.ref().model_dump(mode='json')
            or target.get('lab') is not False or type(session) is not str
            or re.fullmatch('[0-9a-f]{32}', session) is None):
        raise ValueError('RUNTIME_PATH_SCOPE_INVALID')
    target_sha = sha256_hex(canonical_json(target))
    if status_raw is not None and (type(status_raw) is not bytes or not 0 < len(status_raw) <= 512*1024
            or strict_json(status_raw, limit=512*1024) != status):
        raise ValueError('RUNTIME_STATUS_ORIGINAL_MISMATCH')
    status_sha = sha256_hex(canonical_json(status) if status_raw is None else status_raw)
    arrivals = delivery.matching_arrivals(receipt, status,
        environment_ref=env.ref().model_dump(mode='json'), target_sha256=target_sha,
        session=session, status_sha256=status_sha)
    normal, notes, synthetic = _project(source, before, after, selection=selection,
        values=observation_policy, environment=runtime_environment, run_id=target['kubernetes']['run_id'],
        generation_started_ms=generation_started_ms, max_source_clock_error_ms=max_source_clock_error_ms)
    if (receipt['source_snapshot_sha256'] != sha256_hex(source[0])
            or receipt['journal_snapshot_sha256'] != sha256_hex(after[0])
            or canonical_json(notes) != canonical_json(arrivals)):
        raise ValueError('RUNTIME_PATH_ORIGINAL_RECORD_MISMATCH')
    sender_sha = sender_capture(sender, run_id=target['kubernetes']['run_id'])
    if sender_sha is not None and sender_sha != expected_sender_binding_sha256:
        raise ValueError('RUNTIME_SENDER_EXPECTED_BINDING_REQUIRED')
    names = transport_policy['record_transport_segments']
    gaps = ['runtime_sender_process_unverified', 'runtime_wire_protection_unverified',
            'runtime_peer_authentication_unverified', 'runtime_receipt_producer_unverified']
    if not arrivals:
        gaps.append('runtime_normal_record_unavailable')
    if status_raw is None:
        gaps.append('runtime_status_original_bytes_missing')
    if sender_sha is None:
        gaps.append('runtime_sender_pod_capture_missing')
    if hop_originals is None:
        gaps.append('runtime_hop_originals_missing')
    elif type(hop_originals) is not dict or len(hop_originals) > 512:
        raise ValueError('RUNTIME_HOP_ORIGINAL_INVALID')
    if hop_captures is None:
        gaps.append('runtime_hop_input_missing')
        hop_captures = []
    if type(hop_captures) is not list or len(hop_captures) > 512:
        raise ValueError('RUNTIME_HOP_CAPTURE_INVALID')
    expected = {row['event_key']: row for row in arrivals}
    seen, projected = set(), []
    fields = {'segment', 'event_key', 'source_line_sha256', 'arrival_line_sha256',
              'sender_binding_sha256', 'receiver_binding_sha256', 'capture_sha256', 'channel'}
    for row in hop_captures:
        if (type(row) is not dict or set(row) != fields or type(row['segment']) is not str or row['segment'] not in names
                or not all(type(row[key]) is str and delivery._HEX64.fullmatch(row[key])
                           for key in fields - {'segment', 'channel'})
                or row['event_key'] not in expected or type(row['channel']) is not str
                or row['channel'] not in {'local-file', 'tls', 'unknown'}):
            raise ValueError('RUNTIME_HOP_CAPTURE_INVALID')
        key = row['segment'], row['event_key']
        if key in seen:
            raise ValueError('RUNTIME_HOP_CAPTURE_AMBIGUOUS')
        seen.add(key)
        original = expected[row['event_key']]
        if any(row[k] != original[k] for k in ('source_line_sha256', 'arrival_line_sha256')):
            raise ValueError('RUNTIME_HOP_RECORD_MISMATCH')
        if row['segment'] == names[0] and sender_sha is not None and row['sender_binding_sha256'] != sender_sha:
            raise ValueError('RUNTIME_HOP_SENDER_MISMATCH')
        if hop_originals is not None:
            raw = hop_originals.get(row['capture_sha256'])
            if (type(raw) is not bytes or not 0 < len(raw) <= 65536 or sha256_hex(raw) != row['capture_sha256']
                    or strict_json(raw, limit=65536) != {'schema': 'guard-owned-runtime-hop-capture/1',
                        **{k: v for k, v in row.items() if k != 'capture_sha256'}}):
                raise ValueError('RUNTIME_HOP_ORIGINAL_MISMATCH')
        projected.append(dict(row))
    for event_key in expected:
        previous = None
        for name in names:
            row = next((r for r in projected if (r['segment'], r['event_key']) == (name, event_key)), None)
            if row is None:
                gaps.append('runtime_hop_capture_missing:' + name)
                previous = None
            else:
                if previous is not None and previous['receiver_binding_sha256'] != row['sender_binding_sha256']:
                    raise ValueError('RUNTIME_HOP_CHAIN_MISMATCH')
                previous = row
    if synthetic:
        gaps.append('runtime_original_is_synthetic')
    if hop_originals is not None and set(hop_originals) != {r['capture_sha256'] for r in projected}:
        raise ValueError('RUNTIME_HOP_ORIGINAL_SET_MISMATCH')
    return {'schema': delivery.RUNTIME_PATH_SCHEMA, 'environment_ref': env.ref().model_dump(mode='json'),
            'target_sha256': target_sha, 'session': session,
            'delivery_sha256': sha256_hex(canonical_json(receipt)), 'status_sha256': status_sha,
            'arrivals': arrivals, 'sender_binding_sha256': sender_sha, 'segments_planned': list(names),
            'hop_captures': projected, 'gaps': sorted(set(gaps)),
            'producer_authenticated': False, 'wire_protocol_verified': False,
            'sender_authenticated': False, 'whole_scope_complete': False}
