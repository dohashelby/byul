"""Saved Runtime EXAMPLE record lineage; no sockets, subprocesses or GPU."""
from copy import deepcopy
from datetime import datetime, timezone
import json

import pytest

from guard.executors import kubernetes_record_delivery as delivery
from guard.models import canonical_json, sha256_hex, ExecStatus
from tests.test_sglang_startup_target import inputs
from tools import sglang_reuse_c_runtime_lineage as lineage
from tools.sglang_env_s_obs11 import _project


def fixture(version='0.5.23'):
    env, target = inputs(version)
    target['model_mapping']['environment_ref'] = env.ref().model_dump(mode='json')
    run = target['kubernetes']['run_id']
    ms = int(datetime(2026, 12, 3, tzinfo=timezone.utc).timestamp()*1000)
    stamp = datetime.fromtimestamp((ms+100)/1000, timezone.utc).isoformat()
    event = {'schema': 'runtime-management-access/1.0', 'event_id': '1'*32, 'recorded_at': stamp,
        'method': 'GET', 'path': '/ready', 'status_code': 200, 'allowed': True,
        'scope': {'environment': 'owned-runtime', 'run_id': run, 'target_ref': 'owned-target', 'policy_ref': 'owned-policy'}}
    source_line = canonical_json(event)
    key = sha256_hex(b'\0'.join((b'management_listener', b'real', b'owned-runtime', run.encode(), source_line)))
    arrival = {**event['scope'], 'schema': 'runtime-observation/1.0', 'event_id': event['event_id'],
        'source': 'management_listener', 'kind': 'management_access', 'data_origin': 'real', 'event_key': key,
        'observed_at': stamp, **{k: event[k] for k in ('method', 'path', 'allowed', 'status_code')}}

    def capture(raw, offset, inode):
        return raw, {'boot_id_sha256': 'b'*64, 'source_identity': [1, inode],
                     'epoch_ns': [(ms+offset)*10**6]*2, 'monotonic_ns': [(1000+offset)*10**6]*2}
    kwargs = {'env': env, 'target': target, 'session': '2'*32,
        'source': capture(source_line+b'\n', 150, 1), 'before': capture(b'', 0, 2),
        'after': capture(canonical_json(arrival)+b'\n', 200, 2), 'selection': {'access': '1'*32},
        'observation_policy': {'max_clock_uncertainty_ms': {'access': 100}, 'collection_deadline_ms': {'access': 1000}},
        'transport_policy': {'record_transport_segments': ['engine-collector', 'collector-sink'],
                             'record_tls_required_segments': ['engine-collector', 'collector-sink']},
        'runtime_environment': 'owned-runtime', 'generation_started_ms': ms-100, 'max_source_clock_error_ms': 0}
    normal, notes, _ = _project(kwargs['source'], kwargs['before'], kwargs['after'], selection=kwargs['selection'],
        values=kwargs['observation_policy'], environment=kwargs['runtime_environment'], run_id=run,
        generation_started_ms=ms-100, max_source_clock_error_ms=0)
    kwargs['status'] = {'schema': 'guard-collection-status/1', 'session': kwargs['session'],
                       'environment_ref': env.ref().model_dump(mode='json'), 'events': normal}
    kwargs['receipt'] = {'schema': delivery.SCHEMA, 'source': delivery.SOURCE,
        'environment_ref': env.ref().model_dump(mode='json'), 'target_sha256': sha256_hex(canonical_json(target)),
        'session': kwargs['session'], 'status_sha256': sha256_hex(canonical_json(kwargs['status'])),
        'source_snapshot_sha256': sha256_hex(kwargs['source'][0]),
        'journal_snapshot_sha256': sha256_hex(kwargs['after'][0]), 'arrivals': notes}
    return kwargs


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_original_record_arrival_keeps_missing_sender_hops_explicit(version):
    args = fixture(version)
    report = lineage.correlate(**args)
    assert len(report['arrivals']) == 1 and report['hop_captures'] == []
    assert 'runtime_sender_pod_capture_missing' in report['gaps']
    assert 'runtime_hop_input_missing' in report['gaps']
    assert report['sender_authenticated'] is report['wire_protocol_verified'] is report['whole_scope_complete'] is False


@pytest.mark.parametrize('damage', ['event', 'clock', 'source-hash', 'target', 'duplicate-hop', 'different-record'])
def test_mismatched_original_or_hop_is_not_correlated(damage):
    args = fixture()
    if damage == 'event':
        args['after'] = (args['after'][0].replace(b'/ready', b'/metrics'), args['after'][1])
    elif damage == 'clock':
        args['after'][1]['epoch_ns'][1] += 2*10**9
    elif damage == 'source-hash':
        args['receipt']['source_snapshot_sha256'] = '0'*64
    elif damage == 'target':
        args['target']['environment_ref']['sha256'] = '0'*64
    else:
        hop = hop_for(args)
        args['hop_captures'] = [hop, dict(hop)] if damage == 'duplicate-hop' else [{**hop, 'source_line_sha256': '0'*64}]
    with pytest.raises(ValueError):
        lineage.correlate(**args)


def hop_for(args):
    row = args['receipt']['arrivals'][0]
    return {k: row[k] for k in ('event_key', 'source_line_sha256', 'arrival_line_sha256')} | {
        'segment': 'engine-collector', 'sender_binding_sha256': 'a'*64, 'receiver_binding_sha256': 'b'*64,
        'capture_sha256': 'c'*64, 'channel': 'local-file'}


def test_each_hop_keeps_record_and_adjacent_endpoint_identity():
    args = fixture()
    first = hop_for(args)
    second = {**first, 'segment': 'collector-sink', 'sender_binding_sha256': 'b'*64, 'receiver_binding_sha256': 'd'*64}
    report = lineage.correlate(**args, hop_captures=[first, second])
    assert len(report['hop_captures']) == 2 and not report['whole_scope_complete']
    second['sender_binding_sha256'] = 'e'*64
    with pytest.raises(ValueError, match='RUNTIME_HOP_CHAIN_MISMATCH'):
        lineage.correlate(**args, hop_captures=[first, second])


def test_hop_capture_refs_require_the_exact_original_when_provided():
    args = fixture()
    hop = hop_for(args)
    raw = canonical_json({'schema': 'guard-owned-runtime-hop-capture/1',
                         **{k: v for k, v in hop.items() if k != 'capture_sha256'}})
    digest = sha256_hex(raw)
    hop['capture_sha256'] = digest
    report = lineage.correlate(**args, hop_captures=[hop], hop_originals={digest: raw})
    assert 'runtime_hop_originals_missing' not in report['gaps']
    assert not report['producer_authenticated']
    with pytest.raises(ValueError, match='RUNTIME_HOP_ORIGINAL_MISMATCH'):
        lineage.correlate(**args, hop_captures=[hop], hop_originals={digest: raw+b' '})


def test_original_status_bytes_keep_their_own_hash_without_canonical_replacement():
    args = fixture()
    raw = json.dumps(args['status'], indent=2).encode()
    args['receipt']['status_sha256'] = sha256_hex(raw)
    report = lineage.correlate(**args, status_raw=raw)
    assert report['status_sha256'] == sha256_hex(raw)
    assert 'runtime_status_original_bytes_missing' not in report['gaps']
    delivery.validate_runtime_path(report, env=args['env'], target_sha256=report['target_sha256'],
        session=args['session'], receipt=args['receipt'], status=args['status'],
        segments=args['transport_policy']['record_transport_segments'])


def test_sender_requires_saved_current_owned_pod_and_explicit_binding_pin():
    from tests.test_kubernetes_record_transport import live
    args = fixture()
    binding = args['target']['kubernetes']['engine']
    pod = {'kind': 'Pod', **live(binding)}
    pod['metadata']['labels']['guard.run'] = args['target']['kubernetes']['run_id']
    sender = {'binding': binding, 'before': pod, 'after': deepcopy(pod),
              'namespace': {'kind': 'Namespace', 'metadata': {'name': binding['namespace'], 'uid': binding['namespace_uid']}}}
    pin = sha256_hex(canonical_json(binding))
    report = lineage.correlate(**args, sender=sender, expected_sender_binding_sha256=pin)
    assert report['sender_binding_sha256'] == pin and not report['sender_authenticated']
    with pytest.raises(ValueError, match='RUNTIME_SENDER_EXPECTED_BINDING_REQUIRED'):
        lineage.correlate(**args, sender=sender)
    sender['after']['status']['containerStatuses'][0]['restartCount'] += 1
    with pytest.raises(ValueError, match='RUNTIME_SENDER_CAPTURE_INVALID'):
        lineage.correlate(**args, sender=sender, expected_sender_binding_sha256=pin)


@pytest.mark.parametrize('damage', [None, 'promotion', 'private-field', 'wrong-file-pin'])
def test_product_receipt_attaches_supplement_without_transport_pass(tmp_path, monkeypatch, damage):
    from guard.models import load_pack, DataOrigin
    from guard.configuration import RECORD_DELIVERY_SESSION_OPTION
    from tests.builders import evidence
    from guard.core.run import _normalize
    from guard.judges.rule_table import RuleTableJudge
    args = fixture()
    report = lineage.correlate(**args, hop_captures=[])
    if damage == 'promotion': report['sender_authenticated'] = True
    if damage == 'private-field': report['hop_captures'] = [{**hop_for(args), 'credential': 'EXAMPLE-PRIVATE'}]
    supplemental = tmp_path/'path.json'
    supplemental.write_bytes(canonical_json(report))
    target_path = tmp_path/'target.json'
    target_path.write_bytes(canonical_json(args['target']))
    cfg = {'target': str(target_path), RECORD_DELIVERY_SESSION_OPTION: args['session'],
           delivery.RUNTIME_PATH_OPTION: str(supplemental), delivery.RUNTIME_PATH_PIN: sha256_hex(supplemental.read_bytes())}
    if damage == 'wrong-file-pin': cfg[delivery.RUNTIME_PATH_PIN] = '0'*64

    class Transport:
        process_observation_origin = 'EXAMPLE'
        def __init__(self, *a, **kw): pass
        def report(self): return {'cleanup_errors': []}
    monkeypatch.setattr(delivery, 'KubernetesHTTP', Transport)
    def read(*a):
        name = a[3]
        value = args['receipt'] if name == 'record-delivery.json' else args['status']
        return value, {'file_sha256': sha256_hex(canonical_json(value))}
    monkeypatch.setattr(delivery, 'read_collection_file', read)
    from pathlib import Path
    check = load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['PLT-09']
    draft = delivery.KubernetesRecordDeliveryExecutor(cfg, expected_target_sha256=report['target_sha256']).run(
        check, args['env'], args['transport_policy'], None, tmp_path/'output')
    assert draft.status == (ExecStatus.COMPLETED if damage is None else ExecStatus.ABORTED)
    stored = json.loads(draft.artifacts[0].path.read_bytes())
    assert (stored['runtime_path'] is None) is (damage is not None)
    assert 'EXAMPLE-PRIVATE' not in json.dumps(stored)
    assert draft.observations['record_transport_sender_verified'].value is False
    assert draft.data_origin == DataOrigin.EXAMPLE
