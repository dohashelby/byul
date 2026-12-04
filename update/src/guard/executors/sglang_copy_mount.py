"""Collect one declared SGLang admin-file location from an owned engine Pod."""

from pathlib import Path

from guard.models import canonical_json, sha256_hex, utcnow
from guard.runtime.source_assets import read_pinned_source
from . import credential_copy_contract as contract


MOUNT = '/run/sglang-admin'
FILE = MOUNT + '/config.yaml'
LOCATION_ID = sha256_hex(('guard-plt12-file:' + FILE).encode())[:32]
RECIPIENT_ID = sha256_hex(b'guard-plt12-recipient:sglang-engine')[:32]
SOURCE = Path(__file__).absolute().parents[1] / 'runtime/assets/sglang_copy_mount_metadata_v1.py.txt'
SOURCE_SHA256 = 'bd0e85f8cd950417ac9f26ed234edee9d6c2ad61a1c83f40e8cb97f72ebbdd87'
SCHEMA = 'guard-sglang-copy-mount-file/1'
STAGE = 'engine-admin-mounted-file'


def source():
    return read_pinned_source(SOURCE, SOURCE_SHA256, 'SGLANG_COPY_MOUNT_SOURCE_CHANGED', max_bytes=8192)


def declaration(inventory):
    """Select the one declared copy associated with this fixed file and recipient."""
    selected = [row for row in inventory['copies']
                if (row['location_kind'], row['location_id'], row['recipient_id']) == ('FILE', LOCATION_ID, RECIPIENT_ID)]
    if len(selected) != 1:
        raise ValueError('SGLANG_COPY_MOUNT_DECLARATION_REQUIRED')
    source()
    return selected[0]


def _mount(transport):
    pod = transport._verify()['engine']
    spec = pod['spec']
    engine, = [item for item in spec['containers'] if item['name'] == transport.binding['engine']['container']]
    mount, = [item for item in engine['volumeMounts'] if item['mountPath'] == MOUNT]
    volume, = [item for item in spec['volumes'] if item['name'] == mount['name']]
    args = engine['args']
    if (engine['name'] != 'engine' or mount != {'name': 'admin-key', 'mountPath': MOUNT, 'readOnly': True}
            or volume != {'name': 'admin-key', 'secret': {'secretName': 'serving-sglang-admin', 'defaultMode': 0o440}}
            or any(item['mountPath'].startswith(MOUNT + '/') for item in engine['volumeMounts'])
            or type(args) is not list or args.count('--config') != 1 or args[args.index('--config') + 1:][:1] != [FILE]):
        raise ValueError('SGLANG_COPY_MOUNT_BINDING_INVALID')
    return sha256_hex(canonical_json({'mount': mount, 'volume': volume}))


def collect(transport, env, values, inventory):
    """Read file metadata, and emit a packet consumable by the existing PLT-12 projection."""
    if (env.engine.name != 'sglang' or env.engine.version not in {'0.5.22', '0.5.23'}
            or values['copy_target_sha256'] != transport.target_sha256
            or values['copy_record_source_sha256'] != SOURCE_SHA256):
        raise ValueError('SGLANG_COPY_MOUNT_TARGET_INVALID')
    copy = declaration(inventory)
    engine = transport.binding['engine']
    before = _mount(transport)
    packet = transport._call([f"--namespace={engine['namespace']}", 'exec', engine['pod'],
        f"--container={engine['container']}", '--', 'python3', '-I', '-S', '-B', '-c', source()], cap=1024, budget=5)
    if (before != _mount(transport) or type(packet) is not dict
            or packet.keys() != {'schema', 'state', 'mode', 'metadata_sha256'} or packet['schema'] != SCHEMA
            or packet['state'] != 'present' or type(packet['mode']) is not int or packet['mode'] != 0o440
            or not contract.fingerprint(packet['metadata_sha256'])):
        raise ValueError('SGLANG_COPY_MOUNT_METADATA_UNAVAILABLE')
    now = utcnow()
    start, end = contract.normalize_policy(values)
    if not start <= now <= end:
        raise ValueError('SGLANG_COPY_MOUNT_WINDOW_UNVERIFIED')
    when = now.isoformat()
    generation = sha256_hex(canonical_json([engine['pod_uid'], engine['container_id'], packet['metadata_sha256']]))[:32]
    event = {'event_id': sha256_hex(canonical_json([values['copy_record_session'], generation, copy['copy_id'], when]))[:32],
             'seq': 0, 'type': 'COPY_INVENTORY_CLAIM', 'copy_id': copy['copy_id'], 'copy_generation': copy['generation'],
             'location_id': copy['location_id'], 'recipient_id': copy['recipient_id'], 'actor_id': SOURCE_SHA256[:32], 'at': when,
             'method': None, 'outcome': 'present', 'restriction_claims': [], 'request_id_sha256': None, 'enforcer_id': None}
    result = {'schema': contract.RECORD_SCHEMA, 'environment_ref': env.ref().model_dump(mode='json'),
              'target_sha256': transport.target_sha256, 'session': values['copy_record_session'], 'source_sha256': SOURCE_SHA256,
              'inventory_sha256': values['copy_inventory_sha256'], 'policy_sha256': values['copy_policy_sha256'],
              'producer_id': SOURCE_SHA256[:32], 'snapshot_generation': generation, 'recorded_at': when,
              'declared_complete': False, 'events': [event]}
    report = {'stage': STAGE, 'collected': True, 'collected_at': when, 'owner_binding_verified': True,
              'mount_reference_sha256': before, 'metadata_sha256': packet['metadata_sha256'],
              'source_sha256': SOURCE_SHA256, 'projected_record_sha256': sha256_hex(canonical_json(result)),
              'file_contents_read': False, 'copy_generation_from_policy': True}
    return {'stage': STAGE, 'collected': True, 'packet': result}, report
