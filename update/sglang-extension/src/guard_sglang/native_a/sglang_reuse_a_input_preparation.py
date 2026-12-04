"""Private SGLang input source recipe and protected session metadata."""
from pathlib import Path
import re
import secrets
import uuid

from guard.models import canonical_json, sha256_hex
from . import sglang_reuse_a_input_path_sensor as sensor
from .sglang_reuse_a_input_sources import release


def input_source_bundle():
    """Return bytes, without writing/installing or loading an engine library."""
    import guard.adapters
    from guard.adapters.vllm_file_read_sensor import dependency
    from ..native_b.supply import _resource
    root = Path(__file__).parent
    helper = dependency(root / 'sglang_reuse_a_identity_sensor.py', sensor.HELPER_SHA256)
    assets = {
        'owned_a/__init__.py': dependency(root / '__init__.py', None),
        'owned_a/sglang_reuse_a_identity_sensor.py': helper,
        'owned_a/sglang_reuse_a_input_path_sensor.py': dependency(root / 'sglang_reuse_a_input_path_sensor.py', None),
        'sglang_input_path_sources.json': dependency(root / 'assets' / 'sglang_reuse_a_input_sources.json', sensor.CATALOG_SHA256),
        'guard_lifecycle_base.py': dependency(Path(guard.adapters.__file__).parent / 'vllm_lifecycle_sensor.py', sensor.BASE_SHA256),
        'guard_sealed_session.py': _resource('sglang_sealed_session.py.txt'),
    }
    if sha256_hex(assets['guard_sealed_session.py']) != sensor.SEALED_HELPER_SHA256:
        raise ValueError('SGLANG_INPUT_SEAL_SOURCE_CHANGED')
    return assets


def _assets(version, slot, session):
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_INPUT_PATH_SESSION_INVALID')
    release(version)
    settings, _ = sensor.session_paths(slot)
    assets = input_source_bundle()
    directory = '/guard-lifecycle/data/' + session
    assets[Path(settings).name] = canonical_json({'schema': 'guard-native-lifecycle-settings/1',
        'session': session, 'output_dir': directory, 'control_path': directory + '/SEALED'})
    return assets


def _receipt(version, slot, session, assets, private, selection_scope=None):
    selected = None
    if selection_scope is not None:
        from .sglang_reuse_a_exact_asgi import ExactInvocationRegistry
        registry = ExactInvocationRegistry(selection_scope, fingerprint=lambda *args: None,
                                           context_provider=lambda: None)
        filename = sensor.session_paths(slot)[1]
        if (registry.scope['version'] != version
                or registry.scope['identity_session_sha256'] != private[filename]['sha256']):
            raise ValueError('SGLANG_INPUT_EXACT_SCOPE_UNMATCHED')
        selected = registry.scope
    result = {'schema': 'guard-sglang-owned-a-input-session/1', 'version': version, 'slot': slot,
        'profile': sensor.PROFILE, 'session': session, 'source_commit_claim': release(version)['source_commit'],
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
        'private_files': private, 'private_file_mode': '0600', 'data_directory_mode': '0700',
        'data_directory': '/guard-lifecycle/data/' + session, 'request_id_prefix': 'byul-' + slot + '-',
        'bootstrap_integrated': False, 'native_producer_registered': False, 'runtime_qualified': False,
        'gpu_execution': False, 'whole_check_complete': False}
    if selected is not None:
        result['exact_selection_scope'] = selected
    return result


def candidate_session(version, *, slot):
    session = uuid.uuid4().hex
    assets = _assets(version, slot, session)
    raw = canonical_json({'schema': 'guard-lifecycle-request-key/1', 'session': session,
                          'key_hex': secrets.token_hex(32)})
    filename = sensor.session_paths(slot)[1]
    private = {filename: {'bytes': len(raw), 'sha256': sha256_hex(raw)}}
    return assets, {filename: raw}, _receipt(version, slot, session, assets, private)


def validate_session(receipt):
    try:
        if type(receipt) is not dict:
            raise ValueError
        assets = _assets(receipt['version'], receipt['slot'], receipt['session'])
        filename = sensor.session_paths(receipt['slot'])[1]
        private = receipt['private_files']
        if (type(private) is not dict or set(private) != {filename}
                or type(private[filename]) is not dict or set(private[filename]) != {'bytes', 'sha256'}
                or type(private[filename]['bytes']) is not int or not 0 < private[filename]['bytes'] <= 256
                or type(private[filename]['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}', private[filename]['sha256']) is None
                or receipt != _receipt(receipt['version'], receipt['slot'], receipt['session'], assets, private,
                                       receipt.get('exact_selection_scope'))):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_INPUT_PATH_SESSION_UNVERIFIED') from None


def bind_exact_selection(receipt, scope):
    assets = validate_session(receipt)
    return _receipt(receipt['version'], receipt['slot'], receipt['session'], assets,
                    receipt['private_files'], scope)


def native_membership_bootstrap(receipt):
    """Return a private-target recipe, not a live issuer or worker proof."""
    validate_session(receipt)
    scope = receipt.get('exact_selection_scope')
    if scope is None or receipt['slot'] not in {'req08','sup08'}:
        raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_SELECTION_REQUIRED')
    filename = sensor.session_paths(receipt['slot'])[1]
    return {'schema':'guard-sglang-input-native-membership-bootstrap/1',
        'session':receipt['session'],'scope':scope,'scope_sha256':sha256_hex(canonical_json(scope)),
        'module':'owned_a.sglang_reuse_a_input_path_sensor','class':'SglangReuseANativeMembership',
        'source_sha256':receipt['assets']['owned_a/sglang_reuse_a_input_path_sensor.py']['sha256'],
        'directory':'/guard-lifecycle/owned_a_membership/'+receipt['session'],
        'directory_mode':'0700','record_mode':'0600','filename':sensor.SglangReuseANativeMembership.filename,
        'private_key_file':filename,'private_key_sha256':receipt['private_files'][filename]['sha256'],
        'configure_keyword':'native_membership',
        'write_hook':'TokenizerManager._send_one_request CALL, after exact ASGI selection, before original dispatch',
        'read_hooks':['Scheduler.handle_generate_request','Req.__init__','TpModelWorker.forward_batch_generation',
                      'ModelRunner.forward','EagerRunner.load_batch','existing graph argument boundaries'],
        'capture_api':'native_membership.capture(actual immutable-base _context()) after source/key checks',
        'separate_from_pid_recording_directory':True,'waiting_or_request_id_change':False,
        'actual_shared_mount_verified':False,'actual_before_dispatch_issuer_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False}
