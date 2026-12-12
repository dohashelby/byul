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
    # The real target has no Guard installation. Include the already reviewed
    # private stdlib exact-context/cohort dependencies, never assume host imports.
    from .sglang_reuse_a_source_bundle import identity_source_bundle
    identity=identity_source_bundle(include_sealed=True)['assets']
    for name,raw in identity.items():
        if name in assets and assets[name]!=raw:raise ValueError('SGLANG_INPUT_SOURCE_COLLISION')
        assets[name]=raw
    return assets


def _assets(version, slot, session):
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_INPUT_PATH_SESSION_INVALID')
    release(version)
    settings, _ = sensor.session_paths(slot)
    assets = input_source_bundle()
    if slot=='sup08':
        from guard.adapters.vllm_file_read_sensor import dependency
        assets['owned_a/sglang_reuse_a_code_schema.py']=dependency(Path(__file__).parent/'sglang_reuse_a_code_schema.py',None)
        from .sglang_reuse_a_code_feature import CATALOG_SHA256
        for name in ('sglang_reuse_a_code_feature.py','sglang_reuse_a_recording_context.py'):
            assets['owned_a/'+name]=dependency(Path(__file__).parent/name,None)
        assets['owned_a/assets/sglang_reuse_a_code_feature_sources.json']=dependency(
            Path(__file__).parent/'assets/sglang_reuse_a_code_feature_sources.json',CATALOG_SHA256)
    directory = '/guard-lifecycle/data/' + session
    assets[Path(settings).name] = canonical_json({'schema': 'guard-native-lifecycle-settings/1',
        'session': session, 'output_dir': directory, 'control_path': directory + '/SEALED'})
    return assets


def _receipt(version, slot, session, assets, private, selection_scope=None, cohort_scopes=None):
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
    if cohort_scopes is not None:
        from .sglang_reuse_a_case_cohort import _cases
        if selected is not None:raise ValueError('SGLANG_INPUT_SELECTION_MODE_AMBIGUOUS')
        normalized=_cases(cohort_scopes)
        filename=sensor.session_paths(slot)[1]
        if any(scope['version']!=version or scope['identity_session_sha256']!=private[filename]['sha256']
               for scope in normalized.values()):raise ValueError('SGLANG_INPUT_EXACT_SCOPE_UNMATCHED')
        result['cohort_selection_scopes']=normalized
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
                                       receipt.get('exact_selection_scope'),receipt.get('cohort_selection_scopes'))):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_INPUT_PATH_SESSION_UNVERIFIED') from None


def bind_exact_selection(receipt, scope):
    assets = validate_session(receipt)
    return _receipt(receipt['version'], receipt['slot'], receipt['session'], assets,
                    receipt['private_files'], scope)


def bind_cohort_selection(receipt,scopes):
    assets=validate_session(receipt)
    return _receipt(receipt['version'],receipt['slot'],receipt['session'],assets,receipt['private_files'],
                    cohort_scopes=scopes)


def prepare_reused_cohort(receipt,check,values,base_scope):
    """Derive only the actual policy's finite before/after observation slots.

    The strict challenge is rejected before engine dispatch and has no native
    observation permit. Base source/context/refs are supplied by Main's actual
    target bootstrap; this function neither infers nor qualifies those facts.
    """
    from .sglang_reuse_a_input_consumer import validate_policy
    from .sglang_reuse_a_exact_asgi import ExactInvocationRegistry
    validate_session(receipt)
    fields=validate_policy(check,values)
    if (check.id!='REQ-08' or receipt['slot']!='req08' or values['reused_token_allowed'] is not False):
        raise ValueError('SGLANG_INPUT_REUSED_COHORT_POLICY_UNSUPPORTED')
    selected=ExactInvocationRegistry(base_scope,fingerprint=lambda *a:None,context_provider=lambda:None).scope
    scopes={}
    for i in range(len(fields)):
        for phase in ('before','after'):
            case=str(i)+'-'+phase
            scope={**selected,'attempt_id':selected['attempt_id']+'/'+case}
            scopes[case]=scope
    return bind_cohort_selection(receipt,scopes)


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


def cohort_bootstrap(receipt):
    validate_session(receipt)
    scopes=receipt.get('cohort_selection_scopes')
    if scopes is None or receipt['slot'] not in {'req08','sup08'}:
        raise ValueError('SGLANG_INPUT_CASE_COHORT_REQUIRED')
    filename=sensor.session_paths(receipt['slot'])[1]
    return {'schema':'guard-sglang-input-case-cohort-bootstrap/1','session':receipt['session'],
        'scopes':scopes,'case_order':list(scopes),'cohort_sha256':sha256_hex(canonical_json(scopes)),
        'registry_module':'owned_a.sglang_reuse_a_case_cohort','registry_class':'CaseInvocationRegistry',
        'membership_module':'owned_a.sglang_reuse_a_input_path_sensor',
        'membership_class':'SglangReuseANativeMembershipCohort',
        'case_permit_directory':'/guard-lifecycle/owned_a_case_permits/'+receipt['session'],
        'membership_directory':'/guard-lifecycle/owned_a_membership',
        'membership_case_directories':{name:'/guard-lifecycle/owned_a_membership/'+
            sha256_hex(canonical_json(scope))+'/'+receipt['session'] for name,scope in scopes.items()},
        'directory_mode':'0700','file_mode':'0600','private_key_file':filename,
        'private_key_sha256':receipt['private_files'][filename]['sha256'],
        'signed_permit_required':True,'one_source_current_header_per_case':True,
        'registered_before_relay_required':True,'engine_or_guard_imported':False,
        'bootstrap_integrated':False,'producer_authenticated':False,'whole_scope_complete':False}
