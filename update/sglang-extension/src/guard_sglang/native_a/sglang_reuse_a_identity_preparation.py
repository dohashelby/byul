"""SGLang-only source/session preparation; private key bytes stay separate.

No common configuration, provider, deployment, receipt or manifest is changed.
Public bundle metadata never contains private key bytes or a live permit.
"""
import json
from pathlib import Path
import re
import secrets
import uuid
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_file_read_sensor import dependency
from . import sglang_reuse_a_identity_sensor as sensor
from .sglang_reuse_a_source_bundle import identity_source_bundle


def source_profile(version):
    if type(version) is not str or version not in {'0.5.22','0.5.23'}:
        raise ValueError('SGLANG_A_IDENTITY_VERSION_UNSUPPORTED')
    path=Path(__file__).parent/'assets'/'sglang_reuse_a_serving_sources.json'
    data=json.loads(dependency(path,sensor.CATALOG_SHA256))
    if data.get('schema')!='guard-sglang-serving-source-candidates/1':
        raise ValueError('SGLANG_A_IDENTITY_SOURCE_CATALOG_INVALID')
    selected=[row for row in data['releases'] if row['version']==version]
    if len(selected)!=1 or selected[0].get('source_status')!='TAG_SOURCE_CANDIDATE':
        raise ValueError('SGLANG_A_IDENTITY_SOURCE_CATALOG_INVALID')
    return selected[0]


def _assets(version,session,slot,flow,scheduler):
    release=source_profile(version)
    if (type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or type(slot) is not str or slot not in {'lif10','lif12','req12'} or type(flow) is not bool
            or type(scheduler) is not bool or scheduler and not flow):
        raise ValueError('SGLANG_A_IDENTITY_SESSION_SCOPE_INVALID')
    assets=dict(identity_source_bundle(include_sealed=True)['assets'])
    # Shared immutable B identity helper remains at its existing root path.
    # This private session binds the actual owned_a source path directly.
    settings_name=Path(sensor.session_paths(slot)[0]).name
    directory='/guard-lifecycle/data/'+session
    assets[settings_name]=canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
        'output_dir':directory,'control_path':directory+'/SEALED'})
    if scheduler:
        from .sglang_reuse_a_factory import source_release
        if source_release(version)['source_commit']!=release['source_commit']:
            raise ValueError('SGLANG_A_IDENTITY_SOURCE_CONFLICT')
    return assets,release


def _receipt(version,session,slot,flow,scheduler,assets,release,key_metadata,selection=None,send_wait=False,options=False):
    if type(options) is not bool or options and selection is None:
        raise ValueError('SGLANG_A_OPTIONS_SELECTION_UNPROVIDED')
    if type(send_wait) is not bool or send_wait and selection is None:
        raise ValueError('SGLANG_A_SEND_SELECTION_UNPROVIDED')
    if selection is not None:
        from .sglang_reuse_a_exact_asgi import ExactInvocationRegistry
        selected=ExactInvocationRegistry(selection,fingerprint=lambda *args:None,context_provider=lambda:None)
        if selected.scope['version']!=version or selected.scope['identity_session_sha256']!=key_metadata['sha256']:
            raise ValueError('SGLANG_A_EXACT_SELECTION_SESSION_UNMATCHED')
        selection=selected.scope
    return {'schema':'guard-sglang-owned-a-identity-session/1','version':version,'slot':slot,'session':session,
        'profile':sensor.SCHEDULER_PROFILE if scheduler else sensor.FLOW_PROFILE if flow else sensor.PROFILE,
        'source_commit_claim':release['source_commit'],
        'assets':{name:{'bytes':len(raw),'sha256':sha256_hex(raw)} for name,raw in assets.items()},
        'private_files':{sensor.session_paths(slot)[1]:key_metadata},'private_file_mode':'0600',
        'data_directory':'/guard-lifecycle/data/'+session,'data_directory_mode':'0700',
        'native_flow_enabled':flow,'native_scheduler_flow_enabled':scheduler,
        'exact_selection_scope':selection,'asgi_send_wait_enabled':send_wait,'request_options_enabled':options,
        'bootstrap_integrated':False,'native_producer_registered':False,'runtime_qualified':False,
        'gpu_execution':False,'whole_check_complete':False}


def candidate_session(version,*,slot='lif10',include_flow=True,include_scheduler=True):
    session=uuid.uuid4().hex;assets,release=_assets(version,session,slot,include_flow,include_scheduler)
    private=canonical_json({'schema':'guard-lifecycle-request-key/1','session':session,'key_hex':secrets.token_hex(32)})
    metadata={'bytes':len(private),'sha256':sha256_hex(private)}
    return assets,{sensor.session_paths(slot)[1]:private},_receipt(version,session,slot,
        include_flow,include_scheduler,assets,release,metadata)


def validate_session(receipt):
    if type(receipt) is dict and receipt.get('schema')=='guard-sglang-owned-a-identity-session/2':
        from .sglang_reuse_a_identity_cohort import validate_identity_cohort
        return validate_identity_cohort(receipt)
    try:
        if type(receipt) is not dict:raise ValueError
        assets,release=_assets(receipt['version'],receipt['session'],receipt['slot'],
            receipt['native_flow_enabled'],receipt['native_scheduler_flow_enabled'])
        key=receipt['private_files'][sensor.session_paths(receipt['slot'])[1]]
        if (type(key) is not dict or set(key)!={'bytes','sha256'} or type(key['bytes']) is not int
                or not 0<key['bytes']<=256 or type(key['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}',key['sha256']) is None
                or receipt!=_receipt(receipt['version'],receipt['session'],receipt['slot'],
                    receipt['native_flow_enabled'],receipt['native_scheduler_flow_enabled'],assets,release,key,
                    receipt['exact_selection_scope'],receipt['asgi_send_wait_enabled'],receipt['request_options_enabled'])):
            raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):
        raise ValueError('SGLANG_A_IDENTITY_SESSION_UNVERIFIED') from None


def bind_exact_selection(receipt,scope,*,observe_send_wait=False):
    if type(receipt) is not dict or receipt.get('schema')!='guard-sglang-owned-a-identity-session/1':
        raise ValueError('SGLANG_IDENTITY_EXACT_SELECTION_MODE_REQUIRED')
    assets=validate_session(receipt)
    return _receipt(receipt['version'],receipt['session'],receipt['slot'],receipt['native_flow_enabled'],
        receipt['native_scheduler_flow_enabled'],assets,source_profile(receipt['version']),
        receipt['private_files'][sensor.session_paths(receipt['slot'])[1]],scope,observe_send_wait,receipt['request_options_enabled'])


def bind_request_options(receipt,*,enabled=True):
    if type(receipt) is not dict or receipt.get('schema')!='guard-sglang-owned-a-identity-session/1':
        raise ValueError('SGLANG_IDENTITY_OPTIONS_MODE_UNSUPPORTED')
    assets=validate_session(receipt)
    return _receipt(receipt['version'],receipt['session'],receipt['slot'],receipt['native_flow_enabled'],
        receipt['native_scheduler_flow_enabled'],assets,source_profile(receipt['version']),
        receipt['private_files'][sensor.session_paths(receipt['slot'])[1]],receipt['exact_selection_scope'],
        receipt['asgi_send_wait_enabled'],enabled)
