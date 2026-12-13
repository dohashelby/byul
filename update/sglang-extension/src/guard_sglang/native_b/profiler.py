"""Reuse the already-pinned SGLang profiler observer, with isolated receipts."""
import re
import types
import uuid
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from . import supply,initialization

SCHEMA='guard-sglang-passive-profiler-session/1'
SESSION_SCHEMA='guard-sglang-passive-profiler-session/2'
SESSION_SENSOR_SHA256='ff9388f4512175f4ea51e99605f720015436e19bfb0728f83940345e1556cdd9'


def session_sensor_source():
    raw=files(__package__).joinpath('assets','sglang_profiler_session_overlay_v1.py.txt').read_bytes()
    if sha256_hex(raw)!=SESSION_SENSOR_SHA256:raise ValueError('SGLANG_PROFILER_SESSION_SENSOR_CHANGED')
    return raw


def active_sensor_asset(receipt):
    return 'guard_profiler_session_sensor.py' if receipt.get('schema')==SESSION_SCHEMA else 'guard_lifecycle_sensor.py'


def sensor_namespace(receipt=None):
    module=types.ModuleType('_guard_sglang_owned_profiler_metadata')
    if receipt is not None:validate_profiler_receipt(receipt)
    enabled=receipt is not None and receipt['schema']==SESSION_SCHEMA
    module.__file__='guard_profiler_session_sensor.py' if enabled else 'guard_lifecycle_sensor.py'
    raw=session_sensor_source() if enabled else supply._resource('sglang_profiler_sensor.py.txt')
    exec(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module))
    if enabled:module.LEGACY_SOURCE=supply._resource('sglang_profiler_sensor.py.txt')
    return module


def _assets(version,session,session_identity=False):
    initialization.source_profile(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:
        raise ValueError('SGLANG_PROFILER_SESSION_INVALID')
    assets={'guard_lifecycle_base.py':supply.lifecycle_base(),
        'guard_lifecycle_sensor.py':supply._resource('sglang_profiler_sensor.py.txt'),
        'guard_sealed_session.py':supply._resource('sglang_sealed_session.py.txt'),
        'sglang_serving_sources.json':initialization._resource('assets/sglang_serving_sources.json'),
        'profiler-settings.json':canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
            'output_dir':'/guard-lifecycle/data/'+session,'control_path':'/guard-lifecycle/data/'+session+'/SEALED'})}
    if session_identity:assets['guard_profiler_session_sensor.py']=session_sensor_source()
    return assets


def _receipt(version,session,assets,session_identity=False):
    receipt={'schema':SESSION_SCHEMA if session_identity else SCHEMA,
        'profile':'sglang-native-profiler-session-metadata/1' if session_identity else 'sglang-native-profiler-metadata/1','version':version,'session':session,
        'source_commit_claim':initialization.source_profile(version)['source_commit'],
        'assets':{name:{'bytes':len(raw),'sha256':sha256_hex(raw)} for name,raw in assets.items()},'private_files':{},
        'components':['profiler'],'data_directory':'/guard-lifecycle/data/'+session,'data_directory_mode':'0700',
        'record_file_mode':'0600','runtime_qualified':False,'native_producer_registered':False,
        'gpu_execution':False,'whole_check_complete':False}
    if session_identity:receipt['session_identity_requested']=True
    return receipt


def prepare_profiler_session(version,*,session_identity=False):
    if type(session_identity) is not bool:raise ValueError('SGLANG_PROFILER_SESSION_MODE_INVALID')
    session=uuid.uuid4().hex;assets=_assets(version,session,session_identity)
    return assets,{},_receipt(version,session,assets,session_identity)


def validate_profiler_receipt(receipt):
    try:
        if type(receipt) is not dict:raise ValueError
        enabled=receipt.get('schema')==SESSION_SCHEMA
        assets=_assets(receipt['version'],receipt['session'],enabled)
        if canonical_json(receipt)!=canonical_json(_receipt(receipt['version'],receipt['session'],assets,enabled)):raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_PROFILER_SESSION_UNVERIFIED') from None


def write_profiler_bundle(version,directory,*,session_identity=False):
    assets,private,receipt=prepare_profiler_session(version,session_identity=session_identity)
    supply.write_assets_bundle(assets,private,directory)
    return receipt


def profiler_bootstrap_contract(receipt):
    from .bootstrap import observer_bootstrap_contract
    validate_profiler_receipt(receipt)
    return observer_bootstrap_contract('profiler_session' if receipt['schema']==SESSION_SCHEMA else 'profiler')


def profiler_session_bootstrap_inputs(receipt):
    """Bind the opt-in named-session bootstrap to its existing consumers.

    The legacy observer is installed by the same session overlay, so this is
    one pre-engine combined/session install rather than a second observer.
    Named profile IDs and the strict session consumer are exposed for main's
    field runner; nothing here executes a control endpoint or imports an engine.
    """
    from .profiler_control import normal_profiler_control_contract
    validate_profiler_receipt(receipt)
    if receipt['schema']!=SESSION_SCHEMA:
        raise ValueError('SGLANG_PROFILER_SESSION_NOT_SELECTED')
    recipe=profiler_bootstrap_contract(receipt)
    control=normal_profiler_control_contract(receipt)
    requests={slot:control['request'](slot) for slot in ('start','next-start')}
    return {'schema':'guard-sglang-profiler-combined-session-bootstrap-inputs/1',
        'version':receipt['version'],'session':receipt['session'],
        'bootstrap':recipe,'control_recipe_sha256':sha256_hex(canonical_json({
            'session':receipt['session'],'preflight_source_sha256':control['preflight_source_sha256'],
            'normal_order':control['normal_order']})),
        'install_order':['legacy_profiler_observer','session_identity_overlay'],
        'named_profiles':{slot:{'profile_id_sha256':sha256_hex(request['body']['profile_id'].encode()),
            'output_dir_sha256':sha256_hex(request['body']['output_dir'].encode()),
            'request_sha256':sha256_hex(canonical_json({'method':request['method'],'path':request['path'],
                'body':request['body']}))} for slot,request in requests.items()},
        'consumer':'profiler_session_evidence_inputs',
        'normal_control_order':list(control['normal_order']),
        'actual_backend_collection_ended_verified':False,
        'actual_trace_finalization_verified':False,'gpu_resource_release_verified':False,
        'runtime_qualified':False,'whole_scope_complete':False}
