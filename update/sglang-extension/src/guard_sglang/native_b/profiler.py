"""Reuse the already-pinned SGLang profiler observer, with isolated receipts."""
import re
import types
import uuid
from guard.models import canonical_json,sha256_hex
from . import supply,initialization

SCHEMA='guard-sglang-passive-profiler-session/1'


def sensor_namespace():
    module=types.ModuleType('_guard_sglang_owned_profiler_metadata')
    module.__file__='guard_lifecycle_sensor.py'
    raw=supply._resource('sglang_profiler_sensor.py.txt')
    exec(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module))
    return module


def _assets(version,session):
    initialization.source_profile(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:
        raise ValueError('SGLANG_PROFILER_SESSION_INVALID')
    return {'guard_lifecycle_base.py':supply.lifecycle_base(),
        'guard_lifecycle_sensor.py':supply._resource('sglang_profiler_sensor.py.txt'),
        'guard_sealed_session.py':supply._resource('sglang_sealed_session.py.txt'),
        'sglang_serving_sources.json':initialization._resource('assets/sglang_serving_sources.json'),
        'profiler-settings.json':canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
            'output_dir':'/guard-lifecycle/data/'+session,'control_path':'/guard-lifecycle/data/'+session+'/SEALED'})}


def _receipt(version,session,assets):
    return {'schema':SCHEMA,'profile':'sglang-native-profiler-metadata/1','version':version,'session':session,
        'source_commit_claim':initialization.source_profile(version)['source_commit'],
        'assets':{name:{'bytes':len(raw),'sha256':sha256_hex(raw)} for name,raw in assets.items()},'private_files':{},
        'components':['profiler'],'data_directory':'/guard-lifecycle/data/'+session,'data_directory_mode':'0700',
        'record_file_mode':'0600','runtime_qualified':False,'native_producer_registered':False,
        'gpu_execution':False,'whole_check_complete':False}


def prepare_profiler_session(version):
    session=uuid.uuid4().hex;assets=_assets(version,session)
    return assets,{},_receipt(version,session,assets)


def validate_profiler_receipt(receipt):
    try:
        if type(receipt) is not dict:raise ValueError
        assets=_assets(receipt['version'],receipt['session'])
        if canonical_json(receipt)!=canonical_json(_receipt(receipt['version'],receipt['session'],assets)):raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_PROFILER_SESSION_UNVERIFIED') from None


def write_profiler_bundle(version,directory):
    assets,private,receipt=prepare_profiler_session(version)
    supply.write_assets_bundle(assets,private,directory)
    return receipt


def profiler_bootstrap_contract(receipt):
    from .bootstrap import observer_bootstrap_contract
    validate_profiler_receipt(receipt)
    return observer_bootstrap_contract('profiler')
