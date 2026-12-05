"""Source-pinned passive startup sessions, independent of the Guard core.

This receipt covers stages only. It does not create a LIF-07 request identity
slot or an actuator, and cannot stand in for an earlier combined receipt.
"""
from copy import deepcopy
from importlib.resources import files
import json
import re
import uuid
import os

from guard.models import canonical_json, sha256_hex

from . import supply

PROFILE = 'sglang-native-initialization-candidate/1'
CAUSE_SCHEMA='guard-sglang-passive-startup-session/2'
CAUSE_SENSOR_SHA256='60fc006fa2bf15305b9d01eb5af1fb14256c7c929e2e97bb6b0d3709b82c81d7'
PINS = {
    'initialization_sensor.py':'fbca8fbca408f89b7e7c7958c9b30b7b4212fa4a53785d6da1e459232daed982',
    'assets/sglang_serving_sources.json':'b17f411ce4a822c3610f9074b5394685cc36aaa03da7e7497f694e5e9a462465',
    'assets/startup_bootstrap.py.txt':'a0f70fd464e7d7722a9a72eb654d4d9e8174eb4a56a7c6c1f612a689d64fd37e',
}


def _resource(name):
    raw=files(__package__).joinpath(*name.split('/')).read_bytes()
    if sha256_hex(raw)!=PINS[name]:raise ValueError('SGLANG_INITIALIZATION_ASSET_CHANGED')
    return raw


def source_profile(version):
    if type(version) is not str:raise ValueError('SGLANG_INITIALIZATION_VERSION_UNSUPPORTED')
    catalog=json.loads(_resource('assets/sglang_serving_sources.json'))
    if catalog.get('schema')!='guard-sglang-serving-source-candidates/1':
        raise ValueError('SGLANG_INITIALIZATION_CATALOG_INVALID')
    selected=[row for row in catalog['releases'] if row['version']==version]
    if len(selected)!=1:raise ValueError('SGLANG_INITIALIZATION_VERSION_UNSUPPORTED')
    return deepcopy(selected[0])


def cause_source_profile(version):
    from .startup_cause_sensor import UTILITY_BYTES,UTILITY_SHA256
    profile=source_profile(version)
    profile['sources']['sglang/utils.py']={'size':UTILITY_BYTES,'sha256':UTILITY_SHA256}
    profile['groups']['initialization'].append('sglang/utils.py')
    return profile


def cause_sensor_source():
    raw=files(__package__).joinpath('startup_cause_sensor.py').read_bytes()
    if sha256_hex(raw)!=CAUSE_SENSOR_SHA256:raise ValueError('SGLANG_STARTUP_CAUSE_SENSOR_CHANGED')
    return raw


def active_sensor_asset(receipt):
    return 'guard_initialization_cause_sensor.py' if receipt.get('schema')==CAUSE_SCHEMA else 'guard_initialization_sensor.py'


def _assets(version,session):
    source_profile(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:
        raise ValueError('SGLANG_INITIALIZATION_SESSION_INVALID')
    directory='/guard-lifecycle/data/'+session
    return {
        'guard_lifecycle_base.py':supply.lifecycle_base(),
        'guard_request_identity_sensor.py':supply._resource('sglang_request_identity_sensor.py.txt'),
        'guard_sealed_session.py':supply._resource('sglang_sealed_session.py.txt'),
        'guard_initialization_sensor.py':_resource('initialization_sensor.py'),
        'guard_startup_bootstrap.py':_resource('assets/startup_bootstrap.py.txt'),
        'sglang_serving_sources.json':_resource('assets/sglang_serving_sources.json'),
        'initialization-settings.json':canonical_json({'schema':'guard-native-lifecycle-settings/1',
            'session':session,'output_dir':directory,'control_path':directory+'/SEALED'}),
    }


def _receipt(version,session,assets):
    return {'schema':'guard-sglang-passive-startup-session/1','version':version,'profile':PROFILE,
        'session':session,'source_commit_claim':source_profile(version)['source_commit'],
        'assets':{name:{'bytes':len(raw),'sha256':sha256_hex(raw)} for name,raw in assets.items()},
        'private_files':{},'data_directory':'/guard-lifecycle/data/'+session,'data_directory_mode':'0700',
        'components':['stages'],'admission_observer_included':False,'delay_actuator_included':False,
        'native_producer_registered':False,'runtime_qualified':False,'gpu_execution':False,'whole_check_complete':False,
        'required_before_execution':['exact installed source/helper/assets and current physical process verification',
            'pre-engine installation with normal read-only observer and owned private sink',
            'independent readiness/request/worker/device and policy scope where required',
            'sealed original files and final target/transport/cleanup verification']}


def prepare_initialization_session(version,*,cause_identity=False):
    if type(cause_identity) is not bool:raise ValueError('SGLANG_INITIALIZATION_MODE_INVALID')
    session=uuid.uuid4().hex;assets=_assets(version,session)
    if cause_identity:
        private={'startup-cause-key.json':canonical_json({'schema':'guard-sglang-startup-cause-key/1','key_hex':os.urandom(32).hex()})}
        pins={name:{'bytes':len(raw),'sha256':sha256_hex(raw)} for name,raw in private.items()}
        assets=_cause_assets(version,session,pins)
        receipt=_cause_receipt(version,session,assets,pins)
        return assets,private,receipt
    return assets,{},_receipt(version,session,assets)


def _cause_assets(version,session,private_pins):
    from .bootstrap import observer_bootstrap_contract
    assets=_assets(version,session)
    assets['guard_initialization_cause_sensor.py']=cause_sensor_source()
    bootstrap=observer_bootstrap_contract('startup_cause',expected_key_sha256=private_pins['startup-cause-key.json']['sha256'])
    assets['guard_startup_cause_bootstrap.py']=bootstrap['source'].encode()
    return assets


def _cause_receipt(version,session,assets,private_pins):
    receipt=_receipt(version,session,assets)
    receipt.update(schema=CAUSE_SCHEMA,profile='sglang-native-startup-cause-candidate/1',
        private_files=deepcopy(private_pins),cause_identity_requested=True,
        original_error_message_retained=False,actual_process_exit_or_log_provenance_verified=False)
    return receipt


def validate_initialization_receipt(receipt):
    try:
        if type(receipt) is not dict:raise ValueError
        assets=_assets(receipt['version'],receipt['session'])
        if receipt.get('schema')==CAUSE_SCHEMA:
            private=receipt['private_files']
            size=len(canonical_json({'schema':'guard-sglang-startup-cause-key/1','key_hex':'0'*64}))
            if (type(private) is not dict or set(private)!={'startup-cause-key.json'}
                    or type(private['startup-cause-key.json']) is not dict or set(private['startup-cause-key.json'])!={'bytes','sha256'}
                    or type(private['startup-cause-key.json']['bytes']) is not int or private['startup-cause-key.json']['bytes']!=size
                    or type(private['startup-cause-key.json']['sha256']) is not str
                    or re.fullmatch('[0-9a-f]{64}',private['startup-cause-key.json']['sha256']) is None):raise ValueError
            assets=_cause_assets(receipt['version'],receipt['session'],private)
            expected=_cause_receipt(receipt['version'],receipt['session'],assets,private)
        else:expected=_receipt(receipt['version'],receipt['session'],assets)
        if canonical_json(receipt)!=canonical_json(expected):
            raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):
        raise ValueError('SGLANG_INITIALIZATION_SESSION_UNVERIFIED') from None


def write_initialization_bundle(version,directory,*,cause_identity=False):
    assets,private,receipt=prepare_initialization_session(version,cause_identity=cause_identity)
    supply.write_assets_bundle(assets,private,directory)
    return receipt


def startup_cause_bootstrap_contract(receipt):
    from .bootstrap import observer_bootstrap_contract
    validate_initialization_receipt(receipt)
    if receipt['schema']!=CAUSE_SCHEMA:raise ValueError('SGLANG_STARTUP_CAUSE_NOT_SELECTED')
    return observer_bootstrap_contract('startup_cause',expected_key_sha256=receipt['private_files']['startup-cause-key.json']['sha256'])
