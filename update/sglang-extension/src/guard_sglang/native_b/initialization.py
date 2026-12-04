"""Source-pinned passive startup sessions, independent of the Guard core.

This receipt covers stages only. It does not create a LIF-07 request identity
slot or an actuator, and cannot stand in for an earlier combined receipt.
"""
from copy import deepcopy
from importlib.resources import files
import json
import re
import uuid

from guard.models import canonical_json, sha256_hex

from . import supply

PROFILE = 'sglang-native-initialization-candidate/1'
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


def prepare_initialization_session(version):
    session=uuid.uuid4().hex;assets=_assets(version,session)
    return assets,{},_receipt(version,session,assets)


def validate_initialization_receipt(receipt):
    try:
        if type(receipt) is not dict:raise ValueError
        assets=_assets(receipt['version'],receipt['session'])
        if canonical_json(receipt)!=canonical_json(_receipt(receipt['version'],receipt['session'],assets)):
            raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):
        raise ValueError('SGLANG_INITIALIZATION_SESSION_UNVERIFIED') from None


def write_initialization_bundle(version,directory):
    assets,private,receipt=prepare_initialization_session(version)
    supply.write_assets_bundle(assets,private,directory)
    return receipt
