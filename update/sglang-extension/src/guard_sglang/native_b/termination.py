"""Separate late-open passive termination source candidate, never an actuator."""
from copy import deepcopy
from importlib.resources import files
import json
import re
import uuid
from guard.models import canonical_json,sha256_hex
from . import supply,termination_sensor as sensor

SCHEMA='guard-sglang-passive-termination-session/1'
SENSOR_SHA256='6943200ffd07756d50eb18576cfc1606979f137707a4cc81ea880eaa70a3f9e3'


def _resource(name,pin):
    raw=files(__package__).joinpath(*name.split('/')).read_bytes()
    if sha256_hex(raw)!=pin:raise ValueError('SGLANG_TERMINATION_RESOURCE_CHANGED')
    return raw


def release(version):
    if type(version) is not str:raise ValueError('SGLANG_TERMINATION_VERSION_UNSUPPORTED')
    raw=_resource('assets/sglang_termination_sources.json',sensor.CATALOG_SHA256);catalog=json.loads(raw)
    selected=[r for r in catalog['releases'] if r['version']==version]
    if catalog['schema']!='guard-sglang-termination-source-candidates/1' or len(selected)!=1:
        raise ValueError('SGLANG_TERMINATION_VERSION_UNSUPPORTED')
    return deepcopy(selected[0])


def _assets(version,session):
    release(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:
        raise ValueError('SGLANG_TERMINATION_SESSION_INVALID')
    return {'guard_lifecycle_base.py':supply.lifecycle_base(),
        'guard_termination_dependencies.py':supply._resource('sglang_request_identity_sensor.py.txt'),
        'guard_termination_fields.py':_resource('graph_sensor.py',sensor.FIELDS_SHA256),
        'guard_sglang_installation_observation.py':_resource('installation_observation.py',sensor.FILES_SHA256),
        'guard_termination_sensor.py':_resource('termination_sensor.py',SENSOR_SHA256),
        'sglang_termination_sources.json':_resource('assets/sglang_termination_sources.json',sensor.CATALOG_SHA256),
        'termination-settings.json':canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
            'output_dir':'/guard-lifecycle/data/'+session,'control_path':'/guard-lifecycle/data/'+session+'/SEALED'})}


def _receipt(version,session,assets):
    return {'schema':SCHEMA,'profile':sensor.PROFILE,'version':version,'session':session,
        'source_commit_claim':release(version)['source_commit'],
        'assets':{name:{'bytes':len(raw),'sha256':sha256_hex(raw)} for name,raw in assets.items()},'private_files':{},
        'data_directory':'/guard-lifecycle/data/'+session,'data_directory_mode':'0700','record_file_mode':'0600',
        'components':['termination'],'separate_late_open_journal_required':True,
        'reuse_or_unseal_startup_journal_permitted':False,'shutdown_control_provided':False,
        'runtime_qualified':False,'native_producer_registered':False,'whole_check_complete':False,
        'meaning':'Dispatch/handler flag/Engine shutdown/host release source calls only. RETURN is not OS/device/resource release.'}


def prepare_termination_session(version):
    session=uuid.uuid4().hex;assets=_assets(version,session)
    return assets,{},_receipt(version,session,assets)


def validate_termination_receipt(receipt):
    try:
        if type(receipt) is not dict:raise ValueError
        assets=_assets(receipt['version'],receipt['session'])
        if canonical_json(receipt)!=canonical_json(_receipt(receipt['version'],receipt['session'],assets)):raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_TERMINATION_RECEIPT_UNVERIFIED') from None


def write_termination_bundle(version,directory):
    assets,private,receipt=prepare_termination_session(version)
    supply.write_assets_bundle(assets,private,directory);return receipt


def termination_bootstrap_contract(receipt):
    from .bootstrap import observer_bootstrap_contract
    validate_termination_receipt(receipt);return observer_bootstrap_contract('termination')
