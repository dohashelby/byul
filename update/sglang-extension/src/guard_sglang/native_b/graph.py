"""SGLang-only passive graph assets and pre-engine installation recipe."""
from importlib.resources import files
import json
import re
import uuid

from guard.models import canonical_json,sha256_hex
from . import graph_sensor as sensor
from . import supply

SENSOR_SHA256='056baba70fc64be6a33896cc301be95fd376014cdd46b48affdb0479813ea6bd'
SCHEMA='guard-sglang-passive-graph-session/1'


def _resource(name,digest):
    raw=files(__package__).joinpath(*name.split('/')).read_bytes()
    if sha256_hex(raw)!=digest:raise ValueError('SGLANG_GRAPH_RESOURCE_CHANGED')
    return raw


def release(version):
    if type(version) is not str:raise ValueError('SGLANG_GRAPH_VERSION_UNSUPPORTED')
    raw=_resource('assets/sglang_graph_sources.json',sensor.CATALOG_SHA256)
    document=json.loads(raw)
    if document['schema']!='guard-sglang-cuda-graph-source-candidates/1':raise ValueError('SGLANG_GRAPH_CATALOG_INVALID')
    selected=[r for r in document['releases'] if r['version']==version]
    if len(selected)!=1:raise ValueError('SGLANG_GRAPH_VERSION_UNSUPPORTED')
    return selected[0]


def _assets(version,session):
    release(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:
        raise ValueError('SGLANG_GRAPH_SESSION_INVALID')
    return {'guard_lifecycle_base.py':supply.lifecycle_base(),
        'guard_sealed_session.py':supply._resource('sglang_sealed_session.py.txt'),
        'guard_reuse_b_dispatch.py':supply._resource('sglang_profiler_sensor.py.txt'),
        'sglang_graph_sources.json':_resource('assets/sglang_graph_sources.json',sensor.CATALOG_SHA256),
        'guard_graph_sensor.py':_resource('graph_sensor.py',SENSOR_SHA256),
        'graph-settings.json':canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
            'output_dir':'/guard-lifecycle/data/'+session,'control_path':'/guard-lifecycle/data/'+session+'/SEALED'})}


def _receipt(version,session,assets):
    return {'schema':SCHEMA,'profile':sensor.PROFILE,'version':version,'session':session,
        'source_commit_claim':release(version)['source_commit'],
        'assets':{name:{'bytes':len(raw),'sha256':sha256_hex(raw)} for name,raw in assets.items()},'private_files':{},
        'data_directory':'/guard-lifecycle/data/'+session,'data_directory_mode':'0700','record_file_mode':'0600',
        'components':['graph'],'runtime_qualified':False,'native_producer_registered':False,
        'gpu_execution':False,'whole_check_complete':False}


def prepare_graph_session(version):
    session=uuid.uuid4().hex;assets=_assets(version,session)
    return assets,{},_receipt(version,session,assets)


def validate_graph_receipt(receipt):
    try:
        if type(receipt) is not dict:raise ValueError
        assets=_assets(receipt['version'],receipt['session'])
        if canonical_json(receipt)!=canonical_json(_receipt(receipt['version'],receipt['session'],assets)):raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_GRAPH_SESSION_UNVERIFIED') from None


def write_graph_bundle(version,directory):
    assets,private,receipt=prepare_graph_session(version)
    supply.write_assets_bundle(assets,private,directory)
    return receipt


def graph_bootstrap_contract(receipt):
    """Standalone stdlib recipe; main owns launch/combined bootstrap wiring."""
    from .bootstrap import observer_bootstrap_contract
    validate_graph_receipt(receipt)
    return observer_bootstrap_contract('graph')
