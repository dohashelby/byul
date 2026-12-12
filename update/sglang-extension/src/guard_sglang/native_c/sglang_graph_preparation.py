"""Independent, keyless graph observer session; no execution qualification."""
import json
from pathlib import Path
from .asset_sources import asset_bytes
import re
import uuid

from guard.models import canonical_json,sha256_hex
from . import sglang_graph_sensor as sensor

ROOT=Path(__file__).parent


def release(version):
    raw=(ROOT/'assets/sglang_graph_sources.json').read_bytes()
    if sha256_hex(raw)!=sensor.CATALOG_SHA256:raise ValueError('SGLANG_GRAPH_CATALOG_CHANGED')
    catalog=json.loads(raw)
    if catalog['schema']!='guard-sglang-cuda-graph-source-candidates/1':raise ValueError('SGLANG_GRAPH_CATALOG_INVALID')
    rows=[r for r in catalog['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_GRAPH_RELEASE_UNREVIEWED')
    return rows[0]


def _assets(version,session):
    row=release(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:raise ValueError('SGLANG_GRAPH_SESSION_INVALID')
    files={'guard_lifecycle_base.py':('vllm_lifecycle_sensor.py',sensor.BASE_SHA256),
        'guard_sealed_session.py':('sglang_sealed_session.py',sensor.SEALED_HELPER_SHA256),
        'sglang_graph_sources.json':('assets/sglang_graph_sources.json',sensor.CATALOG_SHA256)}
    assets={}
    for name,(path,digest) in files.items():
        raw=asset_bytes(path)
        if sha256_hex(raw)!=digest:raise ValueError('SGLANG_GRAPH_ASSET_CHANGED')
        assets[name]=raw
    assets['guard_graph_sensor.py']=(ROOT/'sglang_graph_sensor.py').read_bytes()
    helper=(ROOT/'sglang_profiler_sensor.py').read_bytes()
    if sha256_hex(helper)!=sensor.DISPATCH_HELPER_SHA256:raise ValueError('SGLANG_GRAPH_DISPATCH_HELPER_CHANGED')
    assets['guard_reuse_b_dispatch.py']=helper
    assets['graph-settings.json']=canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
        'output_dir':'/guard-lifecycle/data/'+session,'control_path':'/guard-lifecycle/data/'+session+'/SEALED'})
    return assets,row


def _receipt(version,session,assets,row):
    return {'schema':'guard-sglang-cuda-graph-candidate-session/1','profile':sensor.PROFILE,'version':version,
        'source_commit_claim':row['source_commit'],'session':session,
        'assets':{name:{'bytes':len(raw),'sha256':sha256_hex(raw)} for name,raw in assets.items()},
        'data_directory':'/guard-lifecycle/data/'+session,'data_directory_mode':'0700','record_file_mode':'0600',
        'runtime_qualified':False,'native_producer_registered':False,'gpu_execution':False,'whole_check_complete':False,
        'required_before_execution':['combined pre-engine installation and readonly assets/owned data',
            'installed source/image and process binding','fixed full-backend capture/replay trials and GPU qualification',
            'input refresh/output consumption/buffer lifetime evidence']}


def candidate_session(version):
    session=uuid.uuid4().hex
    assets,row=_assets(version,session)
    return assets,_receipt(version,session,assets,row)


def validate_session(receipt):
    try:
        assets,row=_assets(receipt['version'],receipt['session'])
        if receipt!=_receipt(receipt['version'],receipt['session'],assets,row):raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_GRAPH_SESSION_UNVERIFIED') from None
