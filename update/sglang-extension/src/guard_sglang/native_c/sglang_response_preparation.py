"""Independent response-store observer key/sink; not a principal authority."""
import json
import os
from pathlib import Path
from .asset_sources import asset_bytes
import re
import uuid

from guard.models import canonical_json,sha256_hex
from . import sglang_response_sensor as sensor

ROOT=Path(__file__).parent
KEY_BYTES=len(canonical_json({'schema':'guard-sglang-response-observer-key/1','session':'a'*32,'key_hex':'b'*64}))


def release(version):
    raw=(ROOT/'assets/sglang_response_sources.json').read_bytes()
    if sha256_hex(raw)!=sensor.CATALOG_SHA256:raise ValueError('SGLANG_RESPONSE_CATALOG_CHANGED')
    value=json.loads(raw)
    if value['schema']!='guard-sglang-stored-response-source-candidates/1':raise ValueError('SGLANG_RESPONSE_CATALOG_INVALID')
    rows=[r for r in value['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_RESPONSE_RELEASE_UNREVIEWED')
    return rows[0]


def _assets(version,session):
    row=release(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:raise ValueError('SGLANG_RESPONSE_SESSION_INVALID')
    fixed={'guard_lifecycle_base.py':('vllm_lifecycle_sensor.py',sensor.BASE_SHA256),
        'guard_sealed_session.py':('sglang_sealed_session.py',sensor.SEALED_HELPER_SHA256),
        'sglang_response_sources.json':('assets/sglang_response_sources.json',sensor.CATALOG_SHA256)}
    assets={}
    for name,(path,digest) in fixed.items():
        raw=asset_bytes(path)
        if sha256_hex(raw)!=digest:raise ValueError('SGLANG_RESPONSE_ASSET_CHANGED')
        assets[name]=raw
    assets['guard_stored_response_sensor.py']=(ROOT/'sglang_response_sensor.py').read_bytes()
    assets['responses-settings.json']=canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
        'output_dir':'/guard-lifecycle/data/'+session,'control_path':'/guard-lifecycle/data/'+session+'/SEALED'})
    return assets,row


def _receipt(version,session,assets,row,private):
    return {'schema':'guard-sglang-stored-response-candidate-session/1','profile':sensor.PROFILE,
        'version':version,'session':session,'source_commit_claim':row['source_commit'],'private_files':private,
        'assets':{name:{'bytes':len(raw),'sha256':sha256_hex(raw)} for name,raw in assets.items()},
        'data_directory':'/guard-lifecycle/data/'+session,'data_directory_mode':'0700','record_file_mode':'0600','private_file_mode':'0600',
        'owned_response_id_prefix':sensor.PREFIX,'native_producer_registered':False,'runtime_qualified':False,'gpu_execution':False,'whole_check_complete':False,
        'required_before_execution':['combined pre-engine readonly assets/private key and owned sink',
            'exact installed source/image and current process binding','per-trial actor/owned response and actual store effects',
            'actual scheduler/worker/GPU cancellation and qualified producer evidence']}


def candidate_session(version):
    session=uuid.uuid4().hex;assets,row=_assets(version,session)
    raw=canonical_json({'schema':'guard-sglang-response-observer-key/1','session':session,'key_hex':os.urandom(32).hex()})
    private={sensor.KEY_FILE:raw}
    return assets,private,_receipt(version,session,assets,row,{sensor.KEY_FILE:{'bytes':len(raw),'sha256':sha256_hex(raw)}})


def validate_session(receipt):
    try:
        private=receipt['private_files'];metadata=private[sensor.KEY_FILE]
        if (type(private) is not dict or set(private)!={sensor.KEY_FILE} or type(metadata) is not dict or set(metadata)!={'bytes','sha256'}
                or type(metadata['bytes']) is not int or metadata['bytes']!=KEY_BYTES or type(metadata['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}',metadata['sha256']) is None):raise ValueError
        assets,row=_assets(receipt['version'],receipt['session'])
        if canonical_json(receipt)!=canonical_json(_receipt(receipt['version'],receipt['session'],assets,row,private)):raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_RESPONSE_SESSION_UNVERIFIED') from None
