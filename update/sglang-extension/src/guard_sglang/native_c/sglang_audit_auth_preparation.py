"""Separate OBS01/PLT12 auth witnesses; no credential or policy invention."""
import json
import os
from pathlib import Path
from .asset_sources import asset_bytes
import re
import uuid

from guard.models import canonical_json,sha256_hex
from . import sglang_audit_auth_sensor as sensor
from . import sglang_model_selection_sensor as model_sensor

ROOT=Path(__file__).parent


def release(version):
    raw=(ROOT/'assets/sglang_audit_auth_sources.json').read_bytes()
    if sha256_hex(raw)!=sensor.CATALOG_SHA256:raise ValueError('SGLANG_AUDIT_AUTH_CATALOG_CHANGED')
    catalog=json.loads(raw)
    if catalog['schema']!='guard-sglang-audit-auth-source-candidates/1':raise ValueError('SGLANG_AUDIT_AUTH_CATALOG_INVALID')
    rows=[r for r in catalog['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_AUDIT_AUTH_RELEASE_UNREVIEWED')
    return rows[0]


def _assets(version,session,slot):
    settings,_,_=sensor.paths(slot);release(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None:raise ValueError('SGLANG_AUDIT_AUTH_SESSION_INVALID')
    assets={}
    for source,name,digest in (
        ('vllm_lifecycle_sensor.py','guard_lifecycle_base.py',model_sensor.BASE_SHA256),
        ('sglang_request_identity_sensor.py','guard_request_identity_sensor.py',model_sensor.HELPER_SHA256),
        ('sglang_sealed_session.py','guard_sealed_session.py',model_sensor.SEALED_HELPER_SHA256),
        ('assets/sglang_audit_auth_sources.json','sglang_audit_auth_sources.json',sensor.CATALOG_SHA256)):
        raw=asset_bytes(source)
        if sha256_hex(raw)!=digest:raise ValueError('SGLANG_AUDIT_AUTH_ASSET_CHANGED')
        assets[name]=raw
    assets['guard_model_selection_sensor.py']=(ROOT/'sglang_model_selection_sensor.py').read_bytes()
    assets['guard_audit_auth_sensor.py']=(ROOT/'sglang_audit_auth_sensor.py').read_bytes()
    assets[settings]=canonical_json({'schema':'guard-native-lifecycle-settings/1','session':session,
        'output_dir':'/guard-lifecycle/data/'+session,'control_path':'/guard-lifecycle/data/'+session+'/SEALED'})
    return assets


def _receipt(version,session,slot,assets,private):
    return {'schema':'guard-sglang-audit-auth-candidate-session/1','profile':sensor.PROFILE,'version':version,'session':session,'slot':slot,
        'source_commit_claim':release(version)['source_commit'],'assets':{k:{'bytes':len(v),'sha256':sha256_hex(v)} for k,v in assets.items()},
        'private_files':private,'private_file_mode':'0600','data_directory_mode':'0700','data_directory':'/guard-lifecycle/data/'+session,
        'request_id_prefix':sensor.paths(slot)[2],'native_producer_registered':False,'runtime_qualified':False,'gpu_execution':False,
        'principal_identity_verified':False,'audit_record_delivery_verified':False,'copy_treatment_verified':False,'whole_check_complete':False,
        'required_before_execution':['pre-engine combined assets, separate session/key/sink/seal','exact installed auth/HTTP source and current physical process',
            'owned independently credential-labelled trials and source-call association','actual audit record/actor/field/delivery or copy inventory/treatment/reuse effects']}


def candidate_session(version,slot):
    session=uuid.uuid4().hex;assets=_assets(version,session,slot);filename=sensor.paths(slot)[1]
    raw=canonical_json({'schema':'guard-lifecycle-request-key/1','session':session,'key_hex':os.urandom(32).hex()})
    private={filename:raw}
    return assets,private,_receipt(version,session,slot,assets,{filename:{'bytes':len(raw),'sha256':sha256_hex(raw)}})


def validate_session(receipt):
    try:
        slot=receipt['slot'];filename=sensor.paths(slot)[1];private=receipt['private_files'];metadata=private[filename]
        if (type(private) is not dict or set(private)!={filename} or type(metadata) is not dict or set(metadata)!={'bytes','sha256'}
                or type(metadata['bytes']) is not int or not 0<metadata['bytes']<=256 or type(metadata['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}',metadata['sha256']) is None):raise ValueError
        assets=_assets(receipt['version'],receipt['session'],slot)
        if canonical_json(receipt)!=canonical_json(_receipt(receipt['version'],receipt['session'],slot,assets,private)):raise ValueError
        return assets
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_AUDIT_AUTH_SESSION_UNVERIFIED') from None
