"""Reuse the existing protected C reader for the exact Gateway observer."""
from pathlib import Path
import base64
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import parse_files
from .gateway_auth import prepare_gateway_auth,read_gateway_auth

SCHEMA='guard-sglang-gateway-auth-capture/1'
READER_SHA256='497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11'


def gateway_reader(prepared,*,env,policy,action='seal'):
    if type(prepared) is not dict or type(prepared.get('scope')) is not dict or action not in {'read','seal'}:raise ValueError('C_GATEWAY_AUTH_CAPTURE_SCOPE_REQUIRED')
    if prepared.get('schema')=='guard-sglang-req13-inference-preparation/1':
        from .gateway_req13_inference import validate_req13_preparation
        validate_req13_preparation(prepared,env=env,policy=policy)
    else:
        s=prepared['scope'];_,expected=prepare_gateway_auth(env=env,policy=policy,session=prepared.get('session'),runtime_source=prepared.get('runtime_source'),
            **{k:s.get(k) for k in ('plan_sha256','target_sha256','attempt_sha256','context','approved_auth_config_sha256','subjects','window_ns','max_calls')})
        if prepared!=expected:raise ValueError('C_GATEWAY_AUTH_CAPTURE_PREPARATION_CHANGED')
    raw=(Path(__file__).parent/'assets/sglang_profiler_recording_reader_v1.py.txt').read_bytes()
    if sha256_hex(raw)!=READER_SHA256:raise ValueError('C_GATEWAY_AUTH_CAPTURE_READER_CHANGED')
    source=raw.decode()
    for token,value in [('__GUARD_SESSION__',prepared['session']),('__GUARD_SETTINGS_SHA256__',prepared['assets']['gateway-auth-settings.json']['sha256']),
        ('__GUARD_ACTION__',action),('__GUARD_SETTINGS_NAME__','gateway-auth-settings.json'),('__GUARD_CAPTURE_SCHEMA__',SCHEMA)]:source=source.replace(token,repr(value))
    return source


def project_gateway_packet(packet,prepared,*,env,policy,action='seal'):
    gateway_reader(prepared,env=env,policy=policy,action=action)
    def parse(raw):
        review=read_gateway_auth(raw,prepared,env=env,policy=policy)
        return [strict_json(line,limit=16384) for line in raw.splitlines()],{**review,'gaps':[]}
    records=parse_files(packet,session=prepared['session'],settings_sha256=prepared['assets']['gateway-auth-settings.json']['sha256'],
        action=action,capture_schema=SCHEMA,recording_parser=parse)
    raws={r['name']:base64.b64decode(r['wire_b64'],validate=True) for r in packet['files']}
    return {'schema':'guard-sglang-gateway-auth-protected-collection/1','records':records,
        'all_current_process_contexts_verified':all(r['summary']['physical_process_binding_verified'] for r in records),
        'all_source_recordings_complete':all(r['summary']['bounded_accounting_consistent'] for r in records),
        'producer_authenticated':False,'whole_check_verified':False},raws


def capture_gateway(transport,prepared,*,env,policy):
    """Main-run selected transport only; no engine request or policy change.

    Existing exact four-Pod target verification surrounds the reader exec.
    The sole write is sealing this dedicated observer session, using the
    unchanged reader's approved empty marker. No Runtime journal is rewritten.
    """
    source=gateway_reader(prepared,env=env,policy=policy);p=transport.binding['gateway']
    transport._verify()
    remaining=transport.base.deadline-transport.base.clock()
    try:
        packet=transport.base._call(['--namespace='+p['namespace'],'exec',p['pod'],'--container='+p['container'],
            '--','python3','-c',source],cap=8*1024**2,budget=remaining)
    finally:transport._verify()
    summary,raws=project_gateway_packet(packet,prepared,env=env,policy=policy)
    return packet,summary,raws
