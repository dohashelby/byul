"""Source-pinned stdlib membership reader; no Guard installation in the target."""
from functools import partial
from copy import deepcopy
from pathlib import Path
import stat

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_recording_context import _context, _integer
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_input_preparation import native_membership_bootstrap,cohort_bootstrap
from .sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership


def _recipe(prepared,case_id):
    if prepared.get('cohort_selection_scopes') is None:
        if case_id is not None:raise ValueError('SGLANG_INPUT_MEMBERSHIP_CASE_INVALID')
        return native_membership_bootstrap(prepared)
    cohort=cohort_bootstrap(prepared)
    if case_id not in cohort['scopes']:raise ValueError('SGLANG_INPUT_MEMBERSHIP_CASE_INVALID')
    scope=cohort['scopes'][case_id]
    return {'scope':scope,'scope_sha256':sha256_hex(canonical_json(scope)),
        'directory':cohort['membership_case_directories'][case_id],
        'private_key_file':cohort['private_key_file'],'private_key_sha256':cohort['private_key_sha256'],
        'source_sha256':prepared['assets']['owned_a/sglang_reuse_a_input_path_sensor.py']['sha256']}


def project_membership_capture(raw, *, prepared,case_id=None):
    recipe = _recipe(prepared,case_id)
    data = strict_json(raw, limit=16384)
    if (type(data) is not dict or set(data) != {'schema','reader_context','capture','producer_authenticated'}
            or data['schema'] != 'guard-sglang-input-native-membership-reader/1'
            or not _context(data['reader_context']) or data['producer_authenticated'] is not False):
        raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_CAPTURE_INVALID')
    cap = data['capture']
    if (type(cap) is not dict or set(cap) != {'schema','value','scope_sha256','record_sha256','file_identity',
            'local_session_hmac_verified','producer_authenticated'}
            or cap['schema'] != 'guard-sglang-native-membership-capture/1'
            or cap['scope_sha256'] != recipe['scope_sha256'] or not _hash(cap['record_sha256'])
            or cap['local_session_hmac_verified'] is not True or cap['producer_authenticated'] is not False):
        raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_CAPTURE_INVALID')
    identity, value = cap['file_identity'], cap['value']
    if (type(identity) is not list or len(identity) != 7 or any(not _integer(v) for v in identity)
            or identity[2] != data['reader_context']['uid'] or not stat.S_ISREG(identity[3])
            or stat.S_IMODE(identity[3]) != 0o600 or not 0 < identity[4] <= 4096
            or type(value) is not dict or set(value) != {'schema','session','scope_sha256','clock_context',
                'frontend_context_sha256','published_monotonic_ns','native_request_hmac_sha256',
                'asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'}
            or value['schema'] != 'guard-sglang-native-membership/1'
            or value['session'] != prepared['session'] or value['scope_sha256'] != recipe['scope_sha256']
            or value['frontend_context_sha256'] != recipe['scope']['context_sha256']
            or not _integer(value['published_monotonic_ns'])
            or not recipe['scope']['window_ns']['start_ns'] <= value['published_monotonic_ns'] <= recipe['scope']['window_ns']['end_ns']
            or value['clock_context'] != SglangReuseANativeMembership._clock(data['reader_context'])
            or any(not _hash(value[k]) for k in ('native_request_hmac_sha256','asgi_request_hmac_sha256',
                                               'asgi_invocation_hmac_sha256'))):
        raise ValueError('SGLANG_INPUT_NATIVE_MEMBERSHIP_CAPTURE_INVALID')
    # Even a well-formed JSON claim needs Main's protected source/target channel.
    return {**data, 'original_capture_sha256':sha256_hex(raw),
            'current_target_and_assets_verified':False,'actual_worker_consumption_verified':False,
            'whole_scope_complete':False}


def membership_capture_contract(prepared,*,case_id=None):
    recipe = _recipe(prepared,case_id)
    assets = prepared['assets']
    # Only constants from the already validated source recipe enter this code.
    source = '''import hashlib,json,os,stat,types
from pathlib import Path
ROOT=Path('/guard-lifecycle')
def load(name,relative,digest):
    path=ROOT/relative
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0<before.st_size<=1024*1024:raise ValueError()
        raw=os.read(fd,1024*1024+1)
        after=os.fstat(fd);current=os.stat(path,follow_symlinks=False)
        def ident(s):return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
        if ident(before)!=ident(after) or ident(after)!=ident(current) or len(raw)!=before.st_size:raise ValueError()
        if hashlib.sha256(raw).hexdigest()!=digest:raise ValueError()
    finally:os.close(fd)
    mod=types.ModuleType(name);mod.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(mod))
    return mod
try:
    base=load('_a_membership_base','guard_lifecycle_base.py',BASE_SHA)
    helper=load('_a_membership_key','owned_a/sglang_reuse_a_identity_sensor.py',HELPER_SHA)
    helper.ROOT=ROOT
    sensor=load('_a_membership_source','owned_a/sglang_reuse_a_input_path_sensor.py',SENSOR_SHA)
    session,key,key_sha=helper.decode_key(helper._read_key(base,KEY_FILE))
    if session!=SESSION or key_sha!=KEY_SHA:raise ValueError()
    member=sensor.SglangReuseANativeMembership(ROOT/DIRECTORY_REL,SCOPE)
    member.bind(session,key,key_sha)
    context=base._context();capture=member.capture(context)
    if type(capture) is not dict:raise ValueError()
    print(json.dumps(dict(schema='guard-sglang-input-native-membership-reader/1',
        reader_context=context,capture=capture,producer_authenticated=False),sort_keys=True))
except Exception:
    print(json.dumps(dict(schema='guard-sglang-input-native-membership-reader/1',
        error='SGLANG_INPUT_NATIVE_MEMBERSHIP_CAPTURE_UNAVAILABLE'),sort_keys=True))
'''
    constants = {'BASE_SHA':assets['guard_lifecycle_base.py']['sha256'],
        'HELPER_SHA':assets['owned_a/sglang_reuse_a_identity_sensor.py']['sha256'],
        'SENSOR_SHA':recipe['source_sha256'],'KEY_FILE':recipe['private_key_file'],
        'SESSION':prepared['session'],'KEY_SHA':recipe['private_key_sha256'],'SCOPE':recipe['scope'],
        'DIRECTORY_REL':str(Path(recipe['directory']).relative_to('/guard-lifecycle'))}
    source = 'import json\n' + '\n'.join(k+'=json.loads('+repr(canonical_json(v).decode())+')'
                                         for k,v in constants.items()) + '\n' + source
    return {'reader_source':source,'reader_source_sha256':sha256_hex(source.encode()),
        'required_assets':deepcopy(prepared['assets']),'required_private_files':deepcopy(prepared['private_files']),
        'membership_directory':recipe['directory'],
        'project':partial(project_membership_capture,prepared=deepcopy(prepared),case_id=case_id),
        'current_target_and_assets_verified':False,'producer_authenticated':False}
