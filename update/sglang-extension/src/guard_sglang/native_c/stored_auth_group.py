"""Preplanned owner/other GET witnesses sharing one fresh native auth source."""
from copy import deepcopy
import base64
from pathlib import Path
from guard.models import canonical_json, sha256_hex
from guard.executors.base import DraftArtifact
from guard.runtime.bounded import strict_json
from . import auth_http_bridge, stored_auth_http_bridge
from .native_auth import prepare_native_auth
from .stored_auth_http import _revalidate, join_stored_auth_http
from .log_collection import prepare_log_outputs, publish_log_original
from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report

PROFILE = 'sglang-owned-store-auth-group/1'
ARTIFACT = 'sglang-stored-auth-group-originals.json'


def prepare_stored_auth_group(cases, *, native_prepared, env, policy, object_id):
    if type(cases) is not list or len(cases) != 2:
        raise ValueError('C_STORED_AUTH_GROUP_EXACT_OWNER_OTHER_REQUIRED')
    scopes = [_revalidate(c, native_prepared, env=env, policy=policy, object_id=object_id) for c in cases]
    shared = ('version', 'environment_ref', 'policy_ref', 'native_session', 'stored_session',
        'owned_response_id_sha256', 'owner_claim_sha256', 'plan_sha256', 'target_sha256',
        'attempt_sha256', 'context', 'method', 'path_sha256', 'producer_source_sha256')
    if (set(s['operation'] for s in scopes) != {'get-own', 'get-other'}
            or len({s['request_header_sha256'] for s in scopes}) != 2
            or any(s[k] != scopes[0][k] for s in scopes for k in shared)):
        raise ValueError('C_STORED_AUTH_GROUP_SHARED_SCOPE_CHANGED')
    packet = {'schema': PROFILE, 'cases': deepcopy(cases),
        'parent_source_sha256': sha256_hex(Path(auth_http_bridge.__file__).read_bytes()),
        'composition_source_sha256': sha256_hex(Path(stored_auth_http_bridge.__file__).read_bytes()),
        'same_store_and_native_session_claimed': True, 'subject_claims_authenticated': False,
        'requests_dispatched': False, 'whole_check_verified': False}
    return packet


def stored_auth_group_assets(prepared, *, native_prepared, env, policy, object_id):
    expected = prepare_stored_auth_group(prepared.get('cases'), native_prepared=native_prepared,
        env=env, policy=policy, object_id=object_id)
    if expected != prepared:
        raise ValueError('C_STORED_AUTH_GROUP_PREPARATION_CHANGED')
    assets, _ = prepare_native_auth(native_prepared['version'], native_prepared['session'])
    assets.update({'auth-http-bridge.py': Path(auth_http_bridge.__file__).read_bytes(),
        'stored-auth-http-bridge.py': Path(stored_auth_http_bridge.__file__).read_bytes(),
        'stored-auth-http-group.json': canonical_json(prepared)})
    hashes = {name: sha256_hex(raw) for name, raw in assets.items()}
    source = '''# Explicit private same-Pod preplanned stored read witnesses.
import hashlib,json,types
from pathlib import Path
ROOT=Path('/guard-lifecycle');EXPECTED=__HASHES__;VERSION=__VERSION__
def read(name):
    path=ROOT/name
    if any(p.is_symlink() for p in (path,*path.parents)):raise RuntimeError('C_STORED_AUTH_GROUP_ASSET_PATH')
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=EXPECTED[name]:raise RuntimeError('C_STORED_AUTH_GROUP_ASSET_CHANGED')
    return raw
def load(name):
    m=types.ModuleType('_owned_stored_'+name.replace('.','_'));m.__file__=str(ROOT/name)
    exec(compile(read(name),m.__file__,'exec',dont_inherit=True,optimize=0),vars(m));return m
base=load('auth-decision-base.py');sensor=load('auth-decision-sensor.py')
parent=load('auth-http-bridge.py');composition=load('stored-auth-http-bridge.py')
sensor.configure(base,VERSION,EXPECTED['auth-decision-settings.json'])
prepared=json.loads(read('stored-auth-http-group.json'))
api=composition.build(parent,EXPECTED['auth-http-bridge.py'])
witnesses=tuple(parent.AuthHTTPWitness(p,context_provider=base._context) for p in prepared['cases'])
api['bind'](base,witnesses,native_sensor_sha256=EXPECTED['auth-decision-sensor.py'])
if not base.install('/guard-lifecycle/auth-decision-settings.json',open_sink=True):raise RuntimeError('C_STORED_AUTH_GROUP_PRE_ENGINE_REQUIRED')
def seal_http_group():return api['seal'](witnesses,base)
'''.replace('__HASHES__', repr(hashes)).replace('__VERSION__', repr(native_prepared['version'])).encode()
    assets['stored-auth-http-bootstrap.py'] = source
    return assets


def review_stored_auth_group(native_raw, native_prepared, originals, prepared, *, env, policy, object_id):
    if (type(prepared) is not dict or prepared != prepare_stored_auth_group(prepared.get('cases'),
            native_prepared=native_prepared, env=env, policy=policy, object_id=object_id)
            or type(originals) is not dict or set(originals) - {c['scope_sha256'] for c in prepared['cases']}):
        raise ValueError('C_STORED_AUTH_GROUP_ORIGINAL_SCOPE_CHANGED')
    rows = []
    for case in prepared['cases']:
        item = originals.get(case['scope_sha256'])
        if item is None:
            rows.append({'scope_sha256': case['scope_sha256'], 'operation': case['scope']['operation'],
                'state': 'SELECTED_ORIGINAL_MISSING', 'auth_response_correlated': False})
            continue
        if type(item) is not dict or set(item) != {'http_raw', 'client_digest', 'client_original_sha256'}:
            raise ValueError('C_STORED_AUTH_GROUP_ORIGINAL_SCOPE_CHANGED')
        reviewed = join_stored_auth_http(native_raw, native_prepared, item['http_raw'], case, item['client_digest'],
            client_original_sha256=item['client_original_sha256'], env=env, policy=policy, object_id=object_id)
        rows.append({'scope_sha256': case['scope_sha256'], 'operation': case['scope']['operation'],
            'state': 'SELECTED_ORIGINAL_REVIEWED',
            'auth_response_correlated': reviewed['same_request_native_auth_and_ASGI_response_correlated']
                and reviewed['client_status_matches'], 'review': reviewed})
    return {'schema': 'guard-sglang-stored-auth-group-review/1', 'preparation_sha256': sha256_hex(canonical_json(prepared)),
        'native_original_sha256': sha256_hex(native_raw), 'cases': rows,
        'all_selected_auth_response_metadata_correlated': bool(rows) and all(r['auth_response_correlated'] for r in rows),
        'same_reported_store_object_hash': prepared['cases'][0]['scope']['owned_response_id_sha256'],
        'subject_claims_authenticated': False, 'object_authorization_verified': False,
        'worker_effect_verified': False, 'independent_receipt_verified': False, 'whole_check_verified': False}


def attach_stored_auth_group(draft, *, check, env, policy, plan, attempt_id, target_sha256,
        native_raw, native_prepared, originals, prepared, object_id, workdir):
    """Append a grouped metadata original; preserve all store judgments/obs."""
    from guard.models import DataOrigin
    from .stored_auth_http import _hash
    if (check.id != 'REQ-06' or check.executor != 'stored_responses' or not plan.hash_ok() or plan.inputs.policy != policy.ref()
            or env.ref() not in plan.inputs.environments or not plan.item(check.id).selected
            or plan.item(check.id).check_revision != check.revision or plan.item(check.id).executor != check.executor
            or type(attempt_id) is not str or not attempt_id or not _hash(target_sha256)
            or any(a.name == ARTIFACT for a in draft.artifacts)):
        raise ValueError('C_STORED_AUTH_GROUP_SELECTED_DRAFT_REQUIRED')
    reviewed = review_stored_auth_group(native_raw, native_prepared, originals, prepared,
        env=env, policy=policy, object_id=object_id)
    scope = prepared['cases'][0]['scope']
    if (scope['plan_sha256'] != plan.ref().sha256 or scope['attempt_sha256'] != sha256_hex(attempt_id.encode())
            or scope['target_sha256'] != target_sha256):
        raise ValueError('C_STORED_AUTH_GROUP_DRAFT_SCOPE_CHANGED')
    encoded = {key: {**{k: v for k, v in item.items() if k != 'http_raw'},
        'http_b64': base64.b64encode(item['http_raw']).decode('ascii')} for key, item in originals.items()}
    packet = {'schema': 'guard-sglang-stored-auth-group-originals/1',
        'environment_ref': env.ref().model_dump(mode='json'), 'policy_ref': policy.ref().model_dump(mode='json'),
        'plan_ref': plan.ref().model_dump(mode='json'), 'attempt_id': attempt_id, 'target_sha256': target_sha256,
        'native_prepared': native_prepared, 'prepared': prepared,
        'native_b64': base64.b64encode(native_raw).decode('ascii'), 'originals': encoded,
        'review': reviewed, 'client_original_bytes_reverified': False}
    raw = canonical_json(packet)
    if len(raw) > 2 * 1024**2: raise ValueError('C_STORED_AUTH_GROUP_ORIGINAL_LIMIT')
    path = prepare_log_outputs(workdir, [ARTIFACT])[ARTIFACT]; publish_log_original(path, raw)
    draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=path, collector='sglang-stored-auth-group/1'))
    return draft


def review_stored_auth_group_report(store, report_ref, evidence_ref, *, object_id):
    report, plan, results = _report_graph(store, report_ref)
    evd = _reader_for_report(store, report, plan, evidence_ref); result = _result_for_report(report, results, evd)
    raw, artifact = _original(store, evd, ARTIFACT, 2 * 1024**2); packet = strict_json(raw, limit=2 * 1024**2)
    keys = {'schema', 'environment_ref', 'policy_ref', 'plan_ref', 'attempt_id', 'target_sha256',
        'native_prepared', 'prepared', 'native_b64', 'originals', 'review', 'client_original_bytes_reverified'}
    if (type(packet) is not dict or set(packet) != keys or evd.check_id != 'REQ-06'
            or packet['schema'] != 'guard-sglang-stored-auth-group-originals/1'
            or packet['environment_ref'] != evd.environment.model_dump(mode='json')
            or packet['policy_ref'] != plan.inputs.policy.model_dump(mode='json') or packet['plan_ref'] != plan.ref().model_dump(mode='json')
            or packet['attempt_id'] != evd.execution.attempt_id or packet['client_original_bytes_reverified'] is not False
            or type(packet['originals']) is not dict):
        raise ValueError('C_STORED_AUTH_GROUP_REPORT_SCOPE_CHANGED')
    env = store.resolve(evd.environment); policy = store.resolve(plan.inputs.policy)
    decoded = {}
    try:
        native = base64.b64decode(packet['native_b64'], validate=True)
        for key, item in packet['originals'].items():
            if type(item) is not dict or set(item) != {'http_b64', 'client_digest', 'client_original_sha256'}: raise ValueError
            decoded[key] = {'http_raw': base64.b64decode(item['http_b64'], validate=True),
                'client_digest': item['client_digest'], 'client_original_sha256': item['client_original_sha256']}
    except (ValueError, TypeError):
        raise ValueError('C_STORED_AUTH_GROUP_REPORT_ORIGINAL_CHANGED') from None
    reviewed = review_stored_auth_group(native, packet['native_prepared'], decoded, packet['prepared'], env=env, policy=policy, object_id=object_id)
    scope = packet['prepared']['cases'][0]['scope']
    if (scope['plan_sha256'] != plan.ref().sha256 or scope['attempt_sha256'] != sha256_hex(evd.execution.attempt_id.encode())
            or scope['target_sha256'] != packet['target_sha256'] or reviewed != packet['review']):
        raise ValueError('C_STORED_AUTH_GROUP_REPORT_ORIGINAL_CHANGED')
    obj = evd.observations.get('stored_objects')
    matches = [row for row in obj.value if type(row) is dict and row.get('object_id_sha256') == reviewed['same_reported_store_object_hash']] \
        if obj is not None and obj.collected and type(obj.value) is list else []
    if len(matches) != 1: raise ValueError('C_STORED_AUTH_GROUP_REPORTED_OBJECT_NOT_UNIQUE')
    return {'schema': 'guard-sglang-stored-auth-group-report/1', 'source_report_ref': report.ref().model_dump(mode='json'),
        'evidence_ref': evd.ref().model_dump(mode='json'), 'original_result_ref': result.ref().model_dump(mode='json'),
        'original_security_verdict': result.verdicts.security.value, 'original_sha256': artifact.sha256,
        'same_EVD_reported_object_hash': True, 'group_review': reviewed,
        'original_store_observations_unchanged': True, 'official_report': False, 'whole_check_verified': False}


def recipe_files():
    from .stored_auth_http import recipe_files as parent
    return parent() | {Path(__file__), Path(stored_auth_http_bridge.__file__)}
