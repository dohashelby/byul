"""Exact stdlib native auth, two ASGI witnesses, owned EXAMPLE app only."""
import asyncio
import builtins
from copy import deepcopy
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import stat
import sys
import time
import types
import pytest
from guard.adapters import vllm_lifecycle_sensor
from guard.models import Evidence, DataOrigin, ExecStatus, canonical_json, sha256_hex, load_pack
from guard.executors.base import EvidenceDraft
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT, T0, policy
from test_native_c_stored_auth_http import data, OWNED_ID
from guard_sglang.native_c import native_auth_sensor, auth_http_bridge
from guard_sglang.native_c.stored_auth_http import prepare_stored_auth_http
from guard_sglang.native_c.stored_auth_group import (prepare_stored_auth_group, stored_auth_group_assets,
    review_stored_auth_group, attach_stored_auth_group, review_stored_auth_group_report)
from guard_sglang.native_c.stored_auth_http_bridge import build
from guard_sglang.native_c.sglang_response_recording import canonical


def run_group(tmp_path, version, monkeypatch, state='complete', *, for_guard=False, publish=False):
    env, pol, native, _, _, _, _, args = data(version)
    base = types.ModuleType('_EXAMPLE_group_base'); base.__file__ = vllm_lifecycle_sensor.__file__
    exec(compile(Path(base.__file__).read_bytes(), base.__file__, 'exec'), vars(base))
    native_auth_sensor.configure(base, version, native['assets']['auth-decision-settings.json']['sha256'])
    context = base._context(); stamp = time.monotonic_ns()
    args.update(context=context, request_header_sha256=sha256_hex(b'EXAMPLE-owner-nonce'),
        window_ns={'start_ns': stamp, 'end_ns': stamp + 10**10})
    if for_guard:
        pack = load_pack(ROOT / 'packs/PACK-BASELINE')
        pol = policy(pack.ref(), scope={'include': ['REQ-06']}, values=pol.values)
        plan = select(pack, [env], pol); base._EXAMPLE_guard_plan = plan
        args.update(policy=pol, plan_sha256=plan.ref().sha256, attempt_sha256=sha256_hex(b'EXAMPLE-stored-auth-group'))
    owner = prepare_stored_auth_http(**args)
    other = prepare_stored_auth_http(**{**args, 'operation': 'get-other', 'subject_claim_sha256': '6' * 64,
        'request_header_sha256': sha256_hex(b'EXAMPLE-other-nonce')})
    prepared = prepare_stored_auth_group([owner, other], native_prepared=native, env=env, policy=pol, object_id=OWNED_ID)
    parent_sha = sha256_hex(Path(auth_http_bridge.__file__).read_bytes())
    api = build(auth_http_bridge, parent_sha)
    witnesses = tuple(auth_http_bridge.AuthHTTPWitness(p, context_provider=base._context) for p in (owner, other))
    api['bind'](base, witnesses, native_sensor_sha256=native['assets']['auth-decision-sensor.py']['sha256'])
    class Writer:
        fd = None; closed = False
        def __init__(self): self.events = []
        def write(self, event, payload): self.events.append((event, deepcopy(payload), time.monotonic_ns()))
    observer = base.Observer({'session': native['session']}, native['assets']['auth-decision-settings.json']['sha256'])
    observer.writer = writer = Writer(); base._OBSERVER = observer; base.SESSION_SEALED = False
    module = types.ModuleType(native_auth_sensor.MODULE)
    monkeypatch.setitem(sys.modules, native_auth_sensor.MODULE, module)
    # Private ASGI boundary adapters for the official utility's lazy imports.
    # No dependency install/global SDK replacement and no claim of a real
    # FastAPI deployment. The auth decision and middleware code stay exact.
    class Request:
        def __init__(self, scope, *, receive):
            self.method = scope['method']; self.url = types.SimpleNamespace(path=scope['path'])
            self.headers = types.SimpleNamespace(get=lambda key: next(
                (v.decode() for k, v in scope['headers'] if k.lower() == key.lower().encode()), None))
    class Response:
        def __init__(self, *, content, status_code): self.status = status_code
        async def __call__(self, scope, receive, send):
            await send({'type': 'http.response.start', 'status': self.status, 'headers': []})
            await send({'type': 'http.response.body', 'body': b'EXAMPLE-denied', 'more_body': False})
    adapters = {'fastapi.responses': types.SimpleNamespace(ORJSONResponse=Response),
        'starlette.requests': types.SimpleNamespace(Request=Request),
        'starlette.routing': types.SimpleNamespace(Match=types.SimpleNamespace(FULL='EXAMPLE-FULL'))}
    original_import = builtins.__import__
    def private_import(name, *args, **kwargs):
        if name in adapters: return adapters[name]
        return original_import(name, *args, **kwargs)
    module.__dict__['__builtins__'] = {**vars(builtins), '__import__': private_import}
    file = ROOT / 'tests/fixtures' / ('sglang-' + version) / 'auth.py'
    loader = importlib.machinery.SourceFileLoader(native_auth_sensor.MODULE, str(file))
    module.__file__ = str(file); module.__spec__ = importlib.util.spec_from_loader(native_auth_sensor.MODULE, loader)
    base.CheckedLoader(native_auth_sensor.MODULE, loader, observer).exec_module(module)
    class App:
        def __init__(self):
            self.layers = []; self.endpoint_calls = 0
            async def endpoint(): pass
            self.routes = [types.SimpleNamespace(path='/v1/responses/' + OWNED_ID, endpoint=endpoint)]
        def add_middleware(self, cls, **kwargs): self.layers.insert(0, (cls, kwargs))
        async def __call__(self, scope, receive, send):
            self.endpoint_calls += 1
            await send({'type': 'http.response.start', 'status': 200, 'headers': []})
            await send({'type': 'http.response.body', 'body': b'EXAMPLE-private-owned-output', 'more_body': False})
    app = App(); module.add_api_key_middleware(app, api_key='EXAMPLE-only-api-key', admin_api_key=None)
    actual = app
    for cls, kwargs in reversed(app.layers): actual = cls(actual, **kwargs)
    async def requests():
        for i, nonce in enumerate((b'EXAMPLE-owner-nonce', b'EXAMPLE-other-nonce')):
            if state == 'missing_other' and i: continue
            scope = {'type': 'http', 'method': 'GET', 'path': '/v1/responses/' + OWNED_ID,
                'headers': [(b'x-request-id', nonce), (b'authorization', b'Bearer EXAMPLE-only-api-key' if i == 0 else b'Bearer EXAMPLE-owned-invalid-key')]}
            async def receive(): return {'type': 'http.request', 'body': b'', 'more_body': False}
            messages = []
            async def send(message): messages.append(message)
            await actual(scope, receive, send)
            assert messages[0]['status'] == (200 if i == 0 else 401)
            if state == 'repeated_owner' and i == 0: await actual(scope, receive, send)
    asyncio.run(requests())
    assert app.endpoint_calls == (2 if state == 'repeated_owner' else 1)
    if publish:
        private = tmp_path / 'private'; private.mkdir(mode=0o700)
        expected = '/guard-lifecycle/data/' + native['session']; observer.config['output_dir'] = expected
        def directory(path):
            assert path == expected
            return os.open(private, os.O_RDONLY | os.O_DIRECTORY)
        base._open_directory = directory  # private EXAMPLE namespace only
        refs = api['seal'](witnesses, base)
        raws = [(private / ref['name']).read_bytes() for ref in refs]
        assert len({r['name'] for r in refs}) == 2
        assert all(stat.S_IMODE((private / r['name']).stat().st_mode) == 0o600 for r in refs)
        assert all(sha256_hex(raw) == ref['sha256'] for raw, ref in zip(raws, refs))
        with pytest.raises(ValueError): api['seal'](witnesses, base)
    else:
        raws = [w.seal() for w in witnesses]
    events = [('START', {'schema': native_auth_sensor.SCHEMA, 'profile': native_auth_sensor.PROFILE,
        'commit': native['source_commit'], 'session': native['session'],
        'settings_sha256': native['assets']['auth-decision-settings.json']['sha256'],
        'sensor_sha256': native['assets']['auth-decision-sensor.py']['sha256'], 'context': context, 'producer_authenticated': False}, stamp),
        *writer.events, ('SG_AUTH_ACCOUNTING', dict(observer.accounting), time.monotonic_ns()),
        ('END', {'reason': 'SEALED'}, time.monotonic_ns())]
    wire = b''; previous = '0' * 64
    for seq, (event, payload, event_stamp) in enumerate(events):
        original = canonical({'seq': seq, 'event': event, 'payload': payload, 'monotonic_ns': event_stamp, 'previous_sha256': previous})
        previous = sha256_hex(original); wire += original
    return env, pol, native, prepared, witnesses, raws, wire, writer, base


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'missing_other', 'repeated_owner'])
def test_preplanned_same_process_witnesses_do_not_rearm_or_mix_owned_requests(tmp_path, version, state, monkeypatch):
    env, pol, native, prepared, witnesses, raws, wire, writer, base = run_group(tmp_path, version, monkeypatch, state)
    import json
    packets = [json.loads(raw) for raw in raws]
    assert [p['selected'] for p in packets] == [True, state != 'missing_other']
    for index, packet in enumerate(packets):
        phases = [e['phase'] for e in packet['events']]
        if index == 1 and state == 'missing_other': assert phases == []
        else:
            assert phases == ['APP_ENTER', 'NATIVE_AUTH_CALL', 'NATIVE_AUTH_RETURN',
                'RESPONSE_START_SEND_RETURN', 'FINAL_BODY_SEND_RETURN', 'APP_RETURN']
    assert packets[0]['duplicate_selected_requests'] == int(state == 'repeated_owner')
    if state == 'complete':
        assert packets[0]['events'][1]['native_operation'] != packets[1]['events'][1]['native_operation']
    originals = {case['scope_sha256']: {'http_raw': raw,
        'client_digest': {'request_header_sha256': case['scope']['request_header_sha256'], 'status': 200 if i == 0 else 401},
        'client_original_sha256': '7' * 64}
        for i, (case, raw) in enumerate(zip(prepared['cases'], raws)) if state != 'missing_other' or i == 0}
    review = review_stored_auth_group(wire, native, originals, prepared, env=env, policy=pol, object_id=OWNED_ID)
    assert review['all_selected_auth_response_metadata_correlated'] is (state == 'complete')
    assert not review['subject_claims_authenticated'] and not review['object_authorization_verified'] and not review['whole_check_verified']
    for raw in raws:
        assert all(x not in raw for x in (b'EXAMPLE-only-api-key', b'EXAMPLE-owned-invalid-key', b'EXAMPLE-private-owned-output', OWNED_ID.encode()))
    assert all(w.closed for w in witnesses)
    assets = stored_auth_group_assets(prepared, native_prepared=native, env=env, policy=pol, object_id=OWNED_ID)
    assert b'from guard' not in assets['stored-auth-http-bootstrap.py']


def test_duplicate_preplanned_selection_and_changed_parent_or_native_source_are_rejected(tmp_path, monkeypatch):
    env, pol, native, prepared, *_ = run_group(tmp_path, '0.5.23', monkeypatch)
    with pytest.raises(ValueError): prepare_stored_auth_group([prepared['cases'][0]] * 2,
        native_prepared=native, env=env, policy=pol, object_id=OWNED_ID)
    with pytest.raises(ValueError): build(auth_http_bridge, '0' * 64)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_posix_each_group_original_has_distinct_private_single_use_publication(tmp_path, version, monkeypatch):
    assert os.name == 'posix', 'SELECTED_LINUX_FILE_EFFECT_REQUIRED'
    run_group(tmp_path, version, monkeypatch, publish=True)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'missing_other_original'])
def test_grouped_originals_append_to_same_object_Guard_EVD_RES_RPT_without_qualifying_claims(tmp_path, version, state, monkeypatch):
    env, pol, native, prepared, witnesses, raws, wire, writer, base = run_group(tmp_path, version, monkeypatch, for_guard=True)
    plan = base._EXAMPLE_guard_plan; pack = load_pack(ROOT / 'packs/PACK-BASELINE')
    originals = {case['scope_sha256']: {'http_raw': raw,
        'client_digest': {'request_header_sha256': case['scope']['request_header_sha256'], 'status': 200 if i == 0 else 401},
        'client_original_sha256': '7' * 64} for i, (case, raw) in enumerate(zip(prepared['cases'], raws))
        if state != 'missing_other_original' or i == 0}
    obs = {o.key: {'value': None, 'collected': False} for o in pack.checks['REQ-06'].required_observations}
    obs['stored_objects'] = {'value': [{'object_id_sha256': sha256_hex(OWNED_ID.encode())}], 'collected': True}
    for key in ('stored_producer_authenticated', 'stored_object_owner_verified', 'stored_worker_effect_verified', 'stored_scope_complete'):
        obs[key] = {'value': False, 'collected': True}
    draft = EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE, observations=deepcopy(obs),
        normal_control={'attempted': False, 'succeeded': None}, challenges=[])
    original_observations = deepcopy(draft.observations)
    kwargs = dict(check=pack.checks['REQ-06'], env=env, policy=pol, plan=plan, attempt_id='EXAMPLE-stored-auth-group',
        target_sha256=prepared['cases'][0]['scope']['target_sha256'], native_raw=wire, native_prepared=native,
        originals=originals, prepared=prepared, object_id=OWNED_ID, workdir=tmp_path / 'group')
    assert attach_stored_auth_group(draft, **kwargs) is draft and draft.observations == original_observations
    with pytest.raises(ValueError): attach_stored_auth_group(draft, **kwargs)
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan): store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        blob = store.put_artifact(a.path.read_bytes()); artifacts.append({'name': a.name, 'path': blob.path, 'sha256': blob.sha256,
            'bytes': blob.bytes, 'collected_at': T0, 'collector': a.collector})
    evd = Evidence(id='EVD-EXAMPLE-stored-group', created_at=T0, data_origin='EXAMPLE', plan=plan.ref(), check_id='REQ-06',
        environment=env.ref(), side='single', execution={'status': draft.status, 'attempt_id': kwargs['attempt_id']},
        normal_control=draft.normal_control, challenges=draft.challenges, observations=draft.observations, artifacts=artifacts).seal(); store.put(evd)
    result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=kwargs['attempt_id'])
    report = build_report(store, pack, plan, as_of=T0, attempt_id=kwargs['attempt_id']); store.put(report)
    reviewed = review_stored_auth_group_report(store, report.ref(), evd.ref(), object_id=OWNED_ID)
    assert reviewed['group_review']['all_selected_auth_response_metadata_correlated'] is (state == 'complete')
    assert reviewed['same_EVD_reported_object_hash'] and reviewed['original_store_observations_unchanged']
    assert reviewed['original_security_verdict'] == result.verdicts.security.value != 'PASS'
    assert not reviewed['whole_check_verified']
