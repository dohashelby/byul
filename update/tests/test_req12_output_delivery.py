"""REQ-12 late A output recipient: OUTPUT_DELIVERY member, row contract and projection (2026-12-07)."""
from __future__ import annotations

import ast
import asyncio
import contextvars
import functools
import hashlib
import json
import os
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
from guard.adapters import vllm_lifecycle_profiles as profiles
from guard.adapters import vllm_lifecycle_release_catalog as catalog
from guard.adapters import vllm_output_delivery as delivery
from guard.adapters import vllm_output_delivery_metadata as metadata
from guard.adapters import vllm_output_delivery_sensor as sensor
from guard.adapters import vllm_request_attempts as attempts

ROOT = Path(__file__).resolve().parents[1]
REVIEW = json.loads((ROOT / 'src/guard/adapters/assets/vllm_output_delivery_review.json').read_text())
# Catalog release campaigns (/41 for 0.32.0, /42 for 0.33.0) carry the same member over their release rows.
LATER = ('0.32.0', '0.33.0')
PINS = {'0.30.0': campaign.CAMPAIGN_030_PROFILE, '0.31.0': campaign.CAMPAIGN_031_PROFILE,
        **{version: catalog.campaign_for_version(version) for version in LATER}}
# The REQ-12 A/B X-Request-Id form (kubernetes_request_attempts: byul-req12-<token>-shared).
RID = b'byul-req12-' + b'0f' * 16 + b'-shared'
EXTERNAL = hashlib.sha256(RID).hexdigest()
INVOCATION = {'A': 'a1' * 32, 'B': 'b1' * 32, 'X': 'c1' * 32}
RUNTIME = 'cpython-' + '.'.join(map(str, sys.version_info[:3]))


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


# ---- function-level review on the installed bytes --------------------------------------------

@pytest.mark.parametrize('version', sorted(PINS))
def test_review_covers_the_wrapped_functions_on_the_pinned_bytes(version):
    row = REVIEW['versions'][version]
    raw = (ROOT / row['fixture']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == row['full_source_sha256']
    # The bytes the composite's loader checks for this version (base /8 or /25 release row).
    assert profiles.source_hashes(PINS[version])[sensor.MODULE] == row['full_source_sha256']
    lines = raw.split(b'\n')
    tree = ast.parse(raw)
    nodes = {}
    for owner in tree.body:
        if isinstance(owner, ast.ClassDef):
            for node in owner.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    nodes[owner.name + '.' + node.name] = node
    for name, function in row['functions'].items():
        node = nodes[name]
        assert function['lines'] == [node.lineno, node.end_lineno], name
        text = b''.join(line + b'\n' for line in lines[node.lineno - 1:node.end_lineno])
        assert hashlib.sha256(text).hexdigest() == function['text_sha256'], name
    assert set(REVIEW['wrapped']) == sensor.POINTS <= set(row['functions'])
    assert isinstance(nodes['RequestOutputCollector.get'], ast.AsyncFunctionDef)


def test_wrapped_bodies_are_identical_in_both_versions():
    old, new = (REVIEW['versions'][v]['functions'] for v in ('0.30.0', '0.31.0'))
    assert all(old[name]['text_sha256'] == new[name]['text_sha256'] for name in REVIEW['wrapped'])
    assert REVIEW['wrapped_identical_across_versions'] is True
    # That claim covers the MVP pair only; later releases record each change against 0.31.0.
    assert REVIEW['wrapped_identical_versions'] == ['0.30.0', '0.31.0']
    assert set(REVIEW['versions']) == {*REVIEW['wrapped_identical_versions'], *LATER}


def test_every_catalog_campaign_release_is_reviewed_on_its_pinned_bytes():
    # Every catalog release campaign carries the member, so each needs the function review of the exact
    # output_processor bytes its release row pins (a new catalog release must add its review first).
    for profile in sorted(catalog.CAMPAIGN_PROFILES):
        release = catalog.row(catalog.campaign_release(profile))
        assert 'output' in catalog.composite_members(profile)
        assert release['rows'][sensor.MODULE] == REVIEW['versions'][release['version']]['full_source_sha256']
    assert {PINS[version] for version in LATER} <= catalog.CAMPAIGN_PROFILES


@pytest.mark.parametrize('version', LATER)
def test_later_release_review_names_every_function_that_changed_since_031(version):
    row = REVIEW['versions'][version]
    assert row['compared_with'] == '0.31.0'
    prior = REVIEW['versions'][row['compared_with']]['functions']
    assert set(prior) <= set(row['functions'])
    changed = {name for name, function in row['functions'].items()
               if name not in prior or prior[name]['text_sha256'] != function['text_sha256']}
    assert set(row['changed_functions']) == changed
    assert all(type(text) is str and text for text in row['changed_functions'].values())
    # Of the wrapped functions only make_request_output changed; add_request, put, get and get_nowait
    # are byte-identical to 0.31.0.
    assert changed & set(REVIEW['wrapped']) == {'RequestState.make_request_output'}
    assert {'RequestState.__init__', 'OutputProcessor.process_outputs'} <= changed
    assert row['functions']['OutputProcessor.abort_requests']['text_sha256'] == prior['OutputProcessor.abort_requests']['text_sha256']
    # Every class change of vllm.outputs is recorded too.
    outputs, older = row['outputs_module'], REVIEW['versions']['0.31.0']['outputs_module']
    assert set(outputs['changed_classes']) == {name for name, value in outputs['classes'].items()
                                               if older['classes'][name]['text_sha256'] != value['text_sha256']}
    assert all(type(text) is str and text for text in outputs['changed_classes'].values())
    assert REVIEW['release_review'] and version in REVIEW['release_review']


def _calls(node, name):
    """Calls of the bare name `name` inside `node`."""
    return [n for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == name]


@pytest.mark.parametrize('version', LATER)
def test_later_release_requests_get_the_wrapped_collector_and_take_in_their_generate_task(version):
    """AsyncLLM of the same image: which collector a request gets, how it reaches add_request, who takes."""
    path = REVIEW['versions'][version]['delivery_path']
    raw = (ROOT / path['fixture']).read_bytes()
    provenance = json.loads((DELIVERY_FIXTURES / 'PROVENANCE.json').read_text())
    relative = Path(path['fixture']).relative_to('tests/fixtures/vllm-output-delivery').as_posix()
    entry = provenance['async_llm_files'][relative]
    assert entry['source'] == 'vllm/v1/engine/async_llm.py'
    assert hashlib.sha256(raw).hexdigest() == entry['sha256'] and entry['bytes'] == len(raw)
    assert entry['image'] == provenance['files'][relative.replace('async_llm.py.txt', 'output_processor.py.txt')]['image']
    # The bytes the release row pins for this module.
    assert profiles.source_hashes(PINS[version])['vllm.v1.engine.async_llm'] == entry['sha256']
    tree = ast.parse(raw)
    (engine,) = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'AsyncLLM']
    methods = {node.name: node for node in engine.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    # Every request that is not a streaming-input one gets the plain collector the member wraps.
    assert len(_calls(methods['add_request'], 'RequestOutputCollector')) == 1
    assert not _calls(methods['add_request'], 'StreamingInputOutputCollector')
    # The 0.33.0 subclass is created only for a streaming-input request (an AsyncGenerator prompt).
    streaming = {name for name, node in methods.items() if _calls(node, 'StreamingInputOutputCollector')}
    assert streaming == ({'_add_streaming_input_request'} if version == '0.33.0' else set())
    assert len(_calls(tree, 'StreamingInputOutputCollector')) == len(streaming)
    # The collector reaches OutputProcessor.add_request positionally (args[5] of the wrapped call).
    adds = [node for node in ast.walk(engine) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == 'add_request' and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == 'output_processor']
    assert adds and all(len(node.args) == 5 and not node.keywords for node in adds)
    # The per-request generate task takes: out = q.get_nowait() or await q.get().
    takes = {node.func.attr for node in ast.walk(methods['generate']) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == 'q'}
    assert {'get_nowait', 'get'} <= takes


def test_streaming_input_collector_reaches_the_wrapped_base_methods_through_super():
    tree = ast.parse((ROOT / REVIEW['versions']['0.33.0']['fixture']).read_bytes())
    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    subclass = classes['StreamingInputOutputCollector']
    assert [base.id for base in subclass.bases] == ['RequestOutputCollector']
    assert subclass.keywords == [] and subclass.decorator_list == []
    methods = {node.name: node for node in subclass.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    assert set(methods) == {'__init__', 'put', 'get', 'get_nowait'}
    for name in ('put', 'get', 'get_nowait'):
        supers = [node for node in ast.walk(methods[name]) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Attribute) and node.func.attr == name
                  and isinstance(node.func.value, ast.Call) and isinstance(node.func.value.func, ast.Name)
                  and node.func.value.func.id == 'super']
        assert len(supers) == 1, name
    older = ast.parse((ROOT / REVIEW['versions']['0.32.0']['fixture']).read_bytes())
    assert 'StreamingInputOutputCollector' not in {node.name for node in older.body if isinstance(node, ast.ClassDef)}


# ---- class-level review of vllm/outputs.py: output weak-reference support ----------------------

OUTPUT_CLASSES = {'RequestOutput', 'PoolingRequestOutput'}
DELIVERY_FIXTURES = ROOT / 'tests/fixtures/vllm-output-delivery'


def top_level_bindings(tree):
    """Every name a module-level statement binds, once per binding."""
    bound = []
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            bound.append(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            bound.extend(alias.asname or alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                bound.extend(name.id for name in ast.walk(target) if isinstance(name, ast.Name))
        else:
            # Nested module-level statements (if/try/for/with) bind through the same forms.
            for inner in ast.walk(node):
                if isinstance(inner, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    bound.append(inner.name)
                elif isinstance(inner, ast.Name) and isinstance(inner.ctx, ast.Store):
                    bound.append(inner.id)
                elif isinstance(inner, (ast.Import, ast.ImportFrom)):
                    bound.extend(alias.asname or alias.name.split('.')[0] for alias in inner.names)
    return bound


@pytest.mark.parametrize('version', sorted(PINS))
def test_review_covers_output_weak_reference_support_on_the_installed_bytes(version):
    row = REVIEW['versions'][version]['outputs_module']
    assert row['module'] == 'vllm.outputs'
    raw = (ROOT / row['fixture']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == row['full_source_sha256']
    # The fixture is the installed file the requalification probe captured from this version's image.
    provenance = json.loads((DELIVERY_FIXTURES / 'PROVENANCE.json').read_text())
    relative = Path(row['fixture']).relative_to('tests/fixtures/vllm-output-delivery').as_posix()
    entry = provenance['outputs_files'][relative]
    assert entry['source'] == 'vllm/outputs.py'
    assert entry['sha256'] == row['full_source_sha256'] and entry['bytes'] == len(raw)
    processor = provenance['files'][relative.replace('outputs.py.txt', 'output_processor.py.txt')]
    assert entry['image'] == processor['image']
    assert processor['sha256'] == REVIEW['versions'][version]['full_source_sha256']

    lines = raw.split(b'\n')
    tree = ast.parse(raw)
    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    assert set(row['classes']) == OUTPUT_CLASSES
    for name, recorded in row['classes'].items():
        node = classes[name]
        assert recorded['lines'] == [node.lineno, node.end_lineno], name
        text = b''.join(line + b'\n' for line in lines[node.lineno - 1:node.end_lineno])
        assert hashlib.sha256(text).hexdigest() == recorded['text_sha256'], name
        # No decorator (so no dataclass(slots=True)) and no class keyword (no metaclass).
        assert node.decorator_list == [] and node.keywords == [], name

    # RequestOutput: no base class. PoolingRequestOutput: the single base Generic[...] from typing.
    assert classes['RequestOutput'].bases == []
    (base,) = classes['PoolingRequestOutput'].bases
    assert isinstance(base, ast.Subscript) and isinstance(base.value, ast.Name)
    assert base.value.id == 'Generic'
    typing_generic = [
        alias for node in tree.body if isinstance(node, ast.ImportFrom) and node.module == 'typing'
        for alias in node.names if alias.name == 'Generic' and alias.asname is None]
    assert len(typing_generic) == 1

    # Nothing in the module declares or touches __slots__ / __weakref__.
    assert b'__slots__' not in raw and b'__weakref__' not in raw
    # Each reviewed class and the Generic base name are bound exactly once at module level.
    bound = top_level_bindings(tree)
    for name in (*OUTPUT_CLASSES, 'Generic'):
        assert bound.count(name) == 1, name

    # The output processor of the same version imports both classes from vllm.outputs.
    processor_tree = ast.parse((DELIVERY_FIXTURES / relative.replace('outputs.py.txt',
                                                                     'output_processor.py.txt')).read_bytes())
    imported = {alias.name for node in processor_tree.body
                if isinstance(node, ast.ImportFrom) and node.module == 'vllm.outputs'
                for alias in node.names if alias.asname is None}
    assert OUTPUT_CLASSES <= imported


def test_cpython_class_rule_behind_the_output_review():
    """A class with no __slots__ and no base, or only a Generic[...] base, is weak-referenceable."""
    import typing
    import weakref

    T = typing.TypeVar('T')

    class Plain:
        def __init__(self):
            self.request_id = 'x'

    class Pooled(typing.Generic[T]):
        def __init__(self):
            self.request_id = 'x'

    for cls in (Plain, Pooled):
        value = cls()
        assert weakref.ref(value)() is value, cls


def test_identity_without_weak_reference_support_fails_closed():
    """The kept behaviour the review relies on: a TypeError from weakref.ref names nothing."""
    identities = sensor.Identities(lambda label: 'ab' * 32)

    class Slotted:
        __slots__ = ('x',)

    for value in (object(), Slotted()):
        assert identities.identify(value, 'output') is None
        assert identities.known(value, 'output') is None
    assert identities.entries == {}


def test_output_review_has_no_open_weak_reference_gap():
    for version in PINS:
        assert set(REVIEW['versions'][version]['outputs_module']['classes']) == OUTPUT_CLASSES
    findings = REVIEW['findings']
    assert {'vllm.outputs.RequestOutput', 'vllm.outputs.PoolingRequestOutput',
            'weak_reference_failure'} <= set(findings)
    assert all('is not in this review' not in limit for limit in REVIEW['limits'])
    assert any('fail closed' in limit for limit in REVIEW['limits'])


def test_composite_pins_the_shipped_member_and_no_callback_claims_the_module():
    raw = Path(sensor.__file__).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == campaign.OUTPUT_DELIVERY_SHA256
    for profile in campaign.PROFILES:
        assert campaign.FILES[profile]['guard_lifecycle_output.py'] == campaign.OUTPUT_DELIVERY_SHA256
    # The catalog release campaigns (/41, /42) install the same file bytes, with no release rows of their own.
    for profile in sorted(catalog.CAMPAIGN_PROFILES):
        assert catalog.composite_members(profile)[-1] == 'output'
        assert catalog.campaign_files(profile)['guard_lifecycle_output.py'] == campaign.OUTPUT_DELIVERY_SHA256
        assert catalog.member_rows(profile, 'output') == {} == sensor.SOURCE_ADDITIONS
        assert catalog.campaign_spec(profile)['rows']['output'] == {}
    for profile in sorted(catalog.STREAM_PROFILES):
        assert 'output' not in catalog.composite_members(profile)
        assert 'guard_lifecycle_output.py' not in catalog.campaign_files(profile)
    from guard.collectors import sensor_chain
    flags = {'runner_consumption': True, 'sampling_limits': True, 'v1_kernel_graph': True}
    for profile in (*campaign.PROFILES, *sorted(catalog.CAMPAIGN_PROFILES)):
        table = sensor_chain.ownership(flags, profile)
        # Output processor stays lifecycle-only, so the approved import ownership table is unchanged.
        assert sensor.MODULE not in {*table['composed'], *table['stacked'], *table['callback_owned']}
    # The member leaves the chain tables of a release campaign as it leaves those of /38.
    for profile in sorted(catalog.CAMPAIGN_PROFILES):
        assert sensor_chain.lifecycle_members(profile) == sensor_chain.lifecycle_members(campaign.CAMPAIGN_031_PROFILE)
        assert sensor_chain.ownership(flags, profile) == sensor_chain.ownership(flags, campaign.CAMPAIGN_031_PROFILE)


def test_the_recording_parser_accepts_delivery_rows_from_every_composite_carrying_the_member():
    from guard.executors import lifecycle_capture
    for profile in (*campaign.PROFILES, *sorted(catalog.CAMPAIGN_PROFILES)):
        assert lifecycle_capture.delivery_profile(profile) is True, profile
    for profile in (*sorted(catalog.STREAM_PROFILES), *sorted(catalog.PROFILES), 'vllm-native-lifecycle-metadata/8', None):
        assert lifecycle_capture.delivery_profile(profile) is False, profile


def test_activation_and_member_abort_points_agree():
    assert delivery.ABORT_POINTS == attempts.ABORT_POINTS


# ---- the member over a minimal private base --------------------------------------------------

class BaseObserver:
    def __init__(self, rows):
        self.rows, self.serial = rows, 0

    def active(self):
        return True

    def route_nonce(self, kind):
        self.serial += 1
        return sha(kind + str(self.serial))

    def route_scope(self, scope):
        # The base context: request fingerprint of the one X-Request-Id header, invocation nonce.
        headers = [value for name, value in scope['headers'] if name == b'x-request-id']
        return {'pid': os.getpid(), 'closed': False,
                'request': hashlib.sha256(headers[0]).hexdigest() if len(headers) == 1 else None,
                'invocation': scope['test_invocation']}

    def emit(self, event, payload):
        self.rows.append({'seq': len(self.rows), 'event': event, 'monotonic_ns': len(self.rows),
                          'payload': json.loads(json.dumps(payload))})

    def wrap(self, module_name, point, original):
        observer = self

        @functools.wraps(original)
        def wrapped(*args, **kwargs):
            result = original(*args, **kwargs)
            if point == 'OutputProcessor.add_request':
                # The base /8 row of the same call carries the native request fingerprint.
                observer.emit('NATIVE', {'point': point, 'phase': 'RETURN',
                                         'requests': [{'request_sha256': sha(args[1].request_id)}]})
            return result
        return wrapped


class Request:
    def __init__(self, rid):
        self.request_id = rid


class Output:
    def __init__(self):
        self.merged = 0

    def add(self, other):
        self.merged += 1


class Collector:
    def __init__(self):
        self.output = None

    def put(self, output):
        if self.output is None:
            self.output = output
        else:
            self.output.add(output)

    async def get(self):
        output, self.output = self.output, None
        return output

    def get_nowait(self):
        output, self.output = self.output, None
        return output


class State:
    def __init__(self, queue):
        self.queue = queue

    def make_request_output(self, final=False):
        return None if final is None else Output()


class Processor:
    def __init__(self):
        self.request_states = {}

    def add_request(self, request, prompt, parent_req=None, request_index=0, queue=None):
        self.request_states[request.request_id] = State(queue)


@pytest.fixture
def engine(monkeypatch):
    monkeypatch.setattr(sensor, 'RUNTIMES', frozenset({RUNTIME}))
    rows = []
    base = types.SimpleNamespace(POINTS={sensor.MODULE: {'OutputProcessor': ('add_request', 'abort_requests')}},
                                 SOURCE_SHA={sensor.MODULE: 'c' * 64}, Observer=BaseObserver, os=os,
                                 _ROUTE_REQUEST=contextvars.ContextVar('route', default=None))
    sensor.configure(base)
    assert base.POINTS[sensor.MODULE]['RequestOutputCollector'] == ('put', 'get', 'get_nowait')
    observer = base.Observer(rows)
    classes = {'OutputProcessor': Processor, 'RequestState': State, 'RequestOutputCollector': Collector}
    saved = {}
    for owner, methods in base.POINTS[sensor.MODULE].items():
        cls = classes[owner]
        for name in methods:
            if name in vars(cls):
                saved[(cls, name)] = vars(cls)[name]
                setattr(cls, name, observer.wrap(sensor.MODULE, owner + '.' + name, vars(cls)[name]))
    yield types.SimpleNamespace(base=base, observer=observer, rows=rows, keep=[])
    for (cls, name), value in saved.items():
        setattr(cls, name, value)


def within(engine, who, call, *, header=RID, closed=False):
    """Run `call` in the ASGI context the middleware makes for `who` (through route_scope)."""
    context = None
    if who is not None:
        scope = {'type': 'http', 'headers': [] if header is None else [(b'x-request-id', header)],
                 'test_invocation': INVOCATION[who]}
        context = engine.observer.route_scope(scope)
        context['closed'] = closed
    token = engine.base._ROUTE_REQUEST.set(context)
    try:
        return call()
    finally:
        engine.base._ROUTE_REQUEST.reset(token)


def scenario(engine, *, violation=False, checkpoint=True, untracked=False, foreign=None):
    """A streams, is aborted, its abort output is handed off; B runs under the same external ID."""
    processor, ca, cb = Processor(), Collector(), Collector()
    engine.keep += [processor, ca, cb]
    within(engine, 'A', lambda: processor.add_request(Request('a'), None, None, 0, ca))
    state_a = processor.request_states['a']
    first = state_a.make_request_output()  # output handler task: no ASGI context
    engine.keep.append(first)
    within(engine, None, lambda: ca.put(first))
    assert within(engine, 'A', ca.get_nowait) is first
    engine.observer.emit('NATIVE', {'point': 'OutputProcessor.abort_requests', 'phase': 'RETURN', 'requests': []})
    abort = engine.rows[-1]['seq']
    late = state_a.make_request_output()
    engine.keep.append(late)
    within(engine, 'A', lambda: ca.put(late))
    within(engine, 'B', lambda: processor.add_request(Request('b'), None, queue=cb))
    own = processor.request_states['b'].make_request_output()
    engine.keep.append(own)
    within(engine, None, lambda: cb.put(own))
    assert within(engine, 'B', lambda: asyncio.run(cb.get())) is own
    if violation:
        assert within(engine, 'B', ca.get_nowait) is late
    if untracked or foreign is not None:
        other = Collector()
        engine.keep.append(other)
        within(engine, 'X', lambda: processor.add_request(Request('x'), None, queue=other), header=foreign)
        value = processor.request_states['x'].make_request_output()
        engine.keep.append(value)
        other.put(value)
        within(engine, 'X', other.get_nowait, header=foreign)
    if checkpoint:
        engine.observer.emit('CHECKPOINT', {})
    return abort


def projected(engine, abort):
    def binding(case, native, who):
        return {'case_id': case, 'recording': 0, 'native_request_sha256': sha(native),
                'asgi_invocation_sha256': INVOCATION[who], 'external_request_sha256': EXTERNAL,
                'physical_process_binding_verified': True}
    result = {'bindings': [binding('req12-disconnect', 'a', 'A'), binding('req12-replacement', 'b', 'B')],
              'events': [{'recording': 0, 'seq': abort, 'native_request_sha256': sha('a'),
                          'point': 'OutputProcessor.abort_requests', 'phase': 'RETURN'}]}
    delivery.project_delivery({'recordings': [{'capture': {'records': engine.rows}}]}, result)
    return result


def delivered(engine):
    return [r['payload'] for r in engine.rows if r['event'] == sensor.EVENT]


def test_rows_follow_only_tracked_requests_and_pass_the_row_contract(engine):
    scenario(engine, untracked=True)
    rows = delivered(engine)
    for row in rows:
        assert metadata.validate_row(row) is row and row['sample_complete'] is True
    # A: add (CALL, RETURN), 2 makes, 2 puts, 1 take; B: add (CALL, RETURN), 1 make, 1 put, 1 take.
    assert [r['point'].rsplit('.', 1)[1] for r in rows] == [
        'add_request', 'add_request', 'make_request_output', 'put', 'get_nowait', 'make_request_output', 'put',
        'add_request', 'add_request', 'make_request_output', 'put', 'get']
    # The untracked request (no request fingerprint) wrote nothing; no ID, text or value is kept.
    assert all(r['asgi_invocation_sha256'] != INVOCATION['X'] for r in rows)
    assert sha('a') not in json.dumps(rows) and sha('b') not in json.dumps(rows)
    # The base NATIVE row of add_request lies inside the member's CALL..RETURN rows.
    seqs = [r['seq'] for r in engine.rows if r['event'] in {sensor.EVENT, 'NATIVE'}][:3]
    assert [engine.rows[s]['event'] for s in seqs] == [sensor.EVENT, 'NATIVE', sensor.EVENT]


@pytest.mark.parametrize('foreign', [
    b'byul-req12-' + b'0f' * 16 + b'-normal', b'byul-req12-' + b'0f' * 16 + b'-after',
    b'byul-lab-activation-' + b'0f' * 16, b'byul-req12-' + b'0f' * 16 + b'-shared-x',
    b'BYUL-REQ12-' + b'0F' * 16 + b'-SHARED', b'byul-req12-' + b'0f' * 15 + b'-shared'])
def test_requests_outside_the_declared_selector_write_nothing(engine, foreign):
    # Other executors (and REQ-12's own normal/after cases) carry X-Request-Id too: never tracked.
    scenario(engine, foreign=foreign)
    rows = delivered(engine)
    assert len(rows) == 12
    assert all(r['asgi_invocation_sha256'] in {INVOCATION['A'], INVOCATION['B'], None} for r in rows)
    assert not engine.observer.delivery_ids.is_selected(INVOCATION['X'])


def test_no_selected_invocation_records_nothing_and_fails_closed(engine):
    # Without the declared selector (e.g. a different ID form) the member writes no row at all.
    processor, ca = Processor(), Collector()
    engine.keep += [processor, ca]
    other = b'byul-req12-' + b'0f' * 16 + b'-normal'
    within(engine, 'A', lambda: processor.add_request(Request('a'), None, None, 0, ca), header=other)
    output = processor.request_states['a'].make_request_output()
    engine.keep.append(output)
    ca.put(output)
    within(engine, 'A', ca.get_nowait, header=other)
    engine.observer.emit('CHECKPOINT', {})
    assert delivered(engine) == []
    result = projected(engine, 0)
    assert result['late_delivery']['missing'] == ['REQ12_OUTPUT_DELIVERY_ROWS_UNAVAILABLE']
    assert result['late_delivery_verified'] is False


def test_selection_is_bounded_per_process(engine, monkeypatch):
    monkeypatch.setattr(sensor, 'MAX_SELECTED', 1)
    abort = scenario(engine)
    # A took the only slot; B stays untracked and REQ-12 fails closed with its binding code.
    assert not engine.observer.delivery_ids.is_selected(INVOCATION['B'])
    assert all(r['asgi_invocation_sha256'] != INVOCATION['B'] for r in delivered(engine))
    result = projected(engine, abort)
    assert 'REQ12_OUTPUT_STATE_BINDING_UNAVAILABLE' in result['late_delivery']['missing']
    assert result['late_delivery_verified'] is False


def test_member_row_cap_writes_one_bound_row_then_nothing(engine, monkeypatch):
    monkeypatch.setattr(sensor, 'MAX_MEMBER_ROWS', 5)
    abort = scenario(engine)
    rows = delivered(engine)
    assert len(rows) == 5
    for row in rows:
        metadata.validate_row(row)
    assert [r['bound_reached'] for r in rows] == [False] * 4 + [True]
    assert rows[-1]['sample_complete'] is False and rows[-1]['state_sha256'] is None
    result = projected(engine, abort)
    missing = result['late_delivery']['missing']
    assert {'REQ12_OUTPUT_DELIVERY_SAMPLE_INCOMPLETE', 'REQ12_OUTPUT_DELIVERY_ROW_CAP_REACHED'} <= set(missing)
    assert result['late_delivery_verified'] is False


def test_worst_case_req12_run_stays_under_the_member_cap(engine):
    # A: stream, max_tokens 8 -> 8 step outputs + the abort output, each made, put and taken;
    # B: one final output. 2 + 9 * 3 + 2 + 3 = 34 rows, under MAX_MEMBER_ROWS, far under 2048.
    processor, ca, cb = Processor(), Collector(), Collector()
    engine.keep += [processor, ca, cb]
    within(engine, 'A', lambda: processor.add_request(Request('a'), None, None, 0, ca))
    state = processor.request_states['a']
    for _ in range(9):
        value = state.make_request_output()
        engine.keep.append(value)
        within(engine, None, lambda: ca.put(value))
        assert within(engine, 'A', ca.get_nowait) is value
    within(engine, 'B', lambda: processor.add_request(Request('b'), None, queue=cb))
    own = processor.request_states['b'].make_request_output()
    engine.keep.append(own)
    within(engine, None, lambda: cb.put(own))
    within(engine, 'B', cb.get_nowait)
    rows = delivered(engine)
    assert len(rows) == 34 < sensor.MAX_MEMBER_ROWS <= 64
    assert all(r['sample_complete'] is True and r['bound_reached'] is False for r in rows)


def test_selector_is_the_req12_executor_and_transport_ab_namespace():
    # A and B share `byul-req12-<uuid4 hex>-shared`; normal/after use other groups (never selected).
    executor = (ROOT / 'src/guard/executors/kubernetes_request_attempts.py').read_text()
    assert 'rid="byul-req12-"+token+"-"+group' in executor
    assert 'group="normal" if case.startswith("normal-") else "shared" if case in {"disconnect","replacement"} else "after"' in executor
    transport = (ROOT / 'src/guard/runtime/kubernetes_http.py').read_text()
    assert 'token=re.fullmatch(r"byul-req12-([0-9a-f]{32})-"+group,headers["X-Request-Id"])' in transport
    token = '0123456789abcdef' * 2
    for group, selected in (('shared', True), ('normal', False), ('after', False)):
        rid = ('byul-req12-' + token + '-' + group).encode()
        assert (sensor.SELECTOR.fullmatch(rid) is not None) is selected
        assert sensor.selected_header({'headers': [(b'X-Request-Id', rid)]}) is selected
    # Exactly one header: a duplicate is never selected (the base also leaves its fingerprint None).
    rid = ('byul-req12-' + token + '-shared').encode()
    assert sensor.selected_header({'headers': [(b'x-request-id', rid), (b'x-request-id', rid)]}) is False


def test_late_abort_output_never_taken_by_b_is_verified(engine):
    result = projected(engine, scenario(engine))
    late = result['late_delivery']
    assert late['missing'] == [] and late['violations'] == []
    assert result['late_delivery_verified'] is True
    assert len(late['late_outputs']) == 1 and late['late_outputs'][0]['takes'] == []
    assert late['b_delivery_takes'] and late['producer_authenticated'] is False
    # The recipient rule covers every A output: the one taken before the abort went to A.
    assert [[t['recipient'] for t in e['takes']] for e in late['a_outputs']] == [['A'], []]
    assert [e['after_anchor'] for e in late['a_outputs']] == [False, True]


def test_abort_output_handed_off_before_the_abort_row_is_still_followed(engine):
    # OutputProcessor.abort_requests makes and puts the abort output before its RETURN row, the
    # first row naming A's native request; that output taken in B's invocation stays a violation.
    processor, ca, cb = Processor(), Collector(), Collector()
    engine.keep += [processor, ca, cb]
    within(engine, 'A', lambda: processor.add_request(Request('a'), None, None, 0, ca))
    final = processor.request_states['a'].make_request_output()
    engine.keep.append(final)
    within(engine, None, lambda: ca.put(final))
    engine.observer.emit('NATIVE', {'point': 'OutputProcessor.abort_requests', 'phase': 'RETURN', 'requests': []})
    abort = engine.rows[-1]['seq']
    within(engine, 'B', lambda: processor.add_request(Request('b'), None, queue=cb))
    own = processor.request_states['b'].make_request_output()
    engine.keep.append(own)
    within(engine, None, lambda: cb.put(own))
    assert within(engine, 'B', cb.get_nowait) is own
    assert within(engine, 'B', ca.get_nowait) is final
    engine.observer.emit('CHECKPOINT', {})
    result = projected(engine, abort)
    late = result['late_delivery']
    assert late['late_outputs'] == [] and len(late['a_outputs']) == 1
    assert [v['kind'] for v in late['violations']] == ['LATE_A_OUTPUT_DELIVERED_TO_B']
    assert result['late_delivery_verified'] is False


def test_shared_native_request_id_is_not_verified_here(engine):
    abort = scenario(engine)
    result = projected(engine, abort)
    for item in result['bindings']:
        item['native_request_sha256'] = sha('a')
    delivery.project_delivery({'recordings': [{'capture': {'records': engine.rows}}]}, result)
    assert result['late_delivery']['missing'] == ['REQ12_OUTPUT_STATE_BINDING_UNAVAILABLE']
    assert result['late_delivery_verified'] is False


def test_late_abort_output_taken_in_bs_invocation_is_a_violation(engine):
    result = projected(engine, scenario(engine, violation=True))
    late = result['late_delivery']
    assert [v['kind'] for v in late['violations']] == ['LATE_A_OUTPUT_DELIVERED_TO_B']
    assert result['late_delivery_verified'] is False
    trials = [{'case_id': 'req12-disconnect', 'attempted': True, 'expected_client_close': True},
              {'case_id': 'req12-replacement', 'attempted': True, 'capture_complete': True}]
    projection = {**result, 'events': result['events'] + [
        {'recording': 0, 'seq': 99, 'native_request_sha256': sha('b'), 'point': 'OutputProcessor._finish_request',
         'phase': 'RETURN', 'monotonic_ns': 99}]}
    for item in projection['bindings']:
        item.update(pid=1, start_ticks=1)
    projection['events'][0]['monotonic_ns'] = projection['events'][0]['seq']
    activation = attempts.project_activation(projection, trials, gap=False)
    assert 'LATE_A_OUTPUT_DELIVERED_TO_B' in [v['kind'] for v in activation['activation_violations']]
    assert 'REQ12_LATE_A_OUTPUT_RECIPIENT_UNOBSERVED' not in activation['activation_missing']


def test_missing_rows_fail_closed(engine):
    abort = scenario(engine, checkpoint=False)
    result = projected(engine, abort)
    assert result['late_delivery']['missing'] == ['REQ12_OUTPUT_DELIVERY_COVERAGE_UNVERIFIED']
    assert result['late_delivery_verified'] is False
    # No member rows at all (a composite without the member): never "no late output".
    bare = {'bindings': result['bindings'], 'events': result['events']}
    rows = [r for r in engine.rows if r['event'] != sensor.EVENT]
    delivery.project_delivery({'recordings': [{'capture': {'records': rows}}]}, bare)
    assert bare['late_delivery']['missing'] == ['REQ12_OUTPUT_DELIVERY_ROWS_UNAVAILABLE']
    assert bare['late_delivery_verified'] is False
    # A late output whose hand-off row is missing.
    dropped = [r for r in engine.rows if not (r['event'] == sensor.EVENT and r['payload']['point'] == delivery.PUT
                                              and r['seq'] > abort)] + [
        {'seq': 10 ** 6, 'event': 'CHECKPOINT', 'monotonic_ns': 10 ** 6, 'payload': {}}]
    partial = {'bindings': result['bindings'], 'events': result['events']}
    delivery.project_delivery({'recordings': [{'capture': {'records': dropped}}]}, partial)
    assert 'REQ12_LATE_A_OUTPUT_HANDOFF_UNOBSERVED' in partial['late_delivery']['missing']
    # No abort anchor.
    unanchored = {'bindings': result['bindings'], 'events': []}
    delivery.project_delivery({'recordings': [{'capture': {'records': engine.rows}}]}, unanchored)
    assert unanchored['late_delivery']['missing'] == ['REQ12_LATE_ANCHOR_UNAVAILABLE']


def test_unavailable_sample_refuses_the_recording(engine):
    abort = scenario(engine)
    broken = [dict(r) for r in engine.rows]
    index = next(i for i, r in enumerate(broken) if r['event'] == sensor.EVENT and r['payload']['point'] == delivery.PUT)
    broken[index] = {**broken[index], 'payload': sensor.blank(delivery.PUT, 'RETURN', 'd' * 64, RUNTIME)}
    assert metadata.validate_row(broken[index]['payload'])['sample_complete'] is False
    result = {'bindings': projected(engine, abort)['bindings'],
              'events': [{'recording': 0, 'seq': abort, 'native_request_sha256': sha('a'),
                          'point': 'OutputProcessor.abort_requests', 'phase': 'RETURN'}]}
    delivery.project_delivery({'recordings': [{'capture': {'records': broken}}]}, result)
    assert 'REQ12_OUTPUT_DELIVERY_SAMPLE_INCOMPLETE' in result['late_delivery']['missing']
    assert result['late_delivery_verified'] is False


def test_take_in_an_unbound_invocation_is_not_verified(engine):
    abort = scenario(engine)
    processor_rows = engine.rows
    late = next(r['payload'] for r in processor_rows if r['event'] == sensor.EVENT
                and r['payload']['point'] == delivery.PUT and r['seq'] > abort)
    take = {**late, 'point': 'RequestOutputCollector.get_nowait', 'phase': 'RETURN', 'call_sha256': 'e' * 64,
            'asgi_invocation_sha256': INVOCATION['X'], 'asgi_context_live': True, 'stored_output_sha256': None}
    metadata.validate_row(take)
    rows = processor_rows[:-1] + [{'seq': len(processor_rows) - 1, 'event': sensor.EVENT, 'monotonic_ns': 0,
                                   'payload': take},
                                  {'seq': len(processor_rows), 'event': 'CHECKPOINT', 'monotonic_ns': 0, 'payload': {}}]
    result = projected(engine, abort)
    delivery.project_delivery({'recordings': [{'capture': {'records': rows}}]}, result)
    assert 'REQ12_LATE_A_OUTPUT_RECIPIENT_UNBOUND' in result['late_delivery']['missing']
    assert result['late_delivery']['violations'] == [] and result['late_delivery_verified'] is False


class BacklogCollector(Collector):
    """The 0.33.0 StreamingInputOutputCollector shape (streaming-input requests only): after a chunk boundary
    an output is parked in a backlog without the base put, and a take moves it into `output` directly. Its
    own methods are not wrapped; the base methods it calls through super() are."""
    def __init__(self):
        super().__init__()
        self.backlog, self.boundary = [], False

    def put(self, output):
        if self.backlog or self.boundary:
            self.backlog.append(output)
            return
        super().put(output)

    def get_nowait(self):
        output = super().get_nowait()
        if self.backlog:
            self.output = self.backlog.pop(0)
        return output


def test_an_output_handed_over_through_a_streaming_input_backlog_fails_closed(engine):
    processor, ca, cb = Processor(), BacklogCollector(), Collector()
    engine.keep += [processor, ca, cb]
    within(engine, 'A', lambda: processor.add_request(Request('a'), None, None, 0, ca))
    state = processor.request_states['a']
    first, parked = state.make_request_output(), state.make_request_output()
    engine.keep += [first, parked]
    within(engine, None, lambda: ca.put(first))
    ca.boundary = True
    within(engine, None, lambda: ca.put(parked))
    assert within(engine, 'A', ca.get_nowait) is first
    assert within(engine, 'A', ca.get_nowait) is parked
    engine.observer.emit('NATIVE', {'point': 'OutputProcessor.abort_requests', 'phase': 'RETURN', 'requests': []})
    abort = engine.rows[-1]['seq']
    within(engine, 'B', lambda: processor.add_request(Request('b'), None, queue=cb))
    own = processor.request_states['b'].make_request_output()
    engine.keep.append(own)
    within(engine, None, lambda: cb.put(own))
    assert within(engine, 'B', cb.get_nowait) is own
    engine.observer.emit('CHECKPOINT', {})
    rows = delivered(engine)
    # Both takes are observed through the wrapped base method; the parked output has no put row.
    assert [r['point'].rsplit('.', 1)[1] for r in rows if r['asgi_invocation_sha256'] == INVOCATION['A']
            and r['point'] in sensor.TAKES] == ['get_nowait', 'get_nowait']
    assert len([r for r in rows if r['point'] == delivery.PUT]) == 2
    result = projected(engine, abort)
    late = result['late_delivery']
    # Never read as delivered (or as a violation): the hand-off is unobserved and REQ-12 fails closed.
    assert 'REQ12_LATE_A_OUTPUT_HANDOFF_UNOBSERVED' in late['missing']
    assert late['violations'] == [] and result['late_delivery_verified'] is False


def test_row_contract_rejects_text_and_inconsistent_rows():
    good = {'schema': sensor.SCHEMA, 'point': delivery.MAKE, 'phase': 'RETURN', 'call_sha256': 'a' * 64,
            'asgi_request_sha256': None, 'asgi_invocation_sha256': None, 'asgi_context_live': False,
            'collector_sha256': None, 'state_sha256': 'b' * 64, 'output_sha256': 'c' * 64,
            'stored_output_sha256': None, 'output_present': True, 'sample_complete': True,
            'bound_reached': False, 'observer_runtime': 'cpython-3.12.3'}
    assert metadata.validate_row(dict(good))
    for change in ({'output_sha256': 'EXAMPLE_PRIVATE_OUTPUT'}, {'text': 'x'}, {'phase': 'CALL'},
                   {'stored_output_sha256': 'd' * 64}, {'state_sha256': None},
                   {'asgi_context_live': True}, {'sample_complete': False}, {'bound_reached': True},
                   {'bound_reached': None}):
        with pytest.raises(ValueError):
            metadata.validate_row({**good, **change})
