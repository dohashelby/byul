"""SGLang engine-callback observer for REQ-17·REQ-18 (2026-12-18 user decision, step 3): rows, hook, records.

The observer (`adapters/sglang_engine_callback_sensor.py`) is delivered as the sensor chain's `engine_callbacks`
part next to the lifecycle overlay. Its pins are release data (`assets/sglang_callback_release_rows.json`), its
Finder delegates to the lifecycle checked loader like the overlay's ASGI hook, and its rows use the vLLM callback
envelope. EXAMPLE values and CPU fixtures only (the SGLang 0.5.22 tag source archive, small stand-in modules); no
engine, image or GPU run.
"""
from __future__ import annotations

from copy import deepcopy
import dataclasses
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from types import FunctionType, ModuleType, SimpleNamespace
from typing import Optional
import zipfile

import pytest

from guard.adapters import sglang_engine_callback_rows as rows
from guard.adapters import sglang_engine_callback_sensor as sensor
from guard.adapters import sglang_lifecycle_campaign_sensor as lifecycle_overlay
from guard.adapters import sglang_lifecycle_release_rows as lifecycle_rows
from guard.adapters import vllm_engine_callback_sensor as vllm_sensor
from guard.adapters.sglang_release_profiles import release_profile
from guard.collectors import engine_callbacks
from guard.executors import engine_callback_projection as projection

VERSIONS = ("0.5.22", "0.5.23")
SECRET = bytes(range(32))
SESSION = "a" * 32
FIXTURE = Path(__file__).parent / "fixtures/sglang0522-termination-source.zip"
COMMON, POOL, BATCH = ("sglang.srt.mem_cache.common", "sglang.srt.mem_cache.memory_pool",
                       "sglang.srt.managers.schedule_batch")
MEMBERS = {COMMON: "mem_cache/common.py", POOL: "mem_cache/memory_pool.py", BATCH: "managers/schedule_batch.py"}
TAGS = {name: "byul-cb-" + str(index) * 32 for index, name in enumerate(("barrier", "s1", "s2", "r", "b"), 1)}
CONTEXT = {"pid": 1, "fixture": True}
# The interpreter's own finders stay behind the ones a test puts first (imports keep working meanwhile).
ORIGINAL_META_PATH = tuple(sys.meta_path)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


# --- Release rows -------------------------------------------------------------------------------------


def test_the_rows_pin_the_same_module_bytes_as_the_lifecycle_rows():
    for version in VERSIONS:
        row, lifecycle = rows.row(version), lifecycle_rows.row(version)
        assert (row["commit"], row["source_commit"]) == (lifecycle["commit"], lifecycle["source_commit"])
        assert row["source_sha256"] == {name: lifecycle["source_sha256"][name] for name in MEMBERS}
        assert row["source_commit"] == release_profile(version)["source_commit"]
        assert all(image.endswith("@sha256:" + row["commit"]) for image in release_profile(version)["images"])
        assert row["targets"] == {COMMON: [sensor.MATCH], POOL: [sensor.ALLOC, sensor.FREE], BATCH: [sensor.EXTEND]}
        assert row["request_carrier"] == {"tag_body_field": "rid", "allowed_token_ids": {"field": "logit_bias", "bias": 100.0}}
        assert (row["slot_unit"], row["sampler_state_unit"]) == (rows.SLOT_UNIT, rows.SAMPLER_STATE_UNIT)
        assert row["pin_status"] == "candidate_pin"
    assert rows.row("0.5.23")["function_review"]
    with pytest.raises(ValueError, match="^SGLANG_CALLBACK_RELEASE_ROW_UNAVAILABLE$"):
        rows.row("0.5.21")


def test_the_0522_pins_are_the_tag_source_bytes_of_the_fixture_archive():
    with zipfile.ZipFile(FIXTURE) as archive:
        assert {name: _sha(archive.read(member)) for name, member in MEMBERS.items()} == rows.row("0.5.22")["source_sha256"]


def test_the_sensor_envelope_and_file_cap_are_the_vllm_callback_sensors():
    assert sensor.SCHEMA == vllm_sensor.SCHEMA and sensor.MAX_FILE_BYTES == vllm_sensor.MAX_FILE_BYTES
    assert sensor.TAG.pattern == vllm_sensor.TAG.pattern
    assert (sensor.ROOT, sensor.DATA_ROOT) == (vllm_sensor.ROOT, vllm_sensor.DATA_ROOT)


@pytest.mark.parametrize("damage", ["schema", "profile", "duplicate", "commit", "target", "missing-point", "carrier",
                                    "unit", "module"])
def test_a_malformed_rows_document_is_refused(damage):
    document = json.loads(rows.ROWS_FILE.read_bytes())
    row = document["rows"][0]
    if damage == "schema":
        document["schema"] = "other/1"
    elif damage == "profile":
        document["profile"] = lifecycle_overlay.PROFILE
    elif damage == "duplicate":
        document["rows"].append(deepcopy(row))
    elif damage == "commit":
        row["commit"] = "XYZ"
    elif damage == "target":
        row["targets"][COMMON] = ["release_kv_cache"]
    elif damage == "missing-point":
        row["targets"][POOL] = [sensor.ALLOC]
    elif damage == "carrier":
        row["request_carrier"]["allowed_token_ids"]["field"] = "rid"
    elif damage == "unit":
        row["slot_unit"] = "Slot Unit"
    else:
        row["source_sha256"]["vllm.v1.core.kv_cache_manager"] = "0" * 64
    with pytest.raises(ValueError, match="^SGLANG_CALLBACK_ROWS_INVALID$"):
        sensor.validate_rows(document)


# --- The real 0.5.22 functions qualify under the row pins -------------------------------------------------


def _source_module(name, raw, folder, points):
    """A module object holding the pinned file's own code objects for `points` (no SGLang import)."""
    path = folder / MEMBERS.get(name, name.rsplit(".", 1)[-1] + ".py").replace("/", "_")
    path.write_bytes(raw)
    module = ModuleType(name)
    module.__file__ = str(path)
    codes = {}

    def visit(code):
        codes[code.co_qualname] = code
        for child in code.co_consts:
            if type(child) is type(code):
                visit(child)
    visit(compile(raw, str(path), "exec", dont_inherit=True, optimize=0))
    for point in points:
        if "." in point:
            owner, method = point.split(".")
            cls = vars(module).setdefault(owner, type(owner, (), {"__module__": name}))
            setattr(cls, method, FunctionType(codes[point], vars(module)))
        else:
            vars(module)[point] = FunctionType(codes[point], vars(module))
    return module


def test_the_real_0522_targets_qualify_with_the_explicit_read_bound(tmp_path):
    row = rows.row("0.5.22")
    callbacks = sensor.SglangCallbacks(SESSION, SECRET, [].append, row, context_provider=lambda: CONTEXT)
    with zipfile.ZipFile(FIXTURE) as archive:
        sources = {name: archive.read(member) for name, member in MEMBERS.items()}
    # The pool and batch files are larger than the common wrapper's default 128 KiB bound.
    assert len(sources[POOL]) > 131072 and len(sources[BATCH]) > 131072
    assert max(map(len, sources.values())) <= sensor.MAX_SOURCE_BYTES
    for name, raw in sources.items():
        module = _source_module(name, raw, tmp_path, row["targets"][name])
        originals = {point: sensor._entry(module, point)[2] for point in row["targets"][name]}
        assert callbacks.instrument(module) is True
        for point, original in originals.items():
            owner, _, method = point.rpartition(".")
            current = vars(vars(module)[owner] if owner else module)[method]
            assert current is not original and current.__wrapped__ is original
    assert callbacks.observer._source_pins == row["source_sha256"]


def test_another_releases_bytes_stay_unwrapped_with_a_gap_row(tmp_path):
    sink = []
    callbacks = sensor.SglangCallbacks(SESSION, SECRET, sink.append, rows.row("0.5.23"), context_provider=lambda: CONTEXT)
    with zipfile.ZipFile(FIXTURE) as archive:
        raw = archive.read(MEMBERS[COMMON])
    module = _source_module(COMMON, raw, tmp_path, [sensor.MATCH])
    original = vars(module)[sensor.MATCH]
    assert callbacks.instrument(module) is False and vars(module)[sensor.MATCH] is original
    gap, = sink
    assert (gap["schema"], gap["phase"], gap["code"]) == (sensor.SCHEMA, "GAP", "ENGINE_CALLBACK_INSTALL_UNAVAILABLE")
    assert gap["detail_sha256"] == _sha(COMMON.encode())


# --- Stand-in engine: the observed rows, the projection input and the row budget ---------------------------

STAND_IN = {
    COMMON: b'''def match_kv_cache(req, tree_cache, token_ids=None, *, cow_mamba=False, max_prefix_len=None):
    req.prefix_len = tree_cache.get(req.cache_salt, 0)
    req.host_hit_length = 0
    return req.prefix_len
''',
    POOL: b'''class ReqToTokenPool:
    def __init__(self, size):
        self.free_slots = list(range(1, size + 1))

    def alloc(self, reqs):
        for req in reqs:
            if req.kv.req_pool_idx is None:
                req.kv.req_pool_idx = self.free_slots.pop()
        return [req.kv.req_pool_idx for req in reqs]

    def free(self, req):
        self.free_slots.append(req.kv.req_pool_idx)
        req.kv.req_pool_idx = None
''',
    BATCH: b'''STALE = set()


class SamplingInfo:
    def __init__(self, logit_bias):
        self.logit_bias = logit_bias


class ScheduleBatch:
    def __init__(self, reqs, pool):
        self.reqs = reqs
        self.pool = pool
        self.sampling_info = None

    def prepare_for_extend(self):
        self.pool.alloc(self.reqs)
        restricted = any(req.sampling_params.logit_bias for req in self.reqs)
        stale = any(req.rid in STALE for req in self.reqs)
        self.sampling_info = SamplingInfo(object() if restricted or stale else None)
''',
}
STAND_IN_POINTS = {COMMON: [sensor.MATCH], POOL: [sensor.ALLOC, sensor.FREE], BATCH: [sensor.EXTEND]}


@dataclasses.dataclass(slots=True)
class ReqKvInfo:
    req_pool_idx: Optional[int] = None


class SamplingParams:
    __slots__ = ("logit_bias",)

    def __init__(self, logit_bias=None):
        self.logit_bias = logit_bias


class Req:
    def __init__(self, rid, *, bias=None, salt=None):
        self.rid, self.cache_salt, self.prefix_len, self.host_hit_length = rid, salt, 0, 0
        self.kv, self.sampling_params = ReqKvInfo(), SamplingParams(bias)


def stand_in_row():
    return {"version": "EXAMPLE-1", "commit": "0" * 64, "source_commit": "0" * 40, "pin_status": "candidate_pin",
            "source_sha256": {name: _sha(raw) for name, raw in STAND_IN.items()},
            "targets": deepcopy(STAND_IN_POINTS), "request_carrier": rows.row("0.5.22")["request_carrier"],
            "slot_unit": rows.SLOT_UNIT, "sampler_state_unit": rows.SAMPLER_STATE_UNIT}


@pytest.fixture
def engine(tmp_path, monkeypatch):
    """Stand-in modules instrumented by one observer; `serve` sends serial requests like the cohort."""
    row = stand_in_row()
    assert sensor.validate_rows({"schema": sensor.ROWS_SCHEMA, "profile": sensor.PROFILE, "basis": "EXAMPLE",
                                 "rows": [row]})
    monkeypatch.setattr(rows, "rows", lambda: {row["version"]: row})
    sink = []
    callbacks = sensor.SglangCallbacks(SESSION, SECRET, sink.append, row, context_provider=lambda: CONTEXT)
    modules = {}
    for name, raw in STAND_IN.items():
        path = tmp_path / (name.rsplit(".", 1)[-1] + ".py")
        path.write_bytes(raw)
        module = ModuleType(name)
        module.__file__ = str(path)
        exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), vars(module))
        assert callbacks.instrument(module) is True
        modules[name] = module
    pool = modules[POOL].ReqToTokenPool(4)

    def serve(names, *, restricted=("r",), stale=(), cache=None):
        for rid in stale:
            modules[BATCH].STALE.add(TAGS[rid])
        for name in names:
            req = Req(TAGS[name], bias={"5": 100.0} if name in restricted else None, salt="salt-" + name)
            modules[COMMON].match_kv_cache(req, cache or {})
            modules[BATCH].ScheduleBatch([req], pool).prepare_for_extend()
            pool.free(req)
        return sink
    return SimpleNamespace(serve=serve, sink=sink, callbacks=callbacks, modules=modules, row=row)


ORDER = ("barrier", "s1", "s2", "r", "b")
CASES = [{"case_id": "s1", "role": "standalone", "prompt": "x"}, {"case_id": "s2", "role": "standalone", "prompt": "x"},
         {"case_id": "r", "role": "restricted", "prompt": "x", "allowed_token_ids": [5]},
         {"case_id": "b", "role": "reused", "prompt": "x"}]
CASE_TAGS = {case["case_id"]: TAGS[case["case_id"]] for case in CASES}


def test_the_rows_carry_the_tag_fingerprint_and_drop_entry_rows_except_free(engine):
    events = engine.serve(ORDER)
    assert {(row["point"], row["phase"]) for row in events} == {
        (sensor.MATCH, "RETURN"), (sensor.ALLOC, "RETURN"), (sensor.FREE, "CALL"), (sensor.EXTEND, "RETURN")}
    assert len(events) == 4 * len(ORDER)
    assert all(row["schema"] == sensor.OBSERVER_SCHEMA and row["entry_qualified_before"] is True for row in events)
    assert all(row["source_file_sha256"] == engine.row["source_sha256"][name]
               for row in events for name, points in STAND_IN_POINTS.items() if row["point"] in points)
    match = [row for row in events if row["point"] == sensor.MATCH]
    # The request ID is the session-key HMAC of the tag, exactly the executor's `tag_digest`.
    assert [row["fields"]["request_sha256"] for row in match] == [projection.tag_digest(SECRET, TAGS[n]) for n in ORDER]
    assert match[0]["fields"]["request_cache_salt_sha256"] == engine.callbacks.observer.fingerprint("salt-barrier")
    # The pool row assigned inside `prepare_for_extend` is its child call.
    by_call = {row["call_sha256"]: row for row in events}
    alloc = [row for row in events if row["point"] == sensor.ALLOC]
    assert all(by_call[row["parent_call_sha256"]]["point"] == sensor.EXTEND for row in alloc)
    # LIFO: every serial request takes the row the previous one gave back.
    assert {row["fields"]["assigned"][0]["slot"] for row in alloc} == {4}
    assert [row["fields"]["assigned"][0]["new"] for row in alloc] == [True] * len(ORDER)
    assert [row["fields"]["assigned"][0]["restricted"] for row in alloc] == [n == "r" for n in ORDER]
    frees = [row for row in events if row["point"] == sensor.FREE]
    assert [row["fields"] for row in frees] == [{"request_sha256": projection.tag_digest(SECRET, TAGS[n]), "slot": 4}
                                                for n in ORDER]
    # No value of a bias, prompt or output is kept: only flags and digests.
    assert "100.0" not in json.dumps(events) and "salt-r" not in json.dumps(events)
    assert projection.window(events, SECRET, TAGS["barrier"]) == events


def test_the_neutral_rows_bind_each_kind_with_its_units(engine):
    neutral = rows.neutral_events(engine.serve(ORDER), release="EXAMPLE-1")
    assert projection.NEUTRAL_SCHEMA == rows.NEUTRAL_SCHEMA
    assert {row["schema"] for row in neutral} == {rows.NEUTRAL_SCHEMA}
    kinds = [row["kind"] for row in neutral]
    assert kinds == ["prefix_lookup", "slot_assign", "sampler_state", "slot_release"] * len(ORDER)
    assign = [row for row in neutral if row["kind"] == "slot_assign"]
    assert {row["slot_unit"] for row in assign} == {rows.SLOT_UNIT}
    state = [row for row in neutral if row["kind"] == "sampler_state"]
    assert {row["sampler_state_unit"] for row in state} == {rows.SAMPLER_STATE_UNIT}
    assert [row["batch_restriction_in_use"] for row in state] == [n == "r" for n in ORDER]
    assert all(row["batch_peers_restricted"] is False for row in state)
    # Without a release every reviewed row's pins qualify; an unknown release is refused.
    assert rows.neutral_events(engine.sink, release=None) == neutral
    with pytest.raises(ValueError):
        rows.neutral_events(engine.sink, release="0.5.22")


def test_the_reused_row_with_the_standalone_output_completes_req18(engine):
    neutral = rows.neutral_events(engine.serve(ORDER), release="EXAMPLE-1")
    result = projection.project_neutral_slot(CASES, {"s1": "o", "s2": "o", "b": "o"}, neutral, SECRET, CASE_TAGS)
    assert result["rows"] == [{"slot_reused": True, "output_matches_standalone": True, "sampler_state_observed": True,
                               "stale_restriction_at_sampling": False}]
    assert result["violation"] is False and result["full_scope"] is True and result["missing"] == []
    assert (result["slot_unit"], result["sampler_state_unit"]) == (rows.SLOT_UNIT, rows.SAMPLER_STATE_UNIT)


def test_a_stale_restriction_in_the_reused_requests_batch_is_a_violation(engine):
    neutral = rows.neutral_events(engine.serve(ORDER, stale=("b",)), release="EXAMPLE-1")
    result = projection.project_neutral_slot(CASES, {"s1": "o", "s2": "o", "b": "o"}, neutral, SECRET, CASE_TAGS)
    assert result["rows"][0]["stale_restriction_at_sampling"] is True and result["violation"] is True


def test_the_prefix_lookups_feed_the_computed_rows_shape(engine):
    events = engine.serve(ORDER, cache={"salt-b": 32})
    neutral = rows.neutral_events(events, release="EXAMPLE-1")
    found = projection.neutral_computed_rows(neutral, SECRET, CASE_TAGS)
    assert found["b"] == [{"tokens": 32, "hashes": None, "salt": engine.callbacks.observer.fingerprint("salt-b"),
                           "media": None}]
    assert found["s1"][0]["tokens"] == 0
    assert projection.lookup_actors(neutral, SECRET, CASE_TAGS) == [engine.callbacks.observer.process_sha256]


def test_a_replaced_entry_is_written_unqualified_and_never_becomes_a_neutral_row(engine):
    engine.serve(("barrier",))
    pool_class = engine.modules[POOL].ReqToTokenPool
    wrapped = vars(pool_class)["alloc"]
    pool_class.alloc = lambda self, reqs: wrapped(self, reqs)  # Someone else's wrapper takes the slot.
    events = engine.serve(("s1",))[4:]
    alloc = [row for row in events if row["point"] == sensor.ALLOC]
    assert alloc and all(row["entry_qualified_before"] is False and row["fields"] == {} for row in alloc)
    assert "CACHE_CALLBACK_ENTRY_REPLACED" in engine.callbacks.observer.gaps
    assert not [row for row in rows.neutral_events(events, release="EXAMPLE-1") if row["kind"] == "slot_assign"]
    engine.callbacks.flush_gaps()
    assert {row["code"] for row in engine.sink if row.get("phase") == "GAP"} >= {"CACHE_CALLBACK_ENTRY_REPLACED"}


def test_a_raised_free_releases_nothing():
    pins = rows.row("0.5.22")["source_sha256"]
    base = {"schema": sensor.OBSERVER_SCHEMA, "process_sha256": "c" * 64, "entry_code_sha256": "d" * 64,
            "point": sensor.FREE, "source_file_sha256": pins[POOL], "entry_qualified_before": True}
    events = [{**base, "call_sha256": "1" * 64, "phase": "CALL", "fields": {"request_sha256": "e" * 64, "slot": 3}},
              {**base, "call_sha256": "1" * 64, "phase": "RAISE", "entry_qualified_after": True, "fields": {}},
              {**base, "call_sha256": "2" * 64, "phase": "CALL", "fields": {"request_sha256": "e" * 64, "slot": 2}}]
    released = rows.neutral_events(events, release="0.5.22")
    assert [(row["kind"], row["slot"]) for row in released] == [("slot_release", 2)]


# --- Reading only: no property or getter runs -------------------------------------------------------------


class Guarded:
    """Every attribute a snapshot might reach through a property records the access."""
    touched = []

    @property
    def rid(self):
        Guarded.touched.append("rid")
        return TAGS["b"]

    @property
    def prefix_len(self):
        Guarded.touched.append("prefix_len")
        return 7

    @property
    def kv(self):
        Guarded.touched.append("kv")
        return ReqKvInfo(3)

    @property
    def sampling_params(self):
        Guarded.touched.append("sampling_params")
        return SamplingParams({"5": 1.0})


def test_snapshots_read_plain_and_slot_fields_and_never_run_a_property():
    observer = sensor.SglangCallbackObserver(SESSION, rows.row("0.5.22"), sink=[].append, context_provider=lambda: CONTEXT)
    observer.secret = SECRET
    Guarded.touched.clear()
    request = Guarded()
    assert observer._snapshot(sensor.MATCH, (request, {}), {}, returned=True) == {
        "request_sha256": None, "request_cache_salt_sha256": None, "device_prefix_tokens": None, "host_hit_tokens": None}
    entry = observer._snapshot(sensor.ALLOC, (object(), [request]), {})
    assert entry == {"_prior": [(False, None)]}
    assigned = observer._snapshot(sensor.ALLOC, (object(), [request]), {}, None, True, entry)["assigned"]
    assert assigned == [{"request_sha256": None, "slot": None, "new": None, "restricted": None}]
    assert Guarded.touched == []
    # Plain instance fields, a slots dataclass and a slots struct are read through their member descriptors.
    plain = Req(TAGS["b"], bias={"5": 100.0})
    plain.kv.req_pool_idx = 2
    assert sensor._pool_index(plain) == (True, 2) and sensor._restricted(plain) is True
    assert sensor._restricted(Req(TAGS["b"], bias={})) is False and sensor._restricted(Req(TAGS["b"])) is False


# --- The delegating Finder ---------------------------------------------------------------------------------


class Recording:
    """A finder that answers one module with a fixed spec and records every question."""

    def __init__(self, answers):
        self.answers, self.asked = answers, []

    def find_spec(self, name, path=None, target=None):
        self.asked.append(name)
        return self.answers.get(name)


def _spec(loader):
    return SimpleNamespace(loader=loader, origin="EXAMPLE")


@pytest.fixture
def callbacks():
    return sensor.SglangCallbacks(SESSION, SECRET, [].append, rows.row("0.5.22"), context_provider=lambda: CONTEXT)


def test_the_finder_wraps_the_lifecycle_loader_and_claims_nothing_else(monkeypatch, callbacks):
    checked = SimpleNamespace(exec_module=lambda module: None)
    lifecycle = Recording({COMMON: _spec(checked)})
    finder = sensor.Finder(callbacks)
    monkeypatch.setattr(sys, "meta_path", [finder, lifecycle, *sys.meta_path])
    spec = finder.find_spec(COMMON)
    assert type(spec.loader) is sensor._Loader and spec.loader.original is checked
    # An unclaimed module is never asked for or taken: the next finders answer it themselves.
    assert finder.find_spec("sglang.srt.managers.scheduler") is None
    assert finder.find_spec(lifecycle_overlay.ASGI_MODULE) is None
    assert lifecycle.asked == [COMMON]
    # A claimed module nobody else finds stays unfound.
    assert finder.find_spec(POOL) is None


def test_the_finder_and_the_asgi_hook_share_the_meta_path_without_recursion(monkeypatch, callbacks):
    assert not set(lifecycle_overlay.HOOKED_MODULES) & callbacks.modules
    checked = SimpleNamespace(exec_module=lambda module: None)
    ours, asgi = sensor.Finder(callbacks), lifecycle_overlay._AsgiFinder(SimpleNamespace())
    for first, second in ((ours, asgi), (asgi, ours)):
        lifecycle = Recording({COMMON: _spec(checked), lifecycle_overlay.ASGI_MODULE: _spec(checked)})
        monkeypatch.setattr(sys, "meta_path", [first, second, lifecycle, *ORIGINAL_META_PATH])
        spec = ours.find_spec(COMMON)
        assert type(spec.loader) is sensor._Loader and spec.loader.original is checked
        spec = asgi.find_spec(lifecycle_overlay.ASGI_MODULE)
        assert type(spec.loader) is lifecycle_overlay._AsgiLoader and spec.loader.original is checked


def test_a_finder_asking_back_for_the_same_module_gets_none(monkeypatch, callbacks):
    ours = sensor.Finder(callbacks)
    answers = []

    class AsksBack:
        def find_spec(self, name, path=None, target=None):
            answers.append(ours.find_spec(name))
            return None

    monkeypatch.setattr(sys, "meta_path", [ours, AsksBack(), *sys.meta_path])
    assert ours.find_spec(COMMON) is None and answers == [None]


def test_the_loader_instruments_after_the_checked_execution(callbacks, monkeypatch):
    order = []
    original = SimpleNamespace(exec_module=lambda module: order.append("checked"), create_module=lambda spec: None,
                               get_filename=lambda name: "EXAMPLE")
    monkeypatch.setattr(callbacks, "instrument", lambda module: order.append("instrument") or True)
    loader = sensor._Loader(original, callbacks)
    loader.exec_module(ModuleType(COMMON))
    assert order == ["checked", "instrument"] and loader.get_filename(COMMON) == "EXAMPLE"


# --- install(): the release must be the prepared one --------------------------------------------------------


def _prepared(tmp_path, release="0.5.22"):
    root = tmp_path / "callbacks"
    manifest = engine_callbacks.prepare_assets(root, profile=sensor.PROFILE, release=release)
    return root, manifest


@pytest.fixture
def fresh(monkeypatch):
    monkeypatch.setattr(sensor, "_CALLBACKS", None)
    monkeypatch.setattr(sys, "meta_path", list(sys.meta_path))
    registered = []
    monkeypatch.setattr(sensor.atexit, "register", registered.append)
    return registered


def test_a_release_mismatch_writes_one_gap_row_and_attaches_nothing(tmp_path, monkeypatch, fresh):
    installed, code = "0.5.23", "SGLANG_CALLBACK_RELEASE_MISMATCH"
    root, manifest = _prepared(tmp_path)
    before = list(sys.meta_path)
    monkeypatch.setattr(sensor.importlib.metadata, "version", lambda name: installed)
    assert sensor.install(root, tmp_path / "data", context_provider=lambda: CONTEXT) is False
    assert sys.meta_path == before and sensor._CALLBACKS is None and fresh == []
    rows_written = [json.loads(line) for path in (tmp_path / "data" / manifest["session"]).glob("callbacks-*.jsonl")
                    for line in path.read_text().splitlines()]
    assert [(row["phase"], row["code"]) for row in rows_written] == [("GAP", code)]


def test_a_release_without_a_row_writes_one_gap_row(tmp_path, monkeypatch, fresh):
    root, manifest = _prepared(tmp_path)
    settings = json.loads((root / "settings.json").read_text())
    (root / "settings.json").write_text(json.dumps({**settings, "release": "0.5.21"}))
    monkeypatch.setattr(sensor.importlib.metadata, "version", lambda name: "0.5.21")
    assert sensor.install(root, tmp_path / "data", context_provider=lambda: CONTEXT) is False
    row, = [json.loads(line) for path in (tmp_path / "data" / manifest["session"]).glob("callbacks-*.jsonl")
            for line in path.read_text().splitlines()]
    assert row["code"] == "SGLANG_CALLBACK_RELEASE_ROW_UNAVAILABLE"


def test_the_prepared_release_installs_one_finder_first(tmp_path, monkeypatch, fresh):
    root, _ = _prepared(tmp_path)
    monkeypatch.setattr(sensor.importlib.metadata, "version", lambda name: "0.5.22")
    assert sensor.install(root, tmp_path / "data", context_provider=lambda: CONTEXT) is True
    assert type(sys.meta_path[0]) is sensor.Finder and sensor._CALLBACKS.release == "0.5.22"
    assert fresh == [sensor._CALLBACKS.flush_gaps]
    assert sensor.install(root, tmp_path / "data", context_provider=lambda: CONTEXT) is False


def test_the_shipped_package_leaves_an_unpinned_engine_running_and_records_the_gap(tmp_path):
    """The prepared package alone (no guard on the path) on a fake installed sglang whose bytes are not pinned."""
    root, manifest = _prepared(tmp_path)
    engine = tmp_path / "engine"
    package = engine / "sglang/srt/mem_cache"
    package.mkdir(parents=True)
    for folder in (engine / "sglang", engine / "sglang/srt", package):
        (folder / "__init__.py").write_text("")
    (package / "common.py").write_text("def match_kv_cache(req, tree_cache):\n    return 7\n")
    info = engine / "sglang-0.5.22.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: sglang\nVersion: 0.5.22\n")
    code = ("import sys\nsys.path[:0]=[sys.argv[1],sys.argv[2]]\n"
            "from guard_engine_callbacks import sglang_engine_callback_sensor as s\n"
            "assert s.install(sys.argv[1],sys.argv[3],context_provider=lambda:{'fixture':True})\n"
            "import sglang.srt.mem_cache.common as m\nprint(m.match_kv_cache(None, None))\n")
    done = subprocess.run([sys.executable, "-I", "-c", code, str(root), str(engine), str(tmp_path / "data")],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and done.stdout.strip() == "7", done.stderr
    row = json.loads(next((tmp_path / "data" / manifest["session"]).glob("callbacks-*.jsonl")).read_text().splitlines()[0])
    assert row["phase"] == "GAP" and row["code"] == "ENGINE_CALLBACK_INSTALL_UNAVAILABLE"
