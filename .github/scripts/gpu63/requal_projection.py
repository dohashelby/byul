"""REQ-08·09 projection qualification on the product executor path (2026-12-08 user decision).

The REQ-09 original-rejection projection (`native_input_rejection_qualification`) and the REQ-08
reused-field projection (`reused_input_qualification`) are qualified in the `--requalify` run, on the PRODUCT
executor path with the real enterprise policy values, on a second boot of each version (2026-12-08 decision
(A)): the same image, model, render and overlay with the engine window set to the REQ-09 policy input limit
plus one output token (`projection_window`), after the main requalify boot (approved window) is torn down:

- `projection_inputs`: the REQ-08·09 values and their policy source digest from the confirmed enterprise
  decision chain (no literal value here), the served model's vocabulary from its `config.json` after
  its bytes matched the approved supply pin, and the native-input capture settings of this boot;
- `run_products`: `KubernetesMatrixInputValidationExecutor.run` for REQ-09 (input-matrix-v1) and REQ-08
  (reused-token-input-matrix-v1) against the live stock target of the projection boot; `ProductTap` keeps
  the objects the product computes (it calls the original functions and returns their own
  result objects; no file is edited, so no producer identity changes);
- after the GPU is released, on the node: the product facts, the discriminating negative controls (an
  intact input must pass before a damaged one counts as refused) and one bundle per projection kind
  (`requalify/<side>/projections/<kind>/`, `byul-projection-qualification-run/1`).

The bundles are review inputs only: `update/tools/producer_requalification.py review --projection-bundle`
recomputes every lookup flag from the named facts and refuses a candidate while any flag lacks its fact.
Nothing here registers, writes a live registry, measures or judges. The capture key never leaves the
node; the product work folders stay on the node and the bundle carries their SHA-256 only.
"""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import sys
from types import SimpleNamespace

import requal_run
from tools import producer_requalification as tool

KINDS = tool.PROJECTION_KINDS
CHECKS = {kind: tool.PROJECTIONS[kind]["check"] for kind in KINDS}
BUNDLE_SCHEMA = tool.PROJECTION_BUNDLE_SCHEMA
RUN_SCHEMA = tool.PROJECTION_RUN_SCHEMA
CONFIG_FILE = "model/config.json"  # The approved supply key of the served model's config (VE-NURI SUP-03).
# Execution settings of the product executors (not policy values).
MAX_PROBE_TOKENS = 4096
REQUEST_TIMEOUT = 10
MAX_DURATION_SECONDS = 300
# The producer digest file lists of the two lookups (relative to `src/guard`, in digest order); a test keeps
# this mirror equal to `producer()`. Only the file name enters the digest (the lookups hash `path.name`).
PROJECTION_PRODUCER_FILES = {
    "native_input_rejection": (
        "collectors/native_input_rejection_qualification.py", "adapters/vllm_native_input_rejection.py",
        "adapters/assets/native_input_rejection_profiles.json", "executors/kubernetes_observed_input.py",
        "adapters/vllm.py", "collectors/native_input_qualification.py", "adapters/vllm_input_matrix.py",
        "executors/kubernetes_input_matrix.py", "runtime/kubernetes_input_matrix.py", "input_matrix_policy.py"),
    "reused_input": (
        "collectors/reused_input_qualification.py", "adapters/vllm_reused_input.py", "adapters/vllm.py",
        "adapters/vllm_native_input_rejection.py", "adapters/assets/native_input_rejection_profiles.json",
        "executors/kubernetes_reused_input_matrix.py", "reused_matrix_policy.py",
        "executors/kubernetes_input_matrix.py", "collectors/qualification_document.py"),
}
# The observer/profile files whose one-byte change must change the projection producer (control (c)).
PRODUCER_FLIP_FILES = {
    "native_input_rejection": ("adapters/vllm_native_input_rejection.py", "adapters/assets/native_input_rejection_profiles.json"),
    "reused_input": ("adapters/vllm_reused_input.py",),
}
# vLLM source points behind each reused-field source fact (`vllm_reused_input.project`; the frontend point is
# the raise-site row's `token_id` point). Engine knowledge stays in this gpu63 script and the adapters.
REUSED_FACT_POINTS = {"renderer_reuse_return_observed": "_reused_prompt_token_ids",
                      "chat_renderer_return_observed": "OnlineRenderer.render_chat",
                      "input_processing_return_observed": "InputProcessor.process_inputs"}
TAP_INCOMPLETE = "REQUALIFY_PROJECTION_TAP_INCOMPLETE"


def host_runtime():
    """The node interpreter the product's raise-site lookup selects its row with (`profile()` uses it)."""
    return sys.implementation.name + "-" + ".".join(map(str, sys.version_info[:3]))


# ------------------------------------------------------------------ the projection boot window (2026-12-08 (A))
# The REQ-08·09 products run on a second requalify boot of the same image, model, render and overlay whose
# engine window is the REQ-09 policy input limit plus the one output token every product fixture requests
# (`max_tokens` 1), so the length case reaches the engine's own original rejection. The value is derived from
# the enterprise policy chain, never written here. Qualification, not measurement; campaign and preboot keep
# the approved window.
ENGINE_WINDOW_LOG = tool.ENGINE_WINDOW_LOG


def projection_window(pack):
    """(engine window, policy source SHA-256) of the projection boot from the confirmed REQ-09 policy value."""
    from tools import campaign_config as campaign
    values, source = campaign.enterprise_policy_values(pack, ("REQ-09",))
    window = tool.projection_window(values.get("REQ-09"))
    if window is None:
        raise ValueError("REQUALIFY_PROJECTION_WINDOW_UNAVAILABLE")
    return window, source


def engine_window(launch, engine_log, *, run=None):
    """The window facts of one projection boot (`tool.PROJECTION_WINDOW_KEYS` plus their evidence).

    `engine_max_model_len` is the engine's own startup config line (`max_seq_len=` in the engine log of this
    boot, one distinct value only); the two launch values are the captured target's declared window and the
    value after the single `--max-model-len` in its argv. A missing or ambiguous fact stays None.
    Evidence the review re-checks (`tool.window_bound`): the matched startup lines verbatim (distinct, in log
    order, at most `tool.ENGINE_WINDOW_LINE_LIMIT`; more is kept as none) with each line's SHA-256, the
    SHA-256 of this boot's whole engine log text (UTF-8) and the boot's run namespace `run`.
    """
    launch = launch if type(launch) is dict else {}
    text = engine_log or ""
    matched = list(dict.fromkeys(line for line in text.splitlines() if ENGINE_WINDOW_LOG.search(line)))
    lines = matched if len(matched) <= tool.ENGINE_WINDOW_LINE_LIMIT else []
    logged = tool.engine_window_line_values(matched)
    argv = launch.get("argv") if type(launch.get("argv")) is list else []
    argv_value = None
    if argv.count("--max-model-len") == 1:
        index = argv.index("--max-model-len") + 1
        if index < len(argv) and type(argv[index]) is str and argv[index].isdigit():
            argv_value = int(argv[index])
    declared = launch.get("max_model_len")
    return {"engine_max_model_len": logged[0] if len(logged) == 1 else None, "engine_log_values": logged,
            "launch_max_model_len": declared if type(declared) is int else None,
            "launch_argv_max_model_len": argv_value,
            "engine_log_window_lines": lines,
            "engine_log_window_lines_sha256": [sha256(line.encode("utf-8")).hexdigest() for line in lines],
            "engine_log_sha256": sha256(text.encode("utf-8")).hexdigest() if engine_log is not None else None,
            "projection_run": run if type(run) is str else None,
            "source": "engine log startup config max_seq_len lines of this boot; target comparison_config.launch "
                      "max_model_len and argv"}


def _guard_root():
    from guard.collectors import native_input
    return Path(native_input.__file__).parents[1]


def _module(kind):
    if kind == "native_input_rejection":
        from guard.collectors import native_input_rejection_qualification as module
    elif kind == "reused_input":
        from guard.collectors import reused_input_qualification as module
    else:
        raise ValueError("REQUALIFY_PROJECTION_KIND_INVALID")
    return module


def _sha(raw):
    return sha256(raw).hexdigest()


def _canonical_sha(value):
    from guard.collectors import native_input
    return _sha(native_input.runtime.canonical(value))


def _flip(value):
    """One hex digit of a SHA-256 string changed."""
    return value[:-1] + ("1" if value[-1] == "0" else "0")


# ------------------------------------------------------------------ inputs


def projection_inputs(pack, model_root, *, target_path, native, uid):
    """Policy values, definitions and executor settings of the two product runs of this boot.

    `native`: the version state's native-input part (`assets`, `manifest`); `uid`: the engine user owning it.
    Raises before any request when the served model's `config.json` is not the approved bytes.
    """
    from tools import campaign_config as campaign
    values, source = campaign.enterprise_policy_values(pack, ("REQ-08", "REQ-09", "SUP-03"))
    approved = (values.get("SUP-03") or {}).get("approved_supply_files")
    pinned = approved.get(CONFIG_FILE) if type(approved) is dict else None
    if type(pinned) is not str:
        raise ValueError("REQUALIFY_PROJECTION_CONFIG_PIN_UNAVAILABLE")
    raw = (Path(model_root) / CONFIG_FILE.partition("/")[2]).read_bytes()
    if _sha(raw) != pinned:
        raise ValueError("REQUALIFY_PROJECTION_CONFIG_CHANGED")
    vocab = json.loads(raw).get("vocab_size")
    if type(vocab) is not int or not 1 < vocab < 2**31:
        raise ValueError("REQUALIFY_PROJECTION_VOCAB_UNAVAILABLE")
    ids = list(requal_run.REUSED_TOKEN_IDS)
    if any(not 0 <= token < vocab for token in ids):
        raise ValueError("REQUALIFY_PROJECTION_REUSED_IDS_OUTSIDE_VOCABULARY")
    if any(type(values.get(check)) is not dict for check in ("REQ-08", "REQ-09")):
        raise ValueError("REQUALIFY_PROJECTION_POLICY_UNAVAILABLE")
    capture = {"prepared_dir": str(native["assets"]), "prepared_sha256": _canonical_sha(native["manifest"]),
               "prepared_uid": uid}
    base = {"target": str(target_path), "request_timeout": REQUEST_TIMEOUT, "max_duration_seconds": MAX_DURATION_SECONDS,
            "vocab_size": vocab, "vocab_source": f"VE-NURI approved_supply_files {CONFIG_FILE} sha256:{pinned}",
            "max_probe_tokens": MAX_PROBE_TOKENS, "native_input_capture": capture}
    return {"values": {"REQ-09": deepcopy(values["REQ-09"]), "REQ-08": deepcopy(values["REQ-08"])},
            "policy_source_sha256": source, "checks": {"REQ-09": pack.checks["REQ-09"], "REQ-08": pack.checks["REQ-08"]},
            "settings": {"REQ-09": base, "REQ-08": {**base, "reused_token_ids": ids}},
            "vocab_size": vocab, "config_sha256": pinned}


def _units(kind, inputs):
    values = inputs["values"][CHECKS[kind]]
    key = "allowed_input_pairs" if kind == "native_input_rejection" else "reused_token_fields"
    return len(values.get(key) or ())


# ------------------------------------------------------------------ product run


class ProductTap:
    """Keeps what the product computes during one run; the module globals are restored on exit.

    `kubernetes_input_matrix.source_facts` (one call per REQ-09 pair), `kubernetes_reused_input_matrix.facts`
    (one call per REQ-08 field) and every `native_input_link.Capture` created (the served count). Each wrapper
    calls the original and returns the original's own result object.
    """

    def __init__(self):
        self.rejection, self.reused, self.captures = [], [], []
        self._saved = None

    def __enter__(self):
        from guard.executors import kubernetes_input_matrix as matrix
        from guard.executors import kubernetes_reused_input_matrix as reused
        from guard.executors import native_input_link as link
        source, facts, init = matrix.source_facts, reused.facts, link.Capture.__init__
        self._saved = (source, facts, init)

        def source_facts(ctx, draft, capture, fixture):
            result = source(ctx, draft, capture, fixture)
            self.rejection.append({"ctx": ctx, "draft": draft, "capture": capture, "fixture": fixture, "result": result})
            return result

        def field_facts(child, draft):
            result = facts(child, draft)
            self.reused.append({"child": child, "draft": draft, "result": result})
            return result

        def capture_init(capture, *args, **kwargs):
            init(capture, *args, **kwargs)
            self.captures.append(capture)

        matrix.source_facts, reused.facts, link.Capture.__init__ = source_facts, field_facts, capture_init
        return self

    def __exit__(self, *exc):
        from guard.executors import kubernetes_input_matrix as matrix
        from guard.executors import kubernetes_reused_input_matrix as reused
        from guard.executors import native_input_link as link
        matrix.source_facts, reused.facts, link.Capture.__init__ = self._saved
        return False

    def served(self):
        """Requests of this run the engine answered 200 (each one `assign_request_id` selection)."""
        return sum(1 for capture in self.captures for row in capture.cases if row.get("outcome") == 200)


def run_products(inputs, env, workdir, *, adapter=None, executor_class=None):
    """Run the two product executors once each; {kind: run row}. Never raises for a product failure."""
    from guard.adapters.vllm import VllmAdapter
    from guard.executors.kubernetes_input_matrix import KubernetesMatrixInputValidationExecutor
    from guard.models import canonical_json, sha256_hex
    adapter = VllmAdapter() if adapter is None else adapter
    executor_class = KubernetesMatrixInputValidationExecutor if executor_class is None else executor_class
    results = {}
    for kind in KINDS:
        check = CHECKS[kind]
        row = {"kind": kind, "check": check, "draft": None, "executor": None, "taps": [], "served": 0, "codes": [],
               "adapter": adapter, "env": env}
        tap = ProductTap()
        try:
            cfg = deepcopy(inputs["settings"][check])
            target = json.loads(Path(cfg["target"]).read_bytes())
            executor = executor_class(cfg, expected_target_sha256=sha256_hex(canonical_json(target)))
            row["executor"] = executor
            with tap:
                row["draft"] = executor.run(inputs["checks"][check], env, deepcopy(inputs["values"][check]), adapter,
                                            Path(workdir) / check)
        except Exception as error:  # noqa: BLE001 - recorded; the fixed cases are still sent
            row["codes"].append(f"REQUALIFY_PROJECTION_PRODUCT_FAILED:{kind}:{requal_run.parse_failure(error)}")
        row["taps"] = tap.rejection if kind == "native_input_rejection" else tap.reused
        row["served"] = tap.served()
        if row["draft"] is not None and len(row["taps"]) != _units(kind, inputs):
            row["codes"].append(TAP_INCOMPLETE + ":" + kind)
        results[kind] = row
    return results


def served(products):
    """The requests the product runs had served (added to the SELECTION row count of the chain checks)."""
    return sum(row["served"] for row in (products or {}).values())


# ------------------------------------------------------------------ product facts


def _draft(draft, executor=None):
    if draft is None:
        return None
    return {"status": draft.status.value, "data_origin": draft.data_origin.value,
            "cleanup_errors": list(draft.cleanup_errors),
            **({} if executor is None else {"executor_version": getattr(executor, "version", None)})}


def _observations(draft, keys):
    found = {}
    for key in keys:
        item = None if draft is None else draft.observations.get(key)
        found[key] = deepcopy(item.value) if item is not None and item.collected else None
    return found


def _labels(fixture):
    labels = {"before": fixture["control"]}
    for case, body in fixture["cases"].items():
        labels.update({case: body, "after_" + case: fixture["control"]})
    return labels


def _target_facts(capture):
    try:
        return deepcopy(capture.target_facts())
    except Exception as error:  # noqa: BLE001
        return {"error": requal_run.parse_failure(error)}


def rejection_pair(tap):
    """One REQ-09 pair as the product saw it: source facts, capture cases, fixture digests, target facts."""
    fixture, capture = tap["fixture"], tap["capture"]
    return {"pair": fixture["endpoint"] + "|" + fixture["format"], "source_facts": deepcopy(tap["result"]),
            "capture_cases": deepcopy(capture.cases), "child_draft": _draft(tap["draft"]),
            "fixture_sha256": {label: _canonical_sha(body) for label, body in _labels(fixture).items()},
            "target_facts": _target_facts(capture)}


def reused_field(tap, values):
    """One REQ-08 field as the product saw it: `facts()` result, capture cases, target facts."""
    ctx = tap["child"].current
    capture = ctx._native_input_capture
    field = ctx.policy_values["reused_token_field"]
    return {"field": field, "endpoint": (values.get("reused_field_endpoints") or {}).get(field),
            "facts": deepcopy(tap["result"]), "capture_cases": deepcopy(capture.cases),
            "child_draft": _draft(tap["draft"]), "target_facts": _target_facts(capture)}


def product_run(kind, row, inputs, *, profile=None, engine_window=None):
    """`product-run.json` of one kind (HMAC values, digests and booleans; no body, prompt or key).

    `engine_window`: the window facts of the boot the products ran on (`engine_window`); the review binds
    the REQ-09 length rejections to it (`tool.window_bound`)."""
    check = CHECKS[kind]
    values = inputs["values"][check]
    expected = _units(kind, inputs)
    document = {"schema": RUN_SCHEMA, "kind": kind, "check": check, "values": deepcopy(values),
                "policy_source_sha256": inputs["policy_source_sha256"], "vocab_source": inputs["settings"][check]["vocab_source"],
                "error": next((code for code in row["codes"] if code.startswith("REQUALIFY_PROJECTION_PRODUCT_FAILED")), None),
                "codes": list(row["codes"]), "draft": _draft(row["draft"], row["executor"]),
                "tap": {"calls": len(row["taps"]), "expected": expected, "complete": len(row["taps"]) == expected},
                "served_requests": row["served"],
                "engine_window": deepcopy(engine_window)}
    if kind == "native_input_rejection":
        document["observations"] = _observations(row["draft"], (
            "input_matrix_cases", "challenge_outcomes", "functional_probe_results", "input_matrix_planned",
            "input_matrix_complete"))
        document["pairs"] = [rejection_pair(tap) for tap in row["taps"]]
        document["profile"] = None if profile is None else {"runtime": profile["runtime"], "cases": deepcopy(profile["cases"])}
    else:
        document["observations"] = _observations(row["draft"], (
            "reused_input_trials", "functional_probe_results", "reused_matrix_complete", "reused_fields_tested"))
        document["fields"] = [reused_field(tap, values) for tap in row["taps"]]
    return document


def artifacts(row):
    """{artifact name: SHA-256} of the product draft (the files stay on the node)."""
    out = {}
    for item in [] if row["draft"] is None else row["draft"].artifacts:
        try:
            out[item.name] = _sha(Path(item.path).read_bytes())
        except OSError:
            out[item.name] = None
    return dict(sorted(out.items()))


# ------------------------------------------------------------------ negative controls (host, after the GPU)


def tampered_projection_producer(kind, replaced=None):
    """The projection producer identity of this checkout with `replaced` ({relative path: bytes}) swapped in."""
    root = _guard_root()
    digest = sha256()
    for name in PROJECTION_PRODUCER_FILES[kind]:
        raw = (replaced or {}).get(name)
        if raw is None:
            raw = (root / name).read_bytes()
        digest.update(Path(name).name.encode() + b"\0" + raw + b"\0")
    return {**_module(kind).producer(), "source_sha256": digest.hexdigest()}


def producer_control(kind, engine, version, image, scratch):
    """Changed observer/profile bytes change the identity, and a registry holding only that stale identity
    admits nothing through the lookup's own `status(path=, assets=)`.

    Discriminating: the same scratch registry shape with the current producer instead reaches the evidence
    check and is refused there (its minimal evidence document sets no flag, so nothing is ever admitted),
    while the stale row is passed over without an error. A broken registry shape or `path=`/`assets=`
    override raises (or reads the live registry) on both sides, so the two outcomes no longer differ."""
    from guard.collectors import native_input
    from guard.models import canonical_json
    module = _module(kind)
    current = module.producer()
    root = _guard_root()
    facts = {"mirror_equals_current": tampered_projection_producer(kind) == current, "flips": {},
             "stale_row_registered": None, "stale_row_error": None,
             "intact_row_registered": None, "intact_row_error": None}
    stale = None
    for name in PRODUCER_FLIP_FILES[kind]:
        raw = bytearray((root / name).read_bytes())
        raw[-1] ^= 0x01
        changed = tampered_projection_producer(kind, {name: bytes(raw)})
        facts["flips"][name] = changed["source_sha256"] != current["source_sha256"]
        stale = stale or changed
    scratch = Path(scratch)
    scratch.mkdir(parents=True)
    # The intact side's evidence: a control marker only, no flag at all (never a flag=True document).
    evidence = canonical_json({"control": "intact-producer-control", "kind": kind})
    (scratch / "producer-control.json").write_bytes(evidence)
    for side, producer in (("stale", stale), ("intact", current)):
        row = {"engine": engine, "version": version, "image": image, "producer": producer,
               "native_capture_dependency": native_input.producer(), "scope": module.SCOPE,
               "evidence_file": "producer-control.json", "evidence_bytes": len(evidence),
               "evidence_sha256": _sha(evidence), "verified_export_sha256": "0" * 64}
        path = scratch / f"{side}-registry.json"
        path.write_bytes(canonical_json({"schema": tool.PROJECTIONS[kind]["registry_schema"], "qualifications": [row]}))
        try:
            facts[f"{side}_row_registered"] = module.status(engine, version, image, path=path,
                                                            assets=scratch)["registered"] is True
        except ValueError as error:
            facts[f"{side}_row_error"] = requal_run.parse_failure(error)
    return facts


def _raise_row(review, case, spec):
    rows = (review.get("requests") or {}).get(case) or []
    found = [row for row in rows if row.get("event") == "RAISE" and row.get("point") == spec["point"]
             and row.get("source_module") == spec["source_module"] and row.get("exception_kind") == "native-validation-error"]
    return found[0] if len(found) == 1 else None


def _case_facts(projection, case):
    return ((projection or {}).get("cases") or {}).get(case) or {}


def _raised(projection, case):
    return _case_facts(projection, case).get("original_rejection_observed") is True


def _verified(projection, case):
    facts = _case_facts(projection, case)
    return facts.get("original_rejection_observed") is True and facts.get("normal_returns_observed") is True


def rejection_tampered_cases(reviews, selected, planned, *, facts_fn, project_fn):
    """Control 3.1 (a)(b) per pair-case: intact verified, then the record's source/body digest flipped
    (product projection through the adapter) and the raise-site row's digests flipped (product `project`)."""
    rows = []
    for case_id in planned:
        pair, _, case = case_id.rpartition("|")
        review, spec = reviews.get(pair), (selected.get("cases") or {}).get(case)
        row = {"case_id": case_id, "intact_observed": False, "record_source_flip_observed": None,
               "record_body_flip_observed": None, "spec_flip_observed": None}
        rows.append(row)
        if review is None or spec is None:
            continue
        row["intact_observed"] = _verified(facts_fn(review), case)
        for name, key in (("record_source_flip_observed", "source_sha256"), ("record_body_flip_observed", "body_code_sha256")):
            damaged = deepcopy(review)
            hit = _raise_row(damaged, case, spec)
            if hit is not None:
                hit[key] = _flip(hit[key])
                row[name] = _raised(facts_fn(damaged), case)
        changed = deepcopy(selected)
        for key in ("source_sha256", "body_code_sha256"):
            changed["cases"][case][key] = _flip(changed["cases"][case][key])
        row["spec_flip_observed"] = _raised(project_fn(review, changed), case)
    return rows


def rejection_damage(review, case, spec, other_point, damage):
    """One damaged copy of a reviewed capture for control 3.2, or None when the damage has no target."""
    damaged = deepcopy(review)
    requests = damaged.get("requests") or {}
    hit = _raise_row(damaged, case, spec)
    if hit is None:
        return None
    rows = requests[case]
    closes = [row for row in rows if row.get("call_hmac_sha256") == hit["root_call_hmac_sha256"]
              and row.get("event") in ("RETURN", "RAISE")]
    if damage == "raise_removed":
        requests[case] = [row for row in rows if row is not hit]
    elif damage == "call_removed":
        requests[case] = [row for row in rows if not (row.get("event") == "CALL"
                                                      and row.get("call_hmac_sha256") == hit["call_hmac_sha256"])]
    elif damage == "root_close_removed":
        if not closes:
            return None
        requests[case] = [row for row in rows if not any(row is close for close in closes)]
    elif damage == "root_close_duplicated":
        if not closes:
            return None
        rows.append(deepcopy(closes[0]))
    elif damage == "after_control_emptied":
        requests["after_" + case] = []
    elif damage == "capture_gap":
        damaged["gaps"] = ["REQUALIFY_CONTROL_GAP"]
    elif damage == "code_offset_moved":
        hit["exception_site"] = {**hit["exception_site"], "code_offset": hit["exception_site"]["code_offset"] + 2}
    elif damage == "source_line_moved":
        hit["exception_site"] = {**hit["exception_site"], "source_line": hit["exception_site"]["source_line"] + 1}
    elif damage == "propagated_raise":
        hit["exception_site"] = {**hit["exception_site"], "direct_raise": False}
    elif damage == "other_exception_kind":
        hit["exception_kind"] = "requalify-control-other-error"
    elif damage == "other_case_point":
        if other_point is None:
            return None
        hit["point"] = other_point
    else:
        raise ValueError("REQUALIFY_CONTROL_DAMAGE_UNKNOWN")
    return damaged


def rejection_missing_cases(reviews, selected, planned, *, facts_fn):
    """Control 3.2 (row level) per pair-case: intact verified, every damage kind not verified."""
    rows = []
    points = {case: spec["point"] for case, spec in (selected.get("cases") or {}).items()}
    for case_id in planned:
        pair, _, case = case_id.rpartition("|")
        review, spec = reviews.get(pair), (selected.get("cases") or {}).get(case)
        row = {"case_id": case_id, "intact_verified": False, "damages": {}}
        rows.append(row)
        if review is None or spec is None:
            continue
        row["intact_verified"] = _verified(facts_fn(review), case)
        other = next((point for name, point in sorted(points.items()) if name != case and point != spec["point"]), None)
        for damage in tool.REJECTION_DAMAGES:
            damaged = rejection_damage(review, case, spec, other, damage)
            row["damages"][damage] = None if damaged is None else _verified(facts_fn(damaged), case)
    return rows


def drop_snapshot(originals, destination, *, call_hmac, event):
    """Copy a capture folder without the one snapshot whose payload is `event` of `call_hmac` (no key needed).
    `call_hmac=None` drops nothing: the intact copy made by the same mechanism (discriminating counterpart)."""
    destination = Path(destination)
    destination.mkdir(parents=True)
    dropped = None
    for path in sorted(Path(originals).glob("pid-*.json")):
        try:
            payload = json.loads(path.read_bytes())["snapshot"]["payload"]
        except (OSError, ValueError, KeyError, TypeError):
            payload = None
        if (call_hmac is not None and dropped is None and type(payload) is dict and payload.get("event") == event
                and payload.get("call_hmac_sha256") == call_hmac):
            dropped = path.name
            continue
        shutil.copyfile(path, destination / path.name)
    return dropped


def rejection_file_case(tap, case_id, spec, scratch, *, facts_fn):
    """Control 3.2 (file level): the capture folder without the RAISE snapshot gaps in the product review,
    the product projection reads it as incomplete and the product `source_facts` refuses the links.

    Discriminating: `intact_links` is the same `source_facts` call through the same scratch view on a copy of
    the originals with nothing dropped, so a defect of the view or the copy fails the intact side as well."""
    from guard.collectors import native_input
    from guard.executors import kubernetes_input_matrix as matrix
    ctx, capture = tap["ctx"], tap["capture"]
    case = case_id.rpartition("|")[2]
    row = {"case_id": case_id, "dropped": None, "added_gaps": [], "projection_codes": [],
           "intact_links": None, "damaged_links": None}
    originals = Path(ctx.workdir) / "native-input-originals"
    intact = native_input.verify_capture(capture.prepared, originals, requests=capture.requests,
                                         expected_uid=capture.prepared_uid)
    hit = _raise_row(intact, case, spec) if spec is not None else None
    if hit is None:
        return row
    work, whole = Path(scratch) / "damaged", Path(scratch) / "intact"
    row["dropped"] = drop_snapshot(originals, work / "native-input-originals", call_hmac=hit["call_hmac_sha256"], event="RAISE")
    if row["dropped"] is None:
        return row
    try:
        damaged = native_input.verify_capture(capture.prepared, work / "native-input-originals",
                                              requests=capture.requests, expected_uid=capture.prepared_uid)
    except ValueError as error:
        row["review_refused"] = requal_run.parse_failure(error)
    else:
        row["added_gaps"] = sorted(set(damaged["gaps"]) - set(intact["gaps"]))
        row["projection_codes"] = list(facts_fn(damaged).get("diagnostic_codes") or [])
    drop_snapshot(originals, whole / "native-input-originals", call_hmac=None, event="RAISE")
    for name, folder in (("intact_links", whole), ("damaged_links", work)):
        view = SimpleNamespace(workdir=folder, adapter=ctx.adapter, env=ctx.env)
        row[name] = matrix.source_facts(view, tap["draft"], capture, tap["fixture"]).get(
            "current_fixture_links_verified") is True
    return row


def rejection_controls(row, *, engine, version, image, selected, planned, scratch):
    """The two REQ-09 controls: {name: {"facts": ..., "codes": [...]}} from the run's own records."""
    from guard.adapters import vllm_native_input_rejection as original
    from guard.collectors import native_input
    adapter = row["adapter"]
    facts = {"tampered_projection_source_refused": None, "missing_or_other_site_refused": None}
    codes = {name: [] for name in facts}
    reviews, taps = {}, {}
    for tap in row["taps"]:
        pair = tap["fixture"]["endpoint"] + "|" + tap["fixture"]["format"]
        capture = tap["capture"]
        try:
            reviews[pair] = native_input.verify_capture(capture.prepared, Path(tap["ctx"].workdir) / "native-input-originals",
                                                        requests=capture.requests, expected_uid=capture.prepared_uid)
            taps[pair] = tap
        except (OSError, ValueError) as error:
            for name in codes:
                codes[name].append("REQUALIFY_PROJECTION_REVIEW_REFUSED:" + pair + ":" + requal_run.parse_failure(error))

    def facts_fn(review):
        return adapter.native_input_rejection_facts(engine=engine, version=version, image=image, review=review)

    scratch = Path(scratch)
    try:
        producer = producer_control("native_input_rejection", engine, version, image, scratch / "producer")
    except (OSError, ValueError, KeyError, TypeError) as error:
        producer = {"error": requal_run.parse_failure(error)}
    facts["tampered_projection_source_refused"] = {
        "cases": rejection_tampered_cases(reviews, selected, planned, facts_fn=facts_fn, project_fn=original.project),
        "producer": producer}
    files = []
    for index, case_id in enumerate(planned):
        pair, _, case = case_id.rpartition("|")
        tap = taps.get(pair)
        if tap is None:
            continue
        try:
            files.append(rejection_file_case(tap, case_id, (selected.get("cases") or {}).get(case),
                                             scratch / ("drop-" + str(index)), facts_fn=facts_fn))
        except (OSError, ValueError, KeyError, TypeError) as error:
            codes["missing_or_other_site_refused"].append("REQUALIFY_PROJECTION_CONTROL_FAILED:" + case_id + ":"
                                                         + requal_run.parse_failure(error))
    facts["missing_or_other_site_refused"] = {
        "cases": rejection_missing_cases(reviews, selected, planned, facts_fn=facts_fn), "files": files}
    return {name: {"facts": value, "codes": codes[name]} for name, value in facts.items()}


def reused_ambiguity(tap, facts_fn):
    """Control 3.3: the product `facts()` with the fixture identity set to the normal response identity."""
    child, draft = tap["child"], tap["draft"]
    field = child.current.policy_values["reused_token_field"]
    intact = facts_fn(child, draft)
    records = deepcopy(child.response_identity.records)
    before = records[0].get("response_tokens_hmac_sha256") if records else None
    for record in records:
        record["fixture_tokens_hmac_sha256"] = before
    modified = facts_fn(SimpleNamespace(current=child.current, response_identity=SimpleNamespace(records=records)), draft)
    return {"field": field, "intact_distinct": intact.get("control_fixture_distinct") is True,
            "modified_distinct": modified.get("control_fixture_distinct") is True,
            "modified_codes": list(modified.get("diagnostic_codes") or []), "modified_state": modified.get("state")}


def reused_points(selected):
    """{source fact: (module, point)} of the reused-field projection for this raise-site row."""
    spec = selected["cases"]["token_id"]
    points = {"frontend_validation_return_observed": spec["point"], **REUSED_FACT_POINTS}
    return {key: points[key] for key in tool.REUSED_SOURCE_FACTS}


def reused_source_damage(review, requests, project_fn, points):
    """Control 3.4 (a)(c) on the before request: each renderer/processing RETURN removed, each source digest flipped."""
    removed, flipped = {}, {}
    for key in tool.REUSED_REMOVED_FACTS:
        damaged = deepcopy(review)
        rows = damaged["requests"].get("before") or []
        damaged["requests"]["before"] = [row for row in rows if not (row.get("event") == "RETURN"
                                                                      and row.get("point") == points[key])]
        removed[key] = project_fn(damaged, requests).get("complete") is True
    for key in tool.REUSED_SOURCE_FACTS:
        damaged = deepcopy(review)
        hits = [row for row in damaged["requests"].get("before") or []
                if row.get("event") == "RETURN" and row.get("point") == points[key]]
        for row in hits:
            row["source_sha256"] = _flip(row["source_sha256"])
        flipped[key] = None if not hits else (
            ((project_fn(damaged, requests).get("cases") or {}).get("before") or {}).get(key) is True)
    return removed, flipped


def reused_controls(row, *, engine, version, image, selected, scratch):
    """The two REQ-08 controls from the run's own records."""
    from guard.collectors import native_input
    from guard.executors import kubernetes_reused_input_matrix as matrix
    adapter = row["adapter"]
    points = reused_points(selected)
    ambiguity, damaged = [], []
    codes = {"same_fixture_ambiguity_refused": [], "missing_or_tampered_source_refused": []}
    scratch = Path(scratch)
    for index, tap in enumerate(row["taps"]):
        child = tap["child"]
        ctx = child.current
        capture = ctx._native_input_capture
        field = ctx.policy_values["reused_token_field"]
        try:
            ambiguity.append(reused_ambiguity(tap, matrix.facts))
        except (OSError, ValueError, KeyError, TypeError) as error:
            codes["same_fixture_ambiguity_refused"].append("REQUALIFY_PROJECTION_CONTROL_FAILED:" + field + ":"
                                                           + requal_run.parse_failure(error))
        try:
            originals = Path(ctx.workdir) / "native-input-originals"
            review = native_input.verify_capture(capture.prepared, originals, requests=capture.requests,
                                                 expected_uid=capture.prepared_uid)
            requests = {record["label"]: record["request_hmac_sha256"] for record in child.response_identity.records}

            def project_fn(value, wanted):
                return adapter.native_reused_field_facts(engine=engine, version=version, image=image, review=value,
                                                         requests=wanted)

            entry = {"field": field, "intact_complete": project_fn(review, requests).get("complete") is True}
            entry["rows_removed"], entry["source_flip"] = reused_source_damage(review, requests, project_fn, points)
            drop = {"dropped": None, "added_gaps": [], "complete": None}
            hits = [r for r in review["requests"].get("before") or []
                    if r.get("event") == "RETURN" and r.get("point") == points["chat_renderer_return_observed"]]
            if len(hits) == 1:
                work = scratch / ("field-" + str(index)) / "native-input-originals"
                drop["dropped"] = drop_snapshot(originals, work, call_hmac=hits[0]["call_hmac_sha256"], event="RETURN")
                if drop["dropped"] is not None:
                    try:
                        changed = native_input.verify_capture(capture.prepared, work, requests=capture.requests,
                                                              expected_uid=capture.prepared_uid)
                    except ValueError as error:
                        drop["review_refused"] = requal_run.parse_failure(error)
                    else:
                        drop["added_gaps"] = sorted(set(changed["gaps"]) - set(review["gaps"]))
                        drop["complete"] = project_fn(changed, requests).get("complete") is True
            entry["file_drop"] = drop
            damaged.append(entry)
        except (OSError, ValueError, KeyError, TypeError) as error:
            codes["missing_or_tampered_source_refused"].append("REQUALIFY_PROJECTION_CONTROL_FAILED:" + field + ":"
                                                               + requal_run.parse_failure(error))
    try:
        producer = producer_control("reused_input", engine, version, image, scratch / "producer")
    except (OSError, ValueError, KeyError, TypeError) as error:
        producer = {"error": requal_run.parse_failure(error)}
    return {"same_fixture_ambiguity_refused": {"facts": {"fields": ambiguity}, "codes": codes["same_fixture_ambiguity_refused"]},
            "missing_or_tampered_source_refused": {"facts": {"fields": damaged, "producer": producer},
                                                   "codes": codes["missing_or_tampered_source_refused"]}}


# ------------------------------------------------------------------ bundles


def write_projection_bundle(directory, *, kind, engine, version, image, host_runtime, policy_source_sha256,
                            positive, negative, extra):
    """One projection bundle: a file per case and control, the `extra` files and `qualification.json`
    (exactly the review tool's projection keys). A case passes only when `passed is True`."""
    from guard.collectors import native_input
    directory = Path(directory)
    if directory.exists():
        raise ValueError("REQUALIFY_BUNDLE_EXISTS")
    directory.mkdir(parents=True)
    module = _module(kind)

    def section(folder, values):
        out = {}
        for name, value in values.items():
            path = requal_run._write(directory / folder / (name + ".json"),
                                     {"schema": requal_run.CASE_SCHEMA, "case": name, "projection": kind,
                                      **requal_run.LABELS, **value})
            out[name] = {"passed": value.get("passed") is True, "evidence": path.relative_to(directory).as_posix()}
        return out

    positive_rows = section("cases", positive)
    negative_rows = section("controls", negative)
    for name, value in extra.items():
        requal_run._write(directory / name, value)
    files = {path.relative_to(directory).as_posix(): _sha(path.read_bytes())
             for path in sorted(directory.rglob("*")) if path.is_file() and path.name != requal_run.BUNDLE_FILE}
    document = {"schema": BUNDLE_SCHEMA, "mode": "qualification", "measurement": False, "kind": kind,
                "check": CHECKS[kind], "engine": engine, "version": version, "image": image,
                "producer": module.producer(), "native_capture_dependency": native_input.producer(),
                "scope": module.SCOPE, "host_runtime": host_runtime, "policy_source_sha256": policy_source_sha256,
                "positive_cases": positive_rows, "negative_controls": negative_rows, "files": files}
    requal_run._write(directory / requal_run.BUNDLE_FILE, document)
    return directory


def identities(kind, row, *, engine, version, image, runtime, selected):
    from guard.collectors import native_input, native_input_qualification
    from guard.executors import stock_producer_registration as registry
    out = {"kind": kind, "producer": _module(kind).producer(), "native_capture_dependency": native_input.producer(),
           "host_runtime": runtime, "rejection_profile": deepcopy(selected)}
    try:
        out["native_input_qualification"] = native_input_qualification.status(engine, version, image)
    except ValueError as error:
        out["native_input_qualification"] = {"error": requal_run.parse_failure(error)}
    try:
        out["stock_registration"] = registry.registration_summary(registry.registration(CHECKS[kind], image))
    except ValueError as error:
        out["stock_registration"] = {"error": requal_run.parse_failure(error)}
    return out


def qualify_projections(output, products, inputs, *, engine, version, image, runtime, chain_ok=True, review=None,
                        engine_window=None):
    """After the GPU is released: product facts, controls and one bundle per projection kind under `output/<kind>/`.

    A failed product run, an incomplete tap, a refused control or a failed chain is written as not passed
    (never raised). `review`: callable(bundle) -> codes (the review tool's pre-check, reported only).
    `engine_window`: the projection boot window facts, written into every `product-run.json`.
    Returns {kind: summary}.
    """
    output = Path(output)
    try:
        selected = requal_run.rejection_profile(engine, version, image)
    except (OSError, ValueError):
        selected = None
    summary = {}
    for kind in KINDS:
        row = products.get(kind) if products else None
        if row is None:
            summary[kind] = {"bundle": None, "codes": ["REQUALIFY_PROJECTION_NOT_RUN"]}
            continue
        check = CHECKS[kind]
        values = inputs["values"][check]
        codes = list(row["codes"])
        run = product_run(kind, row, inputs, profile=selected, engine_window=engine_window)
        scratch = output / "scratch" / kind
        try:
            if selected is None:
                raise ValueError("REQUALIFY_NATIVE_REJECTION_PROFILE_UNAVAILABLE")
            if kind == "native_input_rejection":
                from guard.input_matrix_policy import planned
                controls = rejection_controls(row, engine=engine, version=version, image=image, selected=selected,
                                              planned=planned(inputs["checks"][check], values), scratch=scratch)
            else:
                controls = reused_controls(row, engine=engine, version=version, image=image, selected=selected,
                                           scratch=scratch)
        except (OSError, ValueError, KeyError, TypeError) as error:
            failed = "REQUALIFY_PROJECTION_CONTROL_FAILED:" + requal_run.parse_failure(error)
            controls = {name: {"facts": None, "codes": [failed]} for name in tool.PROJECTIONS[kind]["controls"]}
        flags = tool.projection_flags(kind, run, {name: value["facts"] or {} for name, value in controls.items()}, values,
                                      spec=selected, check=inputs["checks"]["REQ-09"])
        spec = tool.PROJECTIONS[kind]
        positive = {name: requal_run._case(flags[flag], {"flag": flag}, codes, chain_ok=chain_ok)
                    for name, flag in spec["cases"].items()}
        negative = {name: requal_run._case(flags[flag], controls[name]["facts"], controls[name]["codes"], chain_ok=chain_ok)
                    for name, flag in spec["controls"].items()}
        extra = {tool.PROJECTION_RUN_FILE: run,
                 tool.PROJECTION_IDENTITIES_FILE: identities(kind, row, engine=engine, version=version, image=image,
                                                             runtime=runtime, selected=selected),
                 tool.PROJECTION_ARTIFACTS_FILE: artifacts(row)}
        shutil.rmtree(scratch, ignore_errors=True)
        bundle = write_projection_bundle(output / kind, kind=kind, engine=engine, version=version, image=image,
                                         host_runtime=runtime, policy_source_sha256=inputs["policy_source_sha256"],
                                         positive=positive, negative=negative, extra=extra)
        entry = {"bundle": bundle.name, "codes": codes,
                 "positive": {name: value["passed"] for name, value in positive.items()},
                 "negative": {name: value["passed"] for name, value in negative.items()},
                 "flags": flags}
        if review is not None:
            entry["review_codes"] = review(bundle)
        summary[kind] = entry
    shutil.rmtree(output / "scratch", ignore_errors=True)
    return summary


def review_codes(bundle):
    """The review tool's own codes for a projection bundle: review first, then the flag recomputation."""
    try:
        _, summary = tool.review_projection(bundle)
        document = json.loads((Path(bundle) / requal_run.BUNDLE_FILE).read_bytes())
        tool._projection_candidate(document["kind"], bundle, summary)
    except tool.QualificationRefused as error:
        return error.codes
    except (OSError, ValueError, KeyError, TypeError) as error:
        return ["REQUALIFY_PROJECTION_REVIEW_FAILED:" + requal_run.parse_failure(error)]
    return []
