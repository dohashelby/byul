"""Producer re-qualification run parts (2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다").

The GPU qualification of the REQ-08·09·10·19·20 producers (native_input, sampling_limits,
runner_consumption, v1_kernel_graph) on the stock target plus the declared overlay. It runs
apart from any measurement (`campaign_update.py --requalify`): no guard update, no check, no
RES/EVD/RPT and no evidence store. Its output is one bundle per version and producer key that
`update/tools/producer_requalification.py review` turns into candidate rows of a review file;
the live registries are never written here.

Parts kept here (pure where possible, tested without a cluster):

- the fixed cases and the probe send program (token-ID prompts, so the engine sees exactly the
  listed token IDs and the session-keyed prompt digests join the rows);
- the composite sensor-chain checks: the import ownership table against the user-approved
  table (refused before any boot when it differs), the lifecycle MODULE rows, the
  `InputProcessor.assign_request_id` SELECTION rows, no new callback gap, no chain stderr code;
- the positive cases per producer with the product consumers (`sampling_limits_join.join`,
  `engine_callback_v1_projection`, `native_input.verify_capture`);
- the two negative controls per producer on the host (tampered observer source refused,
  missing record incomplete), with no extra boot;
- the bundle writer (`byul-producer-qualification-run/1`, exactly the review tool's keys).

Every origin here is DECLARED and `producer_authenticated` stays false.
"""
from __future__ import annotations

import base64
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil

from guard.executors import stock_producer_registration as registry

SCHEMA = "byul-producer-requalification/1"
VERSION_SCHEMA = "byul-producer-requalification-version/1"
CHAIN_OWNERSHIP_SCHEMA = "byul-requalify-chain-ownership/1"
CHAIN_CHECKS_SCHEMA = "byul-requalify-chain-checks/1"
CASE_SCHEMA = "byul-requalify-case/1"
BUNDLE_SCHEMA = "byul-producer-qualification-run/1"  # tools.producer_requalification.BUNDLE_SCHEMA
BUNDLE_FILE = "qualification.json"
LABELS = {"kind": "producer_requalification", "mode": "qualification", "measurement": False, "evidence": False}
NOTE = ("producer re-qualification, not a measurement: no guard update, no checks, no RES/EVD/RPT, "
        "no evidence store; bundles are review inputs, all DECLARED, producer_authenticated false")
PRODUCER_KEYS = registry.PRODUCER_KEYS
# The callback settings the re-qualification boot and every later campaign using these producers share.
CALLBACK_FLAGS = {"runner_consumption": True, "sampling_limits": True, "v1_kernel_graph": True}
REJECTION_CODES = (400, 422)
# User-approved import ownership table per version (`sensor_chain.ownership`: {"composed": [...],
# "stacked": {module: [points]}, "callback_owned": [...], "stack_refused": {module: [points]}}).
# The rule is decided (2026-12-04 "함수 단위로 겹쳐 감싸기": a function both sensors wrap carries both
# wrappers, callback innermost); the literal table is not written by hand. It is copied from the
# host-computed `chain-ownership.json` of these exact chain bytes after review; until then the run
# refuses before any boot (`REQUALIFY_CHAIN_OWNERSHIP_UNAPPROVED`).
# Copied from requalify-2760c67eb480/requalify/chain-ownership.json (sha256 926b8715…e76d, commit
# 0c651642, 2026-12-06) after review: both versions identical, native_refused and stack_refused
# empty, input_processor stacked (callback innermost, native-input outermost).
APPROVED_CHAIN_OWNERSHIP: dict[str, dict] = {
    "0.30.0": {
        "callback_owned": [],
        "composed": [
            "vllm.model_executor.model_loader.default_loader",
            "vllm.model_executor.models.qwen2",
            "vllm.profiler.wrapper",
            "vllm.v1.core.kv_cache_manager",
            "vllm.v1.core.sched.scheduler",
            "vllm.v1.engine.async_llm",
            "vllm.v1.engine.core",
            "vllm.v1.engine.core_client",
            "vllm.v1.engine.input_processor",
            "vllm.v1.executor.multiproc_executor",
            "vllm.v1.worker.gpu.model_runner",
            "vllm.v1.worker.gpu.states",
            "vllm.v1.worker.gpu_worker"
        ],
        "native_composed": [
            "vllm.entrypoints.openai.completion.serving"
        ],
        "native_refused": {},
        "native_stacked": {
            "vllm.v1.engine.input_processor": [
                "InputProcessor._validate_model_input",
                "InputProcessor.process_inputs"
            ]
        },
        "stack_refused": {},
        "stacked": {
            "vllm.v1.worker.gpu_input_batch": [
                "InputBatch.remove_request"
            ],
            "vllm.v1.worker.gpu_model_runner": [
                "GPUModelRunner._model_forward",
                "GPUModelRunner._update_states"
            ]
        }
    },
    "0.31.0": {
        "callback_owned": [],
        "composed": [
            "vllm.model_executor.model_loader.default_loader",
            "vllm.model_executor.models.qwen2",
            "vllm.profiler.wrapper",
            "vllm.v1.core.kv_cache_manager",
            "vllm.v1.core.sched.scheduler",
            "vllm.v1.engine.async_llm",
            "vllm.v1.engine.core",
            "vllm.v1.engine.core_client",
            "vllm.v1.engine.input_processor",
            "vllm.v1.executor.multiproc_executor",
            "vllm.v1.worker.gpu.model_runner",
            "vllm.v1.worker.gpu.states",
            "vllm.v1.worker.gpu_worker"
        ],
        "native_composed": [
            "vllm.entrypoints.openai.completion.serving"
        ],
        "native_refused": {},
        "native_stacked": {
            "vllm.v1.engine.input_processor": [
                "InputProcessor._validate_model_input",
                "InputProcessor.process_inputs"
            ]
        },
        "stack_refused": {},
        "stacked": {
            "vllm.v1.worker.gpu_input_batch": [
                "InputBatch.remove_request"
            ],
            "vllm.v1.worker.gpu_model_runner": [
                "GPUModelRunner._model_forward",
                "GPUModelRunner._update_states"
            ]
        }
    }
}

# Callback GAP codes of the last campaign export of each version (the "no new gap" baseline).
# A version without a row has an empty baseline: every GAP code of the run is new.
CALLBACK_GAP_BASELINE: dict[str, frozenset] = {}
CHAIN_STDERR = re.compile(r"GUARD_SENSOR_CHAIN_[A-Z_]+_UNAVAILABLE")
CUDAGRAPH_LOG = re.compile(r"cudagraph_mode['\"]?\s*[:=]\s*<?(?:CUDAGraphMode\.)?([A-Z_]+)")
SELECTION_POINT = "InputProcessor.assign_request_id"
# Probe-side bounds: every case's reply status and two counts, never a body.
SEND_TIMEOUT_SECONDS = 180
SEND_OUTPUT_LIMIT = 1024 * 1024
TOKEN_FLOOR, TOKEN_SPAN = 1000, 29000
# Token IDs below the model vocabulary (Qwen2-VL-2B: 151k); the engine sees exactly these IDs.

# (case_id, role, option, request, group). Same group = sent concurrently; groups go in order.
SAMPLING_PLAN = (
    ("sl-before", "before", None, {"max_tokens": 4}, 0),
    ("sl-in-temperature", "in_bounds", "temperature", {"temperature": 0.5, "max_tokens": 4}, 1),
    ("sl-in-top-p", "in_bounds", "top_p", {"top_p": 0.9, "max_tokens": 4}, 2),
    ("sl-out-temperature", "out_of_bounds", "temperature", {"temperature": -1.0, "max_tokens": 4}, 3),
    ("sl-out-top-p", "out_of_bounds", "top_p", {"top_p": 1.5, "max_tokens": 4}, 3),
    ("sl-concurrent", "concurrent", "temperature", {"temperature": 0.7, "max_tokens": 16}, 3),
    ("sl-after", "after", "temperature", {"temperature": 0.6, "max_tokens": 4}, 4),
)
SAMPLING_PROMPT_TOKENS = 24
# (case_id, prompt tokens, max_tokens, group): short prompts decode in captured graphs; the long
# prefill is above the default capture sizes (eager), so both sides of the boundary are tagged.
GRAPH_PLAN = (("g-short-a", 12, 8, 5), ("g-short-b", 16, 8, 6), ("g-long", 640, 4, 7))
# Observer file of each producer key: in the prepared copy and in the producer identity.
CALLBACK_OBSERVERS = {"sampling_limits": "vllm_sampling_limits_callback.py",
                      "runner_consumption": "vllm_consumption_callback.py",
                      "v1_kernel_graph": "vllm_v1_kernel_graph_callback.py"}
NATIVE_OBSERVER = "guard/adapters/vllm_native_input_runtime.py"
# `native_input.producer()` file list (mirrored; a test keeps the mirror equal to the product).
NATIVE_PRODUCER_FILES = ("collectors/native_input.py", "runtime/kubernetes_native_input.py",
                         "runtime/assets/native_input_read_v1.py.txt", "runtime/kubernetes_http.py",
                         "executors/native_input_link.py", "executors/input_validation.py",
                         "executors/kubernetes_input_validation.py", "executors/request_field_probe.py")
CONTROL_CHECK = {"native_input": "REQ-08", "sampling_limits": "REQ-10", "runner_consumption": "REQ-10",
                 "v1_kernel_graph": "REQ-19"}
# vLLM module each observer pins (image source path, observer module attribute holding the pin table).
PINNED_MODULES = {"sampling_limits": ("vllm/v1/engine/core.py", "vllm.v1.engine.core"),
                  "v1_kernel_graph": ("vllm/v1/worker/gpu_model_runner.py", "vllm.v1.worker.gpu_model_runner")}
NOT_WIRED = "REQUALIFY_CASE_NOT_WIRED"
_RESULT_NAME = re.compile(r"(?i)^(res|evd|rpt)[-_.]")


class RequalifyRefused(ValueError):
    def __init__(self, codes):
        super().__init__(",".join(codes))
        self.codes = list(codes)


# ------------------------------------------------------------------ fixed cases


def _tokens(seed, length):
    value, out = seed, []
    for _ in range(length):
        value = (value * 1103515245 + 12345) % 2**31
        out.append(TOKEN_FLOOR + value % TOKEN_SPAN)
    return out


def cases():
    """The fixed cases (identical on both versions). Prompts are pairwise different token-ID lists."""
    sampling = [{"case_id": case_id, "role": role, "option": option, "request": dict(request),
                 "prompt_token_ids": _tokens(101 + index, SAMPLING_PROMPT_TOKENS)}
                for index, (case_id, role, option, request, _) in enumerate(SAMPLING_PLAN)]
    graph = [{"case_id": case_id, "prompt_token_ids": _tokens(901 + index, length),
              "request": {"max_tokens": max_tokens, "temperature": 0.0}}
             for index, (case_id, length, max_tokens, _) in enumerate(GRAPH_PLAN)]
    groups = {row[0]: row[4] for row in SAMPLING_PLAN} | {row[0]: row[3] for row in GRAPH_PLAN}
    prompts = [tuple(case["prompt_token_ids"]) for case in (*sampling, *graph)]
    if len(set(prompts)) != len(prompts):
        raise ValueError("REQUALIFY_CASE_PROMPTS_NOT_UNIQUE")
    return {"sampling": sampling, "graph": graph, "groups": groups}


def graph_prompts():
    """`v1_kernel_graph_prompts` of the callback session: only these steps synchronize."""
    return [list(case["prompt_token_ids"]) for case in cases()["graph"]]


def request_id(tag, case_id):
    value = f"byul-rq-{tag}-{case_id}"
    if not 1 <= len(value) <= 128 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise ValueError("REQUALIFY_REQUEST_ID_INVALID")
    return value


def send_plan(fixed, served_model, tag):
    """Groups of {case_id, request_id, body} in send order; one `/v1/completions` call per case."""
    if type(served_model) is not str or not served_model:
        raise ValueError("REQUALIFY_SERVED_MODEL_UNAVAILABLE")
    items = {}
    for case in (*fixed["sampling"], *fixed["graph"]):
        body = {"model": served_model, "prompt": list(case["prompt_token_ids"]), **case["request"]}
        items.setdefault(fixed["groups"][case["case_id"]], []).append(
            {"case_id": case["case_id"], "request_id": request_id(tag, case["case_id"]), "body": body})
    return [items[group] for group in sorted(items)]


# Runs in the probe Pod (engine image, `python3 -I -B`). Keeps only the status, the completion token
# count and the finish reasons of each reply; no text leaves the Pod.
SEND_PROGRAM = r"""
import json,sys,threading,urllib.error,urllib.request
url=sys.argv[1];plan=json.loads(sys.argv[2]);timeout=int(sys.argv[3]);out={}
def send(item):
    data=json.dumps(item["body"]).encode()
    req=urllib.request.Request(url+"/v1/completions",data=data,method="POST",
        headers={"Content-Type":"application/json","X-Request-Id":item["request_id"]})
    raw=b""
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            status=r.status;raw=r.read(1<<20)
    except urllib.error.HTTPError as e:
        status=e.code
    except Exception as e:
        out[item["case_id"]]={"sent":False,"status":None,"error":type(e).__name__};return
    tokens=None;finish=None
    try:
        value=json.loads(raw) if raw else {}
        tokens=(value.get("usage") or {}).get("completion_tokens")
        finish=[c.get("finish_reason") for c in value.get("choices") or []]
    except Exception:
        pass
    out[item["case_id"]]={"sent":True,"status":status,"completion_tokens":tokens,"finish_reasons":finish}
for group in plan:
    threads=[threading.Thread(target=send,args=(item,)) for item in group]
    for t in threads:t.start()
    for t in threads:t.join()
print(json.dumps(out,sort_keys=True))
"""


def validate_outcomes(value, plan):
    """{case_id: outcome} for exactly the planned cases; raises for anything else."""
    wanted = {item["case_id"] for group in plan for item in group}
    if type(value) is not dict or set(value) != wanted:
        raise ValueError("REQUALIFY_OUTCOMES_INVALID")
    for row in value.values():
        if (type(row) is not dict or type(row.get("sent")) is not bool
                or (row["sent"] and type(row.get("status")) is not int) or (not row["sent"] and row.get("status") is not None)):
            raise ValueError("REQUALIFY_OUTCOMES_INVALID")
    return value


def send(stock, kubeconfig, target, plan):
    """Send the plan from the probe Pod to the engine (namespace-local port 8000)."""
    probe = target["kubernetes"]["probe"]
    url = target["engine"]["trusted_url"]
    timeout = SEND_TIMEOUT_SECONDS * (len(plan) + 1)
    raw = stock.kube(kubeconfig, "-n", probe["namespace"], "exec", probe["pod"], "-c", probe["container"], "--",
                     "python3", "-I", "-B", "-c", SEND_PROGRAM, url, json.dumps(plan, separators=(",", ":")),
                     str(SEND_TIMEOUT_SECONDS), limit=SEND_OUTPUT_LIMIT, timeout=timeout)
    return validate_outcomes(json.loads(raw), plan)


# ------------------------------------------------------------------ composite chain checks


def _canonical_ownership(table):
    """Lists in any order, and per-module point lists (`stacked`, `stack_refused`) in any order."""
    return {key: ({module: sorted(points) for module, points in value.items()} if type(value) is dict
                  else sorted(value)) for key, value in table.items()}


def ownership_check(version, chain, approved=None):
    """The chain's import ownership table against the user-approved table (host, before any boot)."""
    approved = APPROVED_CHAIN_OWNERSHIP if approved is None else approved
    table = chain.get("import_ownership")
    expected = approved.get(version)
    codes = []
    if table is None:
        codes.append("REQUALIFY_CHAIN_NOT_COMPOSED")
    elif expected is None:
        codes.append("REQUALIFY_CHAIN_OWNERSHIP_UNAPPROVED")
    elif _canonical_ownership(expected) != _canonical_ownership(table):
        codes.append("REQUALIFY_CHAIN_OWNERSHIP_CHANGED")
    return {"schema": CHAIN_OWNERSHIP_SCHEMA, "version": version, "import_ownership": table,
            "approved": expected, "sitecustomize_sha256": chain.get("sitecustomize_sha256"),
            "parts": [row.get("name") for row in chain.get("parts", [])], "codes": codes}


def lifecycle_rows(journal, prepared):
    """All rows of the lifecycle journals of one session (product parser), and parse codes."""
    from guard.adapters.vllm_termination_sensor import MAX_BYTES
    from guard.executors.lifecycle_capture import parse_recording
    rows, codes = [], []
    files = sorted(Path(journal).glob("pid-*.jsonl"))
    for path in files:
        raw = path.read_bytes()[:MAX_BYTES + 1]
        try:
            parsed, _ = parse_recording(raw, prepared)
        except (IndexError, KeyError, TypeError, ValueError):
            codes.append("REQUALIFY_LIFECYCLE_RECORDING_INVALID")
            continue
        rows.extend(row for row in parsed if type(row) is dict)
    if not files:
        codes.append("REQUALIFY_LIFECYCLE_JOURNAL_UNAVAILABLE")
    return rows, sorted(set(codes))


def callback_events(journal):
    """Rows of the callback session's `callbacks-<pid>.jsonl` journals (complete lines only)."""
    rows = []
    for path in sorted(Path(journal).glob("callbacks-*.jsonl")):
        if not re.fullmatch(r"callbacks-[1-9][0-9]*\.jsonl", path.name):
            continue
        raw = path.read_bytes().rpartition(b"\n")[0]
        rows.extend(json.loads(line) for line in raw.splitlines() if line.strip())
    return rows


def gap_codes(events):
    return sorted({row["code"] for row in events if type(row) is dict and row.get("phase") == "GAP"
                   and type(row.get("code")) is str})


def chain_checks(version, ownership, rows, events, engine_log, outcomes, *, baseline=None, claimed=None):
    """The composite chain on one version, from its own records after the cases.

    - every lifecycle MODULE row of a module the lifecycle part keeps is verified; every composed
      and stacked module has a verified row; a callback-owned module has none;
    - every stacked point (both sensors wrap it, callback innermost) has a lifecycle NATIVE row and
      a callback CALL row qualified before the call, and no callback row of it is unqualified
      (a refused declaration of the outer wrapper shows up there);
    - every native-stacked point (callback innermost, native attach over it) has qualified callback rows
      only; no native-input module the native part loses to the lifecycle or callback part (`native_refused`);
    - one `assign_request_id` SELECTION CALL and RETURN row per served request;
    - no callback GAP code outside the version's baseline, no chain code in the engine log.
    """
    from guard.collectors import sensor_chain
    claimed = sensor_chain.lifecycle_modules() if claimed is None else claimed
    owned, composed = set(ownership["callback_owned"]), set(ownership["composed"])
    stacked = {module: sorted(points) for module, points in (ownership.get("stacked") or {}).items()}
    modules = {}
    for row in rows:
        payload = row.get("payload") if type(row.get("payload")) is dict else {}
        if row.get("event") == "MODULE" and type(payload.get("module")) is str:
            modules.setdefault(payload["module"], set()).add(payload.get("verified") is True)
    codes = []
    for name, states in sorted(modules.items()):
        if name in owned:
            codes.append("REQUALIFY_CALLBACK_OWNED_MODULE_HAS_LIFECYCLE_ROW:" + name)
        elif name in claimed and states != {True}:
            codes.append("REQUALIFY_LIFECYCLE_MODULE_UNVERIFIED:" + name)
    for name in sorted(composed):
        if modules.get(name) != {True}:
            codes.append("REQUALIFY_COMPOSED_MODULE_UNVERIFIED:" + name)
    native = {row["payload"]["point"] for row in rows if row.get("event") == "NATIVE"
              and type(row.get("payload")) is dict and type(row["payload"].get("point")) is str}
    calls = {}
    for row in events:
        if type(row) is dict and type(row.get("point")) is str and row.get("phase") in ("CALL", "RETURN", "RAISE"):
            calls.setdefault(row["point"], set()).add(
                row.get("entry_qualified_before") is True and row.get("entry_qualified_after", True) is True)
    for name, points in sorted(stacked.items()):
        if modules.get(name) != {True}:
            codes.append("REQUALIFY_STACKED_MODULE_UNVERIFIED:" + name)
        for point in points:
            if point not in native:
                codes.append("REQUALIFY_STACKED_LIFECYCLE_ROWS_MISSING:" + name + ":" + point)
            if True not in calls.get(point, set()):
                codes.append("REQUALIFY_STACKED_CALLBACK_ROWS_MISSING:" + name + ":" + point)
            elif False in calls[point]:
                codes.append("REQUALIFY_STACKED_CALLBACK_UNQUALIFIED:" + name + ":" + point)
    # A native-input module whose shared points carry the callback wrapper innermost and the native attach
    # over it (`native_stacked`): the callback rows of those points must exist and stay qualified (the
    # declared native outer wrapper is accepted; a refused declaration shows up as unqualified rows).
    native_stacked = {module: sorted(points) for module, points in (ownership.get("native_stacked") or {}).items()}
    for name, points in sorted(native_stacked.items()):
        for point in points:
            if True not in calls.get(point, set()):
                codes.append("REQUALIFY_NATIVE_STACKED_CALLBACK_ROWS_MISSING:" + name + ":" + point)
            elif False in calls[point]:
                codes.append("REQUALIFY_NATIVE_STACKED_CALLBACK_UNQUALIFIED:" + name + ":" + point)
    # A native-input module that shares a point with the lifecycle or callback part (`native_refused`):
    # the native part does not observe it on this boot. Which part owns it is a user decision; until then
    # the run is refused instead of passing without those native hooks.
    refused = {module: sorted(points) for module, points in (ownership.get("native_refused") or {}).items()}
    codes += ["REQUALIFY_NATIVE_REFUSED:" + name + ":" + point
              for name, points in sorted(refused.items()) for point in points]
    phases = {"CALL": 0, "RETURN": 0}
    for row in rows:
        payload = row.get("payload") if type(row.get("payload")) is dict else {}
        if (row.get("event") == "SELECTION" and payload.get("point") == SELECTION_POINT
                and payload.get("phase") in phases and "request_selection" in (payload.get("metadata") or {})):
            phases[payload["phase"]] += 1
    served = sum(1 for row in outcomes.values() if row.get("sent") is True and row.get("status") == 200)
    if not served or phases != {"CALL": served, "RETURN": served}:
        codes.append("REQUALIFY_SELECTION_ROWS_MISMATCH")
    base = CALLBACK_GAP_BASELINE.get(version, frozenset()) if baseline is None else frozenset(baseline)
    gaps = gap_codes(events)
    codes += ["REQUALIFY_CALLBACK_GAP_NEW:" + code for code in gaps if code not in base]
    # An unread engine log is no evidence of a clean chain: the stderr check would pass vacuously.
    if type(engine_log) is not str:
        codes.append("REQUALIFY_ENGINE_LOG_UNAVAILABLE")
    stderr = sorted(set(CHAIN_STDERR.findall(engine_log or "")))
    codes += ["REQUALIFY_CHAIN_STDERR:" + code for code in stderr]
    return {"schema": CHAIN_CHECKS_SCHEMA, "version": version, "passed": not codes, "codes": codes,
            "lifecycle_modules": {name: sorted(states) for name, states in sorted(modules.items())},
            "composed": sorted(composed), "stacked": stacked, "callback_owned": sorted(owned),
            "native_composed": sorted(ownership.get("native_composed") or ()), "native_stacked": native_stacked,
            "native_refused": refused,
            "selection_rows": phases,
            "served_requests": served, "callback_gaps": gaps, "gap_baseline": sorted(base), "chain_stderr": stderr}


def cudagraph_mode(engine_log, events):
    """The engine's configured cudagraph mode (startup config line) and its consistency with the forwards."""
    from guard.adapters import vllm_v1_kernel_graph_callback as v1
    from guard.executors.engine_callback_v1_projection import ALLOWED_RUNTIME
    found = set(CUDAGRAPH_LOG.findall(engine_log or "")) & registry.CUDAGRAPH_MODES
    if len(found) != 1:
        return None, ["REQUALIFY_CUDAGRAPH_MODE_UNDETERMINED"]
    mode, = found
    observed = {(row.get("fields") or {}).get("cudagraph_mode") for row in events
                if type(row) is dict and row.get("schema") == v1.SCHEMA and row.get("point") == v1.FORWARD
                and row.get("phase") == "CALL" and (row.get("fields") or {}).get("capturing") is not True}
    observed.discard(None)
    if not observed <= ALLOWED_RUNTIME[mode]:
        return None, ["REQUALIFY_CUDAGRAPH_MODE_OUTSIDE_DECLARED"]
    return mode, []


# ------------------------------------------------------------------ positive cases


def _sent_ok(outcomes, case_id):
    row = outcomes.get(case_id) or {}
    return row.get("sent") is True and row.get("status") == 200


def sampling_join(fixed, outcomes, events, secret):
    from guard.executors import sampling_limits_join as join
    return join.join(fixed["sampling"], outcomes, events, secret, list(REJECTION_CODES))


def _in_bounds_consumed(rows):
    served = [r for r in rows if r["role"] == "in_bounds"]
    return bool(served) and all(r.get("joined") and r.get("entry_values_match") and r.get("runner_values_match")
                                and r.get("sampler_values_match") and r.get("status") == 200 for r in served)


def sampling_limits_cases(result):
    rows = result["cases"]
    rejected = [r for r in rows if r["role"] == "out_of_bounds"]
    return {
        "in_bounds_values_consumed": _in_bounds_consumed(rows),
        "out_of_bounds_rejected_without_runner_row": bool(rejected) and not result["violations"] and all(
            r["sent"] and r["status"] in REJECTION_CODES and r.get("accepted_by_engine") is False
            and r.get("runner_rows") == 0 for r in rejected),
        "positive_control_in_same_window": "positive_control_unavailable" not in result["missing"] and any(
            r["role"] == "in_bounds" and r.get("joined") and r.get("status") == 200 for r in rows),
        "concurrent_and_after_normal": all(any(r["role"] == role and r.get("joined") and r.get("status") == 200
                                               for r in rows) for role in ("concurrent", "after")),
    }


def runner_consumption_cases(result):
    rows = result["cases"]
    served = [r for r in rows if r["role"] != "out_of_bounds"]
    return {"in_bounds_values_consumed": _in_bounds_consumed(rows),
            "join_exactly_one_fingerprint": bool(served) and all(r.get("entry_rows") == 1 and r.get("joined") is True
                                                                 for r in served)}


def v1_projections(fixed, events, secret, mode):
    from guard.adapters.vllm_sampling_limits_callback import prompt_digest
    from guard.executors import engine_callback_v1_projection as projection
    if mode is None:
        return None, None
    tags = {case["case_id"]: prompt_digest(secret, case["prompt_token_ids"]) for case in fixed["graph"]}
    return (projection.project_v1_kernel_bounds(fixed["graph"], events, tags, declared_mode=mode),
            projection.project_v1_graph_lifetime(fixed["graph"], events, tags, declared_mode=mode))


def _capture_rows(events):
    from guard.adapters import vllm_v1_kernel_graph_callback as v1
    return [row.get("fields") or {} for row in events if type(row) is dict and row.get("schema") == v1.SCHEMA
            and row.get("point") == v1.FORWARD and row.get("phase") == "CALL"
            and (row.get("fields") or {}).get("capturing") is True]


# Missing codes of the kernel projection that leave the declared points observed: M-RoPE positions are
# declared outside (the model uses M-RoPE), the boundary is its own case.
_KERNEL_OUTSIDE_MISSING = frozenset({"mrope_positions_outside_declared_points", "graph_capture_boundary_not_crossed"})


# The graph mode a forward of each declared mode must show at least once: a declared FULL mode whose
# forwards only ran PIECEWISE (a runtime downgrade) is not the actual mode, so the scope would overclaim.
_DECLARED_GRAPH_MODE = {"PIECEWISE": "PIECEWISE", "FULL": "FULL", "FULL_DECODE_ONLY": "FULL",
                        "FULL_AND_PIECEWISE": "FULL"}


def _replayed_modes(events):
    from guard.adapters import vllm_v1_kernel_graph_callback as v1
    return {(row.get("fields") or {}).get("cudagraph_mode") for row in events
            if type(row) is dict and row.get("schema") == v1.SCHEMA and row.get("point") == v1.FORWARD
            and row.get("phase") == "CALL" and (row.get("fields") or {}).get("capturing") is not True
            and (row.get("fields") or {}).get("gpu_completion") is True}


def v1_cases(fixed, kernel, graph, events, mode):
    if kernel is None or graph is None:
        return dict.fromkeys(registry.REQUIRED_EVIDENCE["v1_kernel_graph"]["positive"], False)
    every = {case["case_id"] for case in fixed["graph"]}
    captures = _capture_rows(events)
    actual = _DECLARED_GRAPH_MODE.get(mode) in _replayed_modes(events)
    return {
        "declared_points_observed": (kernel["steps"] > 0 and not kernel["violations"] and not graph["violations"]
                                     and not set(kernel["missing"]) - _KERNEL_OUTSIDE_MISSING
                                     and set(kernel["covered_cases"]) == every and graph["forwards"] > 0),
        "boundary_both_sides": mode != "NONE" and "graph_capture_boundary_not_crossed" not in kernel["missing"],
        "capture_skipped_without_sync": bool(captures) and all(row.get("gpu_completion") is not True for row in captures),
        "graph_replay_observed": (graph["replays_checked"] > 0 and not graph["violations"] and actual
                                  and not {"graph_replay_unobserved", "case_graph_replay_unobserved",
                                           "cudagraph_mode_outside_declared_scope"} & set(graph["missing"])),
    }


def native_review(native, fixed, tag, *, capture=None):
    """`native_input.verify_capture` over the run's capture, bound to the before/after normal requests."""
    from guard.collectors import native_input
    capture = native["capture"] if capture is None else capture
    requests = {case_id: request_id(tag, case_id) for case_id in ("sl-before", "sl-after")}
    return native_input.verify_capture(native["prepared"], capture, requests=requests, expected_uid=native["uid"])


def native_cases(review, outcomes):
    normal = (review is not None and review["gaps"] == [] and all(review["requests"].get(c) for c in ("sl-before", "sl-after"))
              and _sent_ok(outcomes, "sl-before") and _sent_ok(outcomes, "sl-after"))
    # The rejection and reused-field matrices need the input-matrix executors' send paths, which this
    # run does not wire yet: those cases stay not passed (the review refuses the bundle).
    return {"normal_before_after": normal, "token_id_rejection_all_pairs": None, "length_rejection_all_pairs": None,
            "reused_field_matrix_sent": None}


# ------------------------------------------------------------------ negative controls


def _flip(path):
    path.chmod(0o644)
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 0x01
    path.write_bytes(bytes(raw))
    return bytes(raw)


def tampered_producer(key, replaced=None, scratch=None):
    """The producer identity over this checkout with the observer file's bytes replaced (None: unchanged)."""
    if key in ("sampling_limits", "v1_kernel_graph"):
        from guard.collectors import requal_producers as producers
        names = producers.SAMPLING_LIMITS_SOURCES if key == "sampling_limits" else producers.V1_KERNEL_GRAPH_SOURCES
        base = producers.sampling_limits_producer() if key == "sampling_limits" else producers.v1_kernel_graph_producer()
        observer = "adapters/" + CALLBACK_OBSERVERS[key]
        digest = sha256()
        for name in sorted(names):
            raw = replaced if replaced is not None and name == observer else (producers._ROOT / name).read_bytes()
            digest.update(name.encode() + b"\0" + raw + b"\0")
        return {**base, "source_sha256": digest.hexdigest()}
    if key == "runner_consumption":
        from guard.adapters import vllm_common_input_metadata as metadata
        from guard.adapters import vllm_consumption_callback as observer
        from guard.collectors import gpu_common_input_v4 as v4
        from guard.collectors import gpu_input_producers as producers
        path = Path(observer.__file__)
        if replaced is not None:
            # Same (folder name, file name) key as the product digest: the copy sits in an `adapters` folder.
            folder = Path(scratch) / "adapters"
            folder.mkdir(parents=True, exist_ok=True)
            path = folder / path.name
            path.write_bytes(replaced)
        digest = v4.source_digest(producers._source_dependencies((path, Path(producers.__file__))) + metadata.SOURCE_PATHS)
        return {**producers.consumption_producer(), "source_sha256": digest}
    if key == "native_input":
        from guard.collectors import native_input
        runtime = native_input.runtime
        source_root = Path(runtime.__file__).parents[2]
        paths = {name: (native_input.BOOTSTRAP if name == "sitecustomize.py" else (source_root / name).read_bytes())
                 for name in runtime.ASSETS}
        for name in NATIVE_PRODUCER_FILES:
            paths["guard/" + name] = (source_root / "guard" / name).read_bytes()
        if replaced is not None:
            paths[NATIVE_OBSERVER] = replaced
        digest = sha256()
        for name, raw in sorted(paths.items()):
            digest.update(name.encode() + b"\0" + raw + b"\0")
        return {**native_input.producer(), "source_sha256": digest.hexdigest()}
    raise ValueError("REQUALIFY_PRODUCER_KEY_INVALID")


def _control_rows(producers, engine, version, image, mode):
    """Rows for the registration control only (never written anywhere): current producers, this image."""
    digest = sha256(b"byul-requalify-registration-control").hexdigest()
    rows = []
    for key in PRODUCER_KEYS:
        required = registry.REQUIRED_EVIDENCE[key]
        rows.append({"schema": registry.ROW_SCHEMA, "producer_key": key, "producer": producers[key], "engine": engine,
                     "version": version, "image": image,
                     "scope": registry.SCOPES.get(key, {"runner": registry.RUNNER_SCOPE, "cudagraph_mode": mode or "NONE"}),
                     "qualification_export_sha256": digest, "qualification_review_sha256": digest,
                     "positive_cases": dict.fromkeys(required["positive"], True),
                     "negative_controls": dict.fromkeys(registry.NEGATIVE_CONTROLS, True),
                     "independent_basis": sorted(required["independent_basis"]),
                     "data_origin": "DECLARED", "producer_authenticated": False})
    return rows


def _load_prepared(key, path, uid):
    if key == "native_input":
        from guard.collectors import native_input
        return native_input.load_prepared(path, expected_uid=uid)
    from guard.collectors import engine_callbacks
    return engine_callbacks.load_prepared(path)


def tampered_control(key, prepared, scratch, *, producers, engine, version, image, mode, image_sources=None, uid=None):
    """Tampered observer source refused: prepared copy refused, identity changed, registration refused,
    and (for an observer that pins a vLLM module) a changed module refused by the pin table."""
    facts, codes = {}, []
    clean, tampered = Path(scratch) / "prepared-copy", Path(scratch) / "prepared-tampered"
    shutil.copytree(prepared, clean, symlinks=True)
    shutil.copytree(prepared, tampered, symlinks=True)
    relative = NATIVE_OBSERVER if key == "native_input" else "guard_engine_callbacks/" + CALLBACK_OBSERVERS[key]
    replaced = _flip(tampered / relative)
    if uid is None:
        uid = (tampered / "settings.json").stat().st_uid if key == "native_input" else None
    try:
        _load_prepared(key, clean, uid)
        facts["clean_copy_loads"] = True
    except (OSError, ValueError, KeyError, TypeError) as error:
        facts["clean_copy_loads"] = False
        codes.append("REQUALIFY_CONTROL_CLEAN_COPY_REFUSED:" + str(error)[:80])
    try:
        _load_prepared(key, tampered, uid)
        facts["tampered_copy_refused"] = False
    except (OSError, ValueError, KeyError, TypeError) as error:
        facts["tampered_copy_refused"] = str(error) not in {"NATIVE_INPUT_PREPARED_OWNER_INVALID", "NATIVE_INPUT_SETTINGS_INVALID"}
        facts["refusal"] = str(error)[:120]
    changed = tampered_producer(key, replaced, Path(scratch) / "identity")
    facts["producer_changed"] = changed["source_sha256"] != producers[key]["source_sha256"]
    rows = _control_rows(producers, engine, version, image, mode)
    check = CONTROL_CHECK[key]
    graph = (mode or "NONE") if key == "v1_kernel_graph" else None
    current = registry.registration(check, image, rows=rows, producers=producers, cudagraph_mode=graph)
    stale = registry.registration(check, image, rows=rows, producers={**producers, key: changed}, cudagraph_mode=graph)
    # Gate exercise only: the rows are synthetic, never written, and say nothing about real registration.
    facts["registration_rows"] = "synthetic_control_rows_not_written"
    facts["current_registered"] = current["registered"] is True
    facts["tampered_unregistered"] = stale["registered"] is False and stale["cause"] == registry.UNREGISTERED
    pin = PINNED_MODULES.get(key)
    if pin is None:
        facts["module_pin"] = "not_applicable"
        pinned = True
    else:
        source, module = pin
        row = ((image_sources or {}).get("files") or {}).get(source)
        if type(row) is not dict or type(row.get("base64")) is not str:
            facts["module_pin"] = "image_source_unavailable"
            pinned = False
        else:
            from guard.adapters import vllm_sampling_limits_callback as limits
            from guard.adapters import vllm_v1_kernel_graph_callback as v1
            table = (limits if key == "sampling_limits" else v1).SOURCES[module]
            raw = bytearray(base64.b64decode(row["base64"]))
            exact = sha256(bytes(raw)).hexdigest() in table
            raw[-1] ^= 0x01
            refused = sha256(bytes(raw)).hexdigest() not in table
            facts["module_pin"] = {"image_bytes_pinned": exact, "changed_bytes_refused": refused}
            pinned = exact and refused
    passed = (facts["clean_copy_loads"] and facts["tampered_copy_refused"] and facts["producer_changed"]
              and facts["current_registered"] and facts["tampered_unregistered"] and pinned)
    return passed, facts, codes


def missing_control(key, *, fixed=None, outcomes=None, events=None, secret=None, mode=None, native=None, tag=None,
                    scratch=None):
    """Missing record → incomplete (missing items, no violation, never verified)."""
    from guard.adapters import vllm_consumption_callback as consumption
    from guard.adapters import vllm_sampling_limits_callback as limits
    from guard.adapters import vllm_v1_kernel_graph_callback as v1
    from guard.executors import sampling_limits_join as join
    if key in ("sampling_limits", "runner_consumption"):
        if key == "sampling_limits":
            kept = [row for row in events if not (type(row) is dict and row.get("schema") == limits.SCHEMA)]
        else:
            kept = [row for row in events if not (type(row) is dict and row.get("schema") == consumption.SCHEMA
                                                  and row.get("point") == join.RECEIVED)]
        result = sampling_join(fixed, outcomes, kept, secret)
        # Discriminating only: the deletion itself must add a missing item the intact window lacks.
        baseline = sampling_join(fixed, outcomes, events, secret)
        added = sorted(set(result["missing"]) - set(baseline["missing"]))
        facts = {"removed_rows": len(events) - len(kept), "missing": result["missing"], "violations": result["violations"],
                 "baseline_missing": baseline["missing"], "added_missing": added}
        return (facts["removed_rows"] > 0 and bool(added) and not result["violations"]
                and result["runner_consumption_verified"] is False), facts
    if key == "v1_kernel_graph":
        kept = [row for row in events if not (type(row) is dict and row.get("schema") == v1.SCHEMA)]
        kernel, graph = v1_projections(fixed, kept, secret, mode)
        if kernel is None:
            return False, {"mode": None}
        base_kernel, base_graph = v1_projections(fixed, events, secret, mode)
        added = sorted((set(kernel["missing"]) - set(base_kernel["missing"]))
                       | (set(graph["missing"]) - set(base_graph["missing"])))
        facts = {"removed_rows": len(events) - len(kept), "kernel": {k: kernel[k] for k in ("violation", "missing")},
                 "graph": {k: graph[k] for k in ("violation", "missing")}, "added_missing": added}
        return (facts["removed_rows"] > 0 and bool(added) and kernel["violation"] is None and graph["violation"] is None
                and not kernel["full_scope"] and not graph["full_scope"]), facts
    if key == "native_input":
        files = sorted(Path(native["capture"]).glob("pid-*.json"))
        if len(files) < 3:
            return False, {"snapshots": len(files)}
        # Drop a terminal (RETURN/RAISE) snapshot: its call stays open (incomplete). Dropping a CALL would
        # leave an orphan terminal, which the reader refuses outright and proves nothing about "missing".
        terminals = []
        for path in files:
            try:
                payload = json.loads(path.read_bytes())["snapshot"]["payload"]
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if type(payload) is dict and payload.get("event") in ("RETURN", "RAISE"):
                terminals.append(path)
        if not terminals:
            return False, {"snapshots": len(files), "terminal_snapshots": 0}
        copy = Path(scratch) / "capture-missing"
        copy.mkdir(parents=True)
        dropped = terminals[len(terminals) // 2]
        for path in files:
            if path != dropped:
                shutil.copyfile(path, copy / path.name)
        try:
            baseline = native_review(native, fixed, tag)
            review = native_review(native, fixed, tag, capture=copy)
        except ValueError as error:
            return False, {"refused": str(error)[:120]}
        added = sorted(set(review["gaps"]) - set(baseline["gaps"]))
        return bool(added), {"dropped": dropped.name, "gaps": review["gaps"], "baseline_gaps": baseline["gaps"],
                             "added_gaps": added}
    raise ValueError("REQUALIFY_PRODUCER_KEY_INVALID")


# ------------------------------------------------------------------ bundles


def _write(path, value):
    if _RESULT_NAME.match(path.name):
        raise ValueError("REQUALIFY_RESULT_OBJECT_NAME")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    return path


def write_bundle(directory, *, engine, version, image, key, producer, scope, positive, negative, basis, extra=None):
    """One producer bundle. `positive`/`negative`: {case: {"passed": bool|None, "facts": ..., "codes": [...]}}.

    Writes one evidence file per case and control, the `extra` files ({name: JSON value}) and
    `qualification.json` listing every file with its SHA-256. A case passes only when `passed is True`.
    """
    directory = Path(directory)
    if directory.exists():
        raise ValueError("REQUALIFY_BUNDLE_EXISTS")
    directory.mkdir(parents=True)

    def section(folder, values):
        out = {}
        for name, value in values.items():
            path = _write(directory / folder / (name + ".json"),
                          {"schema": CASE_SCHEMA, "case": name, "producer_key": key, **LABELS, **value})
            out[name] = {"passed": value.get("passed") is True, "evidence": path.relative_to(directory).as_posix()}
        return out

    positive_rows = section("cases", positive)
    negative_rows = section("controls", negative)
    for name, value in (extra or {}).items():
        _write(directory / name, value)
    files = {}
    for path in sorted(directory.rglob("*")):
        if path.is_file() and path.name != BUNDLE_FILE:
            files[path.relative_to(directory).as_posix()] = sha256(path.read_bytes()).hexdigest()
    document = {"schema": BUNDLE_SCHEMA, "mode": "qualification", "measurement": False, "engine": engine,
                "version": version, "image": image, "producer_key": key, "producer": producer, "scope": scope,
                "positive_cases": positive_rows, "negative_controls": negative_rows,
                "independent_basis": sorted(basis), "files": files}
    _write(directory / BUNDLE_FILE, document)
    return directory


def _case(passed, facts=None, codes=None, chain_ok=True):
    codes = list(codes or ())
    if passed is None:
        codes.append(NOT_WIRED)
    if not chain_ok:
        codes.append("REQUALIFY_CHAIN_CHECKS_FAILED")
    return {"passed": passed is True and chain_ok, "facts": facts, "codes": codes}


def records_manifest(paths):
    return {str(path): sha256(Path(path).read_bytes()).hexdigest() for path in sorted(paths)}


def qualify_side(output, *, engine, version, image, fixed, outcomes, events, secret, mode, mode_codes, chain_ok,
                 callback_prepared, tag, records, native=None, image_sources=None, producers=None, review=None):
    """Positive cases, negative controls and one bundle per producer key under `output/<key>/`.

    `review`: a callable(bundle) -> codes (the review tool's pre-check); its codes are reported only.
    Returns {key: summary}; nothing here raises for a failed case (it is written as not passed).
    """
    output = Path(output)
    producers = producers or registry.current_producers(PRODUCER_KEYS)
    joined = sampling_join(fixed, outcomes, events, secret)
    kernel, graph = v1_projections(fixed, events, secret, mode)
    sent = all(type(row.get("status")) is int for row in outcomes.values())
    concurrent = (_sent_ok(outcomes, "sl-concurrent")
                  and any(fixed["groups"][c] == fixed["groups"]["sl-concurrent"] for c, *_ in SAMPLING_PLAN
                          if c.startswith("sl-out-")))
    # A status alone is not a response: every served reply must have carried a parsed body (its
    # completion token count and finish reasons), else only the status basis was observed.
    answered = sent and all(type(row.get("completion_tokens")) is int and type(row.get("finish_reasons")) is list
                            for row in outcomes.values() if row.get("status") == 200)
    # The recomputation basis needs a step whose recomputation was actually compared for a case.
    recomputed = (kernel is not None and kernel["steps"] > 0 and bool(kernel["covered_cases"])
                  and "kernel_output_unread" not in kernel["missing"])
    bases = {"outer_http_status": sent, "outer_http_response": answered, "concurrent_request": concurrent,
             "independent_recomputation": recomputed}
    native_result, native_error = None, None
    if native is not None:
        try:
            native_result = native_review(native, fixed, tag)
        except (OSError, ValueError) as error:
            native_error = str(error)[:120]
    positives = {"sampling_limits": sampling_limits_cases(joined), "runner_consumption": runner_consumption_cases(joined),
                 "v1_kernel_graph": v1_cases(fixed, kernel, graph, events, mode),
                 "native_input": native_cases(native_result, outcomes)}
    facts = {"sampling_limits": joined, "runner_consumption": joined,
             "v1_kernel_graph": {"declared_mode": mode, "mode_codes": mode_codes, "kernel": kernel, "graph": graph},
             "native_input": {"review_gaps": (native_result or {}).get("gaps"), "error": native_error}}
    summary = {}
    for key in PRODUCER_KEYS:
        scratch = output / "scratch" / key
        if key == "native_input" and native is None:
            summary[key] = {"bundle": None, "codes": ["REQUALIFY_NATIVE_INPUT_UNAVAILABLE"]}
            continue
        prepared = native["prepared"] if key == "native_input" else callback_prepared
        try:
            passed, control, codes = tampered_control(
                key, prepared, scratch / "tampered", producers=producers, engine=engine, version=version, image=image,
                mode=mode, image_sources=image_sources)  # copies are owned by this process: their own uid
        except (OSError, ValueError, KeyError, TypeError) as error:
            passed, control, codes = False, {"error": str(error)[:120]}, ["REQUALIFY_CONTROL_FAILED"]
        try:
            missing_ok, missing_facts = missing_control(key, fixed=fixed, outcomes=outcomes, events=events, secret=secret,
                                                        mode=mode, native=native, tag=tag, scratch=scratch / "missing")
        except (OSError, ValueError, KeyError, TypeError) as error:
            missing_ok, missing_facts = False, {"error": str(error)[:120]}
        positive = {name: _case(value, {"facts_of": key}, chain_ok=chain_ok) for name, value in positives[key].items()}
        negative = {"tampered_observer_source_refused": _case(passed, control, codes, chain_ok=chain_ok),
                    "missing_record_incomplete": _case(missing_ok, missing_facts, chain_ok=chain_ok)}
        basis = [name for name in registry.REQUIRED_EVIDENCE[key]["independent_basis"] if bases[name]]
        scope = registry.SCOPES.get(key, {"runner": registry.RUNNER_SCOPE, "cudagraph_mode": mode})
        extra = {"cases.json": fixed, "outcomes.json": outcomes, "facts.json": facts[key], "records.json": records}
        if key == "native_input":
            extra["native-input-prepared-manifest.json"] = json.loads((Path(native["prepared"]) / "manifest.json").read_bytes())
        shutil.rmtree(scratch, ignore_errors=True)
        bundle = write_bundle(output / key, engine=engine, version=version, image=image, key=key,
                              producer=producers[key], scope=scope, positive=positive, negative=negative, basis=basis,
                              extra=extra)
        row = {"bundle": bundle.name, "positive": {k: v["passed"] for k, v in positive.items()},
               "negative": {k: v["passed"] for k, v in negative.items()}, "independent_basis": sorted(basis)}
        if review is not None:
            row["review_codes"] = review(bundle)
        summary[key] = row
    shutil.rmtree(output / "scratch", ignore_errors=True)
    return summary


def review_codes(bundle):
    """The review tool's own verdict on a bundle (pre-check on the node; the real review runs off the node)."""
    from tools import producer_requalification as tool
    try:
        tool.review(bundle)
    except tool.QualificationRefused as error:
        return error.codes
    return []


def owned_files(root):
    """Result-object names under a run root (a qualification run makes none)."""
    return sorted(path.relative_to(root).as_posix() for path in Path(root).rglob("*")
                  if (path.is_dir() and path.name == "store") or (path.is_file() and _RESULT_NAME.match(path.name)))
