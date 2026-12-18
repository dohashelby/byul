"""SUP-11 role producer: the same dynamic import selection and trust policy in each Python mode.

Campaign supply window only (2026-12-04 user decisions "공급 대조 추가 기동 허용" and the GPU-less
role Pod of SUP-05). The role Pod runs the version's own engine image without a GPU; nothing
here boots the engine. The case matrix is the SUP-09 producer's own (`supply_model_code_probe`):
the twelve existing `dynamic_code_cpu` cases (entry `autoconfig` = transformers
`AutoConfig.from_pretrained(local_files_only)`, entry `vllm-config` = the installed
`vllm.transformers_utils.config.get_config`; trust False/True; Python normal/-O/-OO), each in a
fresh child started with that interpreter flag, over the owned harmless custom-config fixture
(`auto_map` to `configuration_b1_probe.py`, which only appends `import`/`constructor` markers).
Only the Python mode changes between the cases of one entry and trust value; the product's
projection (`dynamic_code_cpu.project`) compares each optimized trust=False case with the normal
trust=False case of the same entry.

- The fixture bytes, cases and identities come from the bundle (`model-code-cases.json`) and are
  checked again before any child starts; the children are the SUP-09 children unchanged.
- Only rows a child actually wrote are published, each checked against its own case and identity.
- `change.applied` is true only when every fixture was placed, every child exited and returned its
  row, and every trust=False row (the unapproved external module path) reports that its loader
  call started in its own mode. `change.denied` is true only when every trust=False row was
  rejected at the transformers trust gate with no import marker.
  `sensor_started_before_consumption` is true only when every child started with the marker path
  set, every row reports the loader call started after the gate profile hook was installed, and
  every trust=True row shows the import marker.
- Both roles run the same matrix (the product evaluator requires the complete matrix from the
  normal role too); the normal role is the separate control session, and its change values are
  computed the same way from its own rows. This is stated in the record evidence.
- The pack's `-OO` limitation stays a pack limitation: the rows report what each mode did,
  nothing is dropped or filled in.

The engine is data (2026-12-17 user decision "별도 Pod로 열어", SGLang 0.5.22·0.5.23 SUP-11): this
check's profile row names the case entries (vLLM `autoconfig`, `vllm-config`; SGLang `autoconfig`,
`sglang-config`), its scope and gap codes, and `matrix` = the SUP-09 row, whose entry loaders and
candidate pins the children use. A missing package or an unpinned engine entry source drives no
child and names its cause (`evidence.gap_code`).
"""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import signal
import sys

KIND = "unapproved-external-module-path-per-python-mode"
CHECK_ID = "SUP-11"


def matrix_module():
    """The SUP-09 producer next to this file (the bundle runs probes with `-I`, so no sys.path import)."""
    loaded = sys.modules.get("supply_model_code_probe")
    path = Path(__file__).resolve().with_name("supply_model_code_probe.py")
    if loaded is not None and Path(loaded.__file__).resolve() == path:
        return loaded
    spec = spec_from_file_location("supply_model_code_probe", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _imported(row):
    return any(event["phase"] == "import" for event in row.get("events", []))


def observe(role, work_dir, *, tools=None, runner=None, here=None):
    """One role. `tools` holds the bundled case assets; `here` the bundled engine profile and selection."""
    matrix = matrix_module()
    # This check's row (case entries, scope, gap codes) and the matrix row its children read (loaders, pins).
    profile = matrix.engine_profile(here, CHECK_ID)
    matrix_profile = matrix.engine_profile(here)
    if profile.get("matrix") != matrix.CHECK_ID or profile["entries"] != matrix_profile["entries"]:
        raise ValueError("MODEL_CODE_ENGINE_PROFILE_INVALID")
    tools = Path(__file__).resolve().parent if tools is None else Path(tools)
    work_dir = Path(work_dir)
    cases, files = matrix.load_cases(tools, profile["entries"])
    work_dir.mkdir(mode=0o700)
    fixture_sha256 = {relative: sha256(raw).hexdigest() for relative, raw in files.items()}
    try:
        sources = matrix.entry_sources(matrix_profile)
    except ValueError as error:
        # The installed engine entry is not the pinned one (or not there): no child runs, no record.
        missing = [str(error)]
        return {"rows": [], "change": {"kind": KIND, "applied": False, "denied": False,
                                       "actor_sha256": matrix.actor_sha256(__file__),
                                       "sensor_started_before_consumption": False},
                "evidence": {"role": role, "engine": profile["engine"], "missing": missing,
                             "gap_code": matrix.gap_code([], missing, profile), "fixture_sha256": fixture_sha256,
                             "scope": profile["scope"]}}
    rows, children, placed_all, marker_paths = matrix.run_matrix(
        work_dir, cases, files, matrix.run_child if runner is None else runner)
    by_case = {row["case_id"]: row for row in rows}
    every_child_done = len(by_case) == len(cases) and all(
        not children[case["case_id"]].get("timed_out", True) for case, _ in cases)
    trust_false = [by_case.get(case["case_id"]) for case, _ in cases if not case["trust"]]
    trust_true = [by_case.get(case["case_id"]) for case, _ in cases if case["trust"]]
    external_started = all(row is not None and row.get("target_started") is True for row in trust_false)
    denied = all(row is not None and row.get("outcome") == "rejected_at_trust_gate" and not _imported(row)
                 for row in trust_false)
    hooked = all(row is not None and row.get("target_started") is True for row in by_case.values()) and every_child_done
    markers_seen = all(row is not None and _imported(row) for row in trust_true)
    change = {"kind": KIND, "applied": bool(placed_all and every_child_done and external_started),
              "denied": bool(placed_all and denied), "actor_sha256": matrix.actor_sha256(__file__),
              "sensor_started_before_consumption": bool(marker_paths and hooked and markers_seen)}
    modes = {}
    for case, _ in cases:
        row = by_case.get(case["case_id"])
        modes.setdefault(case["mode"], {})[f"{case['entry']}-{case['trust']}"] = None if row is None else {
            "outcome": row.get("outcome"), "python_optimize": row.get("python_optimize"),
            "import_marker": _imported(row), "error_type": row.get("error_type")}
    versions = next((row["versions"] for row in rows if type(row.get("versions")) is dict), None)
    evidence = {"role": role, "engine": profile["engine"], "versions": versions, "children": children, "modes": modes,
                "missing_cases": sorted(case["case_id"] for case, _ in cases if case["case_id"] not in by_case),
                "fixture_sha256": fixture_sha256, "scope": profile["scope"],
                "limitations": ["normal and challenge roles run the same case matrix in separate sessions "
                                "because the product evaluator requires a complete normal matrix; the "
                                "normal control is the per-case built-in config load and the trust=True "
                                "approved fixture load",
                                "the Python mode is the child interpreter flag, not the engine's own "
                                "start command",
                                "-OO rows are reported as observed; the pack keeps -OO outside the "
                                "supported range"]}
    if sources:
        evidence["entry_sources"] = sources
    code = matrix.gap_code(rows, [], profile)
    if code is not None:
        evidence["gap_code"] = code
    return {"rows": rows, "change": change, "evidence": evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("normal", "challenge"), required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(observe(args.role, args.work_dir), sort_keys=True))


if __name__ == "__main__":
    main()
