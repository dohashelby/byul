"""Assemble the one all-selected campaign configuration that `guard update` runs.

The platform button (`BYUL_UPDATE_CONFIG`) and an operator run use the same
TOML, so no check is measured on a path the batch does not take
(2026-11-30 user decision). Per-check runs with `allowed_checks = [one check]`
are not a substitute for this configuration.

- `allowed_checks` is exactly the PLAN selection of the policy that will run,
  so the campaign never stops on `REVIEWED_ALL_SELECTED_PLAN_SCOPE_MISMATCH`.
- Every executor of a selected check whose Kubernetes implementation is
  registered for both sides' engine/version is selected as `kubernetes`.
- Checks with a reviewed normal entry get its mode in `[check_config.<CHECK>]`.
- Each side's owned workload target is written to every selected executor
  section except per-generation ones (`lifecycle_transition`).
- Operator declarations (`--sides FILE`, JSON) are merged unchanged: per-side
  executor sections, `check_config` and `run_binding` (e.g. LIF-10 `prepared`,
  OBS-01/PLT-12/OBS-11 record bindings).

It never fills a policy value, approval or missing input. A selected check whose
inputs are absent stays selected and stops with its own reason in the run.

    uv run python -m tools.campaign_config --pack packs/PACK-BASELINE \
      --policy policy.json --baseline baseline-env.json --candidate candidate-env.json \
      --baseline-target baseline-target.json --candidate-target candidate-target.json \
      --out campaign.toml
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import secrets
import tomllib

from guard.configuration import (REVIEW_ALL_SELECTED, REVIEWED_ABSENCE_CASES, REVIEWED_NORMAL_CASES, REVIEWED_NORMAL_OPTION,
                                 RETRY_NONOCCURRENCE_OPTION, SHARED_LIFECYCLE_OPTION, SHARED_LIFECYCLE_SESSION_ORDER,
                                 SUPPLY_WINDOW_BEFORE_MAIN_CHECKS, SUPPLY_WINDOW_DEFAULT_WAIT_SECONDS, SUPPLY_WINDOW_MODE,
                                 SUPPLY_WINDOW_OPTION, SUPPLY_WINDOW_PHASED_MODE, SUPPLY_WINDOW_SUPPORTED_CHECKS,
                                 reviewed_check_settings)
from guard.runtime.kubernetes_transition import MAX_TRANSITION_SECONDS
from tools.j02_run_config import SIDES, dumps_toml

# Each release runs on exactly one engine boot (2026-11-30 user decision): no
# in-release restart, redeployment or separate engine boot.
# Checks whose procedure is a restart, redeployment, fault recovery or separate
# fixture boot are outside the update scope.
RESTART_REQUIRED_CHECKS = frozenset({"LIF-05", "LIF-06", "LIF-08", "LIF-09", "LIF-11", "LIF-13", "LIF-16",
                                     "REQ-02", "REQ-21", "SUP-06"})
# Supply checks whose verdict rests on a separate boot with a changed supply
# (challenge role); a first boot alone cannot reach PASS or FAIL. SUP-13 needs a boot
# with a supplied test chat template (2026-12-01 user decision).
SUPPLY_REBOOT_CHECKS = frozenset({"LIF-02", "PLT-03", "PLT-05", "SUP-13", "SUP-15", "SUP-16"})
# Gateway, identity, credential and record-access checks belong to the runtime solution
# (2026-11-30 user decision); the update campaign does not select them. OBS-01, PLT-12 and
# REQ-05 need Gateway principals, test actors, an authoritative event producer or the
# live credential-copy inventory (2026-12-01 user decision).
RUNTIME_OWNED_CHECKS = frozenset({"OBS-01", "OBS-06", "PLT-10", "PLT-11", "PLT-12", "REQ-04", "REQ-05", "REQ-15"})
UPDATE_SCOPE_EXCLUDED = RESTART_REQUIRED_CHECKS | SUPPLY_REBOOT_CHECKS | RUNTIME_OWNED_CHECKS
# In-scope supply-comparison checks allowed an extra boot per version (2026-12-04 user
# decision, an exception to the one-boot rule above). Only these may use a later owned
# supply window; every other check keeps the single boot. `build(..., supply_window=...)`
# turns the window on explicitly; only checks with an implemented window path
# (`guard.configuration.SUPPLY_WINDOW_SUPPORTED_CHECKS`, SUP-05 first) can be named.
SUPPLY_WINDOW_CHECKS = frozenset({"LIF-01", "SUP-03", "SUP-04", "SUP-05", "SUP-07", "SUP-08", "SUP-09",
                                  "SUP-10", "SUP-11", "SUP-12"})
if SUPPLY_WINDOW_CHECKS & UPDATE_SCOPE_EXCLUDED:
    raise RuntimeError("SUPPLY_WINDOW_SCOPE_OVERLAPS_EXCLUDED_CHECKS")
if not SUPPLY_WINDOW_SUPPORTED_CHECKS <= SUPPLY_WINDOW_CHECKS:
    raise RuntimeError("SUPPLY_WINDOW_SUPPORT_OUTSIDE_DECISION")
# Need two GPUs (TP2). They stay in scope and run when the one-boot campaign
# itself starts on a multi-GPU engine; a single L4 campaign leaves them out.
SINGLE_GPU_EXCLUDED = frozenset({"REQ-14", "REQ-16"})
# Executors that bind per-generation inputs instead of one owned workload target.
PER_GENERATION_EXECUTORS = frozenset({"lifecycle_transition"})
CANDIDATE_BINDINGS = frozenset({"after_baseline", "prebound"})
ROOT = Path(__file__).resolve().parents[1]
# LIF-12 automatic-retry subjects outside the engine (2026-12-04 user decision "남은 PASS 경로 세
# 갈래를 연다"): the fictional enterprise VE-NURI declares Gateway, SDK and app retries FORBIDDEN by
# its policy (4.1 auto_retry forbidden); DECLARED, never "not applicable". The executor setting
# `retry_subjects` is a requested input file, so its bytes are part of the execution recipe hash.
RETRY_SUBJECT_DECLARATION = ROOT / "examples/virtual-enterprise-ve-nuri/retry-subject-declaration.json"
# LIF-12 runs on the engine path of the one boot: engine request assignments per
# client call (2026-11-30 user decision). Its session is the per-version shared one.
ENGINE_PATH_OPTIONS = {"LIF-12": RETRY_NONOCCURRENCE_OPTION}
ENGINE_PATH_CHECK_CONFIG = {"LIF-12": {RETRY_NONOCCURRENCE_OPTION: True,
                                       "retry_subjects": str(RETRY_SUBJECT_DECLARATION)}}
# One lifecycle session per version, read without sealing by every member but the last (decision A).
SHARED_MEMBER_CHECK_CONFIG = {cid: {SHARED_LIFECYCLE_OPTION: True} for cid in SHARED_LIFECYCLE_SESSION_ORDER[:-1]}
# The campaign guard runs as root on the GPU node itself (campaign_local_run.sh systemd unit), the
# same place SUP-04 already proves the running image through the node runtime (`sudo -n ctr`, the
# pinned grpcurl from 03-campaign-node.sh). The lifecycle readers of these shared-session members
# use the same read-only proof so their captures can carry `image_digest_verified`; the proof
# receipt of a `lab: false` target stays DECLARED. LIF-07 (initialization, the first shared-session
# member) takes the same proof since the 2026-12-09 user decision (DECISIONS "15차 캠페인 원인별 결정
# 5건", LIF-07): its former lab-only rule is lifted for the stock target, because without the proof every
# recording stays `image_digest_verified: false` and its checkpoint coverage can never hold (14th and
# 15th runs). REQ-05 keeps its own reader without the proof.
# LIF-14 (profiler_control, the last shared-session member) reads the same session with its own
# lifecycle reader and takes the same proof (14th campaign ABORTED analysis A3): without it every
# recording stays `image_digest_verified: false` and its exit-closed coverage can never hold.
NODE_IMAGE_PROOF_PROFILE = "local-containerd-v1"
# Reader time budget (2026-12-07 survey, 14th run LIF-12·REQ-12 ABORTED): one lifecycle reader has a
# single deadline (`max_duration_seconds`, default 120, LIF-14 180) for its requests, settling and the
# node image proof of every recording (each `min(30, remaining)`). With five requests and six recordings
# the default can run out before the last proof, so the recording stays `image_digest_verified: false`.
# 300 is the transport upper bound (`transport_options.valid_kubectl_options`); both versions get the
# same value. LIF-10 gets it too (2026-12-07 user decision "LIF-10 기록 읽기 예산"): its reviewed entry
# accepts `max_duration_seconds` within that transport bound as an optional setting
# (`configuration.REVIEWED_OPTIONAL_SETTINGS`); every other key still leaves its reviewed path.
READER_DURATION_SECONDS = 300
# LIF-07 (2026-12-09): the 15th run had eight recordings; up to 30 s of proof each does not fit 120 s.
READER_DURATION_CHECKS = ("LIF-07", "LIF-10", "LIF-12", "REQ-12", "LIF-14")
NODE_IMAGE_PROOF_CHECK_CONFIG = {cid: {"node_image_verification": NODE_IMAGE_PROOF_PROFILE,
                                       "max_duration_seconds": READER_DURATION_SECONDS}
                                 for cid in READER_DURATION_CHECKS}

# REQ-08·09 registration-aware dispatch (15th campaign analysis, REQ-08/09 item (1)b; within the
# 2026-12-08 decision that REQ-08·09 stay FAIL with a recorded cause until their projection rows are
# registered). The campaign keeps both reviewed normal-only entries (`normal_reused_token_only`,
# `normal_token_input_only`) unless every selected one of the two has its projection qualification
# registered for BOTH sides' images (`reused_input_qualification` for REQ-08,
# `native_input_rejection_qualification` for REQ-09) AND both sides declare the original matrix
# capture (`native_input_capture`, the prepared native-input part). Only then do the two entries leave
# `[check_config]` so the checks take their original matrix executor path
# (`kubernetes_input_matrix` / `kubernetes_reused_input_matrix`).
# - All-or-nothing over the two checks and the two sides: the reviewed input_validation scope
#   (`configuration.bounded_metadata_scopes`) requires the normal entries of REQ-08 and REQ-09 to be
#   present together and on both sides, so a partial switch would stop the whole campaign.
# - The capture is never added here: mounting the native-input part on the main boot is a pending
#   decision. Without a declared capture a registered pair keeps the normal path (its FAIL stays a
#   completed "not established"), instead of turning into a run that stops for missing input.
# - An unreadable registry counts as not registered; its code is reported, never silently upgraded.
# - The matrix path on a stock target also needs the live stock-producer row of `native_input` for the
#   image (`stock_producer_registration`, the same gate `kubernetes_lab_targets.lab_target_gap` applies
#   before the run); without it the switched check would stop as NOT_RUN
#   (`LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED`), so it counts as not registered with that registry's cause.
INPUT_MATRIX_CHECKS = ("REQ-08", "REQ-09")
INPUT_MATRIX_CAPTURE_SETTING = "native_input_capture"
INPUT_MATRIX_UNREGISTERED = "INPUT_MATRIX_QUALIFICATION_UNREGISTERED"
INPUT_MATRIX_IMAGE_UNDECLARED = "INPUT_MATRIX_IMAGE_UNDECLARED"
INPUT_MATRIX_QUALIFICATION_UNREADABLE = "INPUT_MATRIX_QUALIFICATION_UNREADABLE"
INPUT_MATRIX_CAPTURE_UNDECLARED = "INPUT_MATRIX_CAPTURE_UNDECLARED"
INPUT_MATRIX_PAIR_INCOMPLETE = "INPUT_MATRIX_PAIR_OR_SIDE_UNREGISTERED"
INPUT_MATRIX_DECLARED_UNREGISTERED = "CAMPAIGN_INPUT_MATRIX_CAPTURE_WITHOUT_REGISTRATION"
_INPUT_MATRIX_INVALID_CODES = frozenset({"REUSED_INPUT_QUALIFICATION_INVALID", "NATIVE_REJECTION_QUALIFICATION_INVALID"})

# Checks whose run binding asks only for this run's own label: the session names the
# objects that run creates (REQ-06 owned Responses) and is kept as a hash. No external
# producer exists or is needed, so each campaign side gets a fresh one unless declared.
RUN_LABEL_SESSION_CHECKS = frozenset({"REQ-06"})

ENTERPRISE_DECISIONS = (ROOT / "docs/dev-1/mvp-enterprise-policy-20261116.json",
                        ROOT / "docs/dev-1/mvp-enterprise-policy-20261118.json",
                        ROOT / "docs/dev-1/mvp-enterprise-policy-20261130.json",
                        # Fictional test enterprise VE-NURI (user instruction 2026-12-02; not a real
                        # customer decision). Inputs: examples/virtual-enterprise-ve-nuri/.
                        ROOT / "docs/dev-1/mvp-enterprise-policy-20261202.json",
                        # PACK-BASELINE@40 (2026-12-04 user decision: supply record authentication is
                        # not a PASS condition). No value changes; carries the chain onto the new pack.
                        ROOT / "docs/dev-1/mvp-enterprise-policy-20261204.json",
                        # PACK-BASELINE@41 (2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다"): SUP-03
                        # approved_supply_files and SUP-04 approved_launch, read from the existing VE-NURI 2.1 values.
                        ROOT / "docs/dev-1/mvp-enterprise-policy-20261204b.json",
                        # Same pack (2026-12-11 user decision): VE-NURI also approves the pinned 0.32.0 and 0.33.0
                        # release images (SUP-04) for the non-MVP pair run; the MVP pair images stay approved.
                        ROOT / "docs/dev-1/mvp-enterprise-policy-20261211.json",
                        # Same pack (2026-12-13 user decision "개정해"): VE-NURI also approves the pinned SGLang
                        # 0.5.22 and 0.5.23 release images and the SGLang release launch command (SUP-04) for the
                        # SGLang pair run; every vLLM image and the vLLM launch stay approved.
                        ROOT / "docs/dev-1/mvp-enterprise-policy-20261213.json",
                        # Same pack (2026-12-18 user decision "SGLang 새 정책"): VE-NURI OBS-09 values for the
                        # SGLang request log collector, every decision scoped `engine: sglang`; the vLLM (unscoped)
                        # values stay as they are.
                        ROOT / "docs/dev-1/mvp-enterprise-policy-20261218.json")


def decision_chain_reaches(pack_ref, paths=ENTERPRISE_DECISIONS):
    """True when the confirmed decision chain is intact and ends on `pack_ref` (a JSON Ref).

    Each amendment names the exact bytes of the document before it and the pack its
    decisions were made against. An amendment keeps the previous amendment's pack, or
    moves the chain to a newer pack by naming the previous amendment's pack as
    `previous_pack_ref`; earlier documents are never rewritten. The last amendment must
    name the current pack.
    """
    from hashlib import sha256
    documents = [json.loads(Path(path).read_bytes()) for path in paths]
    if len(documents) < 2 or any(document.get("status") != "CONFIRMED" for document in documents):
        return False
    for previous, amendment in zip(paths, documents[1:]):
        if amendment["base_document"]["file_sha256"] != sha256(Path(previous).read_bytes()).hexdigest():
            return False
    amendments = documents[1:]
    for earlier, later in zip(amendments, amendments[1:]):
        if later["pack_ref"] != earlier["pack_ref"] and later.get("previous_pack_ref") != earlier["pack_ref"]:
            return False
    return amendments[-1]["pack_ref"] == pack_ref


_ENGINE_ID = re.compile(r"[a-z][a-z0-9_.-]{0,63}")


def enterprise_policy_values(pack, checks, engine=None):
    """Policy values from the confirmed enterprise decision chain (base + amendments, in order).

    Each amendment must name the exact bytes of the document before it, and the chain
    must reach the current pack (`decision_chain_reaches`). Later decisions replace
    earlier ones for the same key.
    A decision that names an `engine` (2026-12-18, SGLang OBS-09) applies only to a policy
    built for that engine; `engine=None` (every vLLM call) reads only unscoped decisions,
    so its values are the ones before engine-scoped decisions existed. The source digest
    covers every document of the chain for every engine.
    Runtime materialization rules are not scalar policy values, so they stay
    absent and are reported by the product. Returns (values, source_document_sha256).
    """
    from hashlib import sha256
    from guard.models import canonical_json
    if engine is not None and (type(engine) is not str or _ENGINE_ID.fullmatch(engine) is None):
        raise ValueError("POLICY_ENGINE_INVALID")
    documents = [json.loads(path.read_bytes()) for path in ENTERPRISE_DECISIONS]
    if not decision_chain_reaches(pack.ref().model_dump(mode="json")):
        raise ValueError("POLICY_DECISION_CHAIN_CHANGED")
    selected = set(checks)
    runtime_keys = {(item["check_id"], item["key"]) for item in documents[0]["runtime_materialization_required"]}
    values = {}
    for document in documents:
        for item in document["decisions"]:
            scope = item.get("engine")
            if scope is not None and (type(scope) is not str or _ENGINE_ID.fullmatch(scope) is None):
                raise ValueError("POLICY_DECISION_ENGINE_INVALID")
            if scope is not None and scope != engine:
                continue
            if item["check_id"] in selected and (item["check_id"], item["key"]) not in runtime_keys:
                values.setdefault(item["check_id"], {})[item["key"]] = item["value"]
    return values, sha256(canonical_json(documents)).hexdigest()


def campaign_checks(pack):
    """The one-boot campaign scope on a multi-GPU engine (active checks minus update-scope exclusions)."""
    active = {check.id for check in pack.active_checks()}
    if not (UPDATE_SCOPE_EXCLUDED | SINGLE_GPU_EXCLUDED) <= active:
        raise ValueError("CAMPAIGN_SCOPE_CHANGED")
    return sorted(active - UPDATE_SCOPE_EXCLUDED)


def single_gpu_checks(pack):
    """The one-boot campaign scope on a single L4 engine."""
    return sorted(set(campaign_checks(pack)) - SINGLE_GPU_EXCLUDED)


def selected_checks(pack, environments, policy):
    from guard.core.select import select
    from guard.models import Mode
    plan = select(pack, list(environments), policy, mode=Mode.update)
    return sorted(item.check_id for item in plan.items if item.selected)


def kubernetes_selection(pack, environments, checks):
    from guard.executors import registry
    names = sorted({pack.checks[cid].executor for cid in checks if pack.checks[cid].executor})
    return {name: "kubernetes" for name in names
            if all(registry.resolve_executor(name, "kubernetes", engine=env.engine.name,
                                             version=env.engine.version) is not None for env in environments)}


def _projection_registration(check_id, environment):
    """`{"registered": bool, "cause": code or None}` of one check's projection qualification for one ENV."""
    from guard.collectors import native_input_rejection_qualification, reused_input_qualification
    module = reused_input_qualification if check_id == "REQ-08" else native_input_rejection_qualification
    engine = environment.engine
    if type(engine.image_digest) is not str or not engine.image_digest:
        return {"registered": False, "cause": INPUT_MATRIX_IMAGE_UNDECLARED}
    try:
        registered = module.status(engine.name, engine.version, engine.image_digest).get("registered") is True
    except (OSError, AttributeError, KeyError, TypeError, ValueError) as error:
        code = str(error) if isinstance(error, ValueError) and str(error) in _INPUT_MATRIX_INVALID_CODES else None
        return {"registered": False, "cause": code or INPUT_MATRIX_QUALIFICATION_UNREADABLE}
    if not registered:
        return {"registered": False, "cause": INPUT_MATRIX_UNREGISTERED}
    # The stock-target admission gate of the matrix path (never raises for a registry problem: a cause).
    from guard.executors import stock_producer_registration
    gap = stock_producer_registration.registration_gap(check_id, engine.image_digest)
    return {"registered": gap is None, "cause": gap}


def _matrix_capture_declared(declared, check_id):
    """Whether one side's operator declarations name the matrix capture for `check_id` (shape only).

    The capture itself is validated by `native_input_link.Capture` in the run; this only decides
    whether the original matrix path has the input it needs at all.
    """
    if type(declared) is not dict:
        return False
    overlays = declared.get("check_config")
    sections = (declared.get("input_validation"), overlays.get(check_id) if type(overlays) is dict else None)
    for section in sections:
        spec = section.get(INPUT_MATRIX_CAPTURE_SETTING) if type(section) is dict else None
        if (type(spec) is dict and {"prepared_dir", "prepared_sha256"} <= set(spec)
                and all(type(spec[key]) is str and spec[key] for key in ("prepared_dir", "prepared_sha256"))):
            return True
    return False


def input_matrix_dispatch(environments, checks, sides=None):
    """Whether REQ-08/09 leave their reviewed normal-only entries for the original matrix path.

    Returns `{"matrix": bool, "cause": code or None, "checks": {CID: {SIDE: {"registered", "cause",
    "capture_declared"}}}}` over the selected ones of REQ-08/09. `matrix` is True only when every
    selected one is registered and has its capture declared on both sides (see INPUT_MATRIX_CHECKS).
    A declared capture without registration is refused: it would turn the reviewed normal entry
    into an unqualified one.
    """
    selected = [cid for cid in INPUT_MATRIX_CHECKS if cid in set(checks)]
    rows = {cid: {} for cid in selected}
    for side, environment in zip(SIDES, environments, strict=True):
        declared = (sides or {}).get(side)
        for cid in selected:
            rows[cid][side] = {**_projection_registration(cid, environment),
                               "capture_declared": _matrix_capture_declared(declared, cid)}
    cells = [cell for by_side in rows.values() for cell in by_side.values()]
    if any(cell["capture_declared"] and not cell["registered"] for cell in cells):
        raise ValueError(INPUT_MATRIX_DECLARED_UNREGISTERED)
    if not cells:
        return {"matrix": False, "cause": None, "checks": rows}
    registered = all(cell["registered"] for cell in cells)
    captured = all(cell["capture_declared"] for cell in cells)
    if registered and captured:
        cause = None
    elif not any(cell["registered"] for cell in cells):
        causes = sorted({cell["cause"] for cell in cells})
        cause = causes[0] if len(causes) == 1 else INPUT_MATRIX_PAIR_INCOMPLETE
    elif registered:
        cause = INPUT_MATRIX_CAPTURE_UNDECLARED
    else:
        cause = INPUT_MATRIX_PAIR_INCOMPLETE
    return {"matrix": cause is None, "cause": cause, "checks": rows}


# REQ-17·18 declared engine-record absence dispatch (2026-12-13 one-boot campaign instruction, NOT_RUN and
# ABORTED 0 on SGLang 0.5.22→0.5.23). A release whose engine provider declares the check's engine callback
# records absent (`EngineProvider.engine_record_absence(version, "engine_sensor")`, adapter data) has no
# callback session, so the callback path of REQ-17/18 could only stop for its missing `prepared`/`manifest`.
# The campaign writes the check's reviewed HTTP-only entry (`configuration.REVIEWED_ABSENCE_CASES`) only
# when BOTH sides' providers declare it: the bounded engine_sensor scope requires the entry on both sides,
# and a release that declares nothing (every vLLM release) keeps its callback path and inputs unchanged.
def engine_record_absence_dispatch(environments, checks):
    """`{CID: {"entry": bool, "sides": {SIDE: declared cause or None}}}` over the selected REQ-17/18."""
    from guard.executors.engine_record_absence import declared
    selected = set(checks)
    rows = {}
    for cid, (executor, _) in sorted(REVIEWED_ABSENCE_CASES.items()):
        if cid not in selected:
            continue
        causes = {}
        for side, environment in zip(SIDES, environments, strict=True):
            absence = declared(environment, cid, executor)
            causes[side] = absence["cause"] if absence is not None else None
        rows[cid] = {"entry": all(cause is not None for cause in causes.values()), "sides": causes}
    return rows


def lifecycle_overlay_members(environment):
    """The shared lifecycle members that read a side's prepared manifest (2026-12-18).

    A release with a stock lifecycle overlay (provider data, SGLang) names its own readers; the other members
    keep their declared engine-record absence. Every other release (vLLM) gives it to every member.
    """
    from guard.adapters.engine_provider import get_provider
    try:
        overlay = get_provider(environment.engine.name).lifecycle_overlay(environment.engine.version)
    except (AttributeError, ValueError):
        overlay = None
    return tuple(SHARED_LIFECYCLE_SESSION_ORDER) if overlay is None else tuple(overlay["checks"])


def absence_entry_checks(config):
    """Checks whose campaign entry is the declared engine-record absence path (they bind no callback session)."""
    overlays = config.get("check_config") or {}
    return frozenset(cid for cid, (_, option) in REVIEWED_ABSENCE_CASES.items()
                     if type(overlays.get(cid)) is dict and overlays[cid].get(option) is True)


def build(pack, environments, checks, targets, *, sides=None, binding="after_baseline", store=".guard-campaign",
          supply_window=None):
    """guard.toml content (dict) for one all-selected campaign over `checks`.

    `supply_window` (`{"checks": [...], "wait_seconds": N}`, off when None) asks for the
    per-version supply window (2026-12-04 user decision). Its checks lose their normal-only
    entry and run their paired roles; the per-side role files (`[check_config.<CHECK>]`
    normal/challenge target and prepared) and `[run_binding.<CHECK>].record_producer` come
    in `sides`, so the operator decides where the front step publishes them.
    """
    if len(environments) != len(SIDES) or set(targets) != set(SIDES):
        raise ValueError("CAMPAIGN_TWO_SIDES_REQUIRED")
    if binding not in CANDIDATE_BINDINGS:
        raise ValueError("CAMPAIGN_CANDIDATE_BINDING_INVALID")
    checks = sorted(checks)
    if not checks or len(set(checks)) != len(checks) or any(cid not in pack.checks for cid in checks):
        raise ValueError("CAMPAIGN_CHECKS_INVALID")
    window_checks = []
    if supply_window is not None:
        if (type(supply_window) is not dict or set(supply_window) - {"checks", "wait_seconds"}
                or type(supply_window.get("checks")) is not list or not supply_window["checks"]
                or len(set(supply_window["checks"])) != len(supply_window["checks"])
                or not set(supply_window["checks"]) <= SUPPLY_WINDOW_SUPPORTED_CHECKS & SUPPLY_WINDOW_CHECKS & set(checks)):
            raise ValueError("CAMPAIGN_SUPPLY_WINDOW_INVALID")
        window_checks = sorted(supply_window["checks"])
    executors = kubernetes_selection(pack, environments, checks)
    config = {
        "store": store,
        "adapter": {"name": environments[0].engine.name},
        "executors": executors,
        "update": {"mode": "external", REVIEWED_NORMAL_OPTION: True, REVIEW_ALL_SELECTED: True,
                   "kubernetes_candidate_binding": binding, "allowed_checks": checks,
                   # The one-boot handoff removes the baseline Pod and loads the candidate model.
                   "transition_timeout": MAX_TRANSITION_SECONDS},
        # A reviewed entry is written only for a check whose executor is selected as `kubernetes`:
        # an entry without its executor would reject the whole campaign configuration
        # (`bounded_metadata_scopes`) instead of leaving that one check NOT_RUN with its cause.
        "check_config": {cid: settings for cid in checks
                         if cid in REVIEWED_NORMAL_CASES and cid not in window_checks
                         and pack.checks[cid].executor in executors
                         and (settings := reviewed_check_settings(cid))}
                         | {cid: dict(settings) for cid, settings in ENGINE_PATH_CHECK_CONFIG.items() if cid in checks},
        "sides": {},
    }
    if input_matrix_dispatch(environments, checks, sides)["matrix"]:
        # Both sides' images are registered and both declare the capture: the original matrix path.
        for cid in INPUT_MATRIX_CHECKS:
            config["check_config"].pop(cid, None)
    for cid, row in engine_record_absence_dispatch(environments, checks).items():
        # Both sides declare the engine records absent: the reviewed HTTP-only entry, no callback session.
        if row["entry"] and REVIEWED_ABSENCE_CASES[cid][0] in executors:
            config["check_config"][cid] = reviewed_check_settings(cid)
    if window_checks:
        config["update"][SUPPLY_WINDOW_OPTION] = {
            # A before-main check (SUP-03, SUP-04) needs the phased window (2026-12-04).
            "mode": SUPPLY_WINDOW_PHASED_MODE if set(window_checks) & SUPPLY_WINDOW_BEFORE_MAIN_CHECKS else SUPPLY_WINDOW_MODE,
            "checks": window_checks,
            "wait_seconds": supply_window.get("wait_seconds", SUPPLY_WINDOW_DEFAULT_WAIT_SECONDS)}
    for cid, settings in (*SHARED_MEMBER_CHECK_CONFIG.items(), *NODE_IMAGE_PROOF_CHECK_CONFIG.items()):
        if cid in checks:
            config["check_config"].setdefault(cid, {}).update(settings)
    for side in SIDES:
        declared = deepcopy((sides or {}).get(side) or {})
        out = {}
        for name in executors:
            section = declared.pop(name, None) or {}
            if name not in PER_GENERATION_EXECUTORS:
                section.setdefault("target", str(targets[side]))
            if section:
                out[name] = section
        for key in ("check_config", "run_binding"):
            if declared.get(key):
                out[key] = declared.pop(key)
        out.update(declared)  # Other operator sections are kept exactly.
        config["sides"][side] = out
        for cid in sorted(RUN_LABEL_SESSION_CHECKS & set(checks)):
            bindings = out.setdefault("run_binding", {})
            if cid not in bindings:
                bindings[cid] = {"record_session": secrets.token_hex(16)}
    return config


def _engine_path(check_id, settings):
    option = ENGINE_PATH_OPTIONS.get(check_id)
    return option is not None and type(settings) is dict and settings.get(option) is True


def _executor_files(check, settings, *, record_absence=False):
    """Executor setting fields (other than `target`) whose file hashes the run binding reads.

    `record_absence`: the side's release declares the engine records this check's executor reads
    absent and the side names no `prepared` (`declared_record_absence`, 2026-12-13): no lifecycle
    prepared manifest exists, so none is asked for.
    """
    from guard.configuration import REVIEWED_PREPARED_CASES
    from guard.core.reviewed_normal_dispatch import uses_reviewed_entry
    from guard.executors import run_binding
    fields = set()
    if _engine_path(check.id, settings):
        # Own lifecycle session; no record, producer or scope file.
        return [] if record_absence else [("prepared",)]
    if check.id in REVIEWED_PREPARED_CASES and not record_absence:
        fields.add(("prepared",))
    if check.id in SHARED_LIFECYCLE_SESSION_ORDER and not record_absence:
        fields.add(("prepared",))  # The per-version shared lifecycle session (decision A).
    if not uses_reviewed_entry(check.id, settings):
        # A reviewed normal entry binds only its owned target; other files apply to the ordinary path.
        for key in run_binding.keys_for(check):
            try:
                path, _ = run_binding._source(check.id, key)
            except run_binding.RunBindingUnavailable:
                continue  # Computed from the ENV or the run, not from a configured file.
            if path != ("target",) and not (record_absence and path == ("prepared",)):
                fields.add(path)
    return sorted(fields)


def operator_declarations(pack, config, environments=None):
    """Per selected check, what the operator must still declare per side.

    - `missing`: `[run_binding.<CHECK>]` keys (`run_binding.config_keys`)
    - `executor_files_missing`: executor setting fields the run binding hashes
      (for example `prepared`, `manifest`, `normal.target`)

    `environments` (baseline, candidate ENV): with them a side whose release declares the engine
    records absent for the check's executor is not asked for the absent prepared input.
    Only existing definitions are read; nothing is filled.
    """
    from guard.configuration import for_check, for_side
    from guard.executors import run_binding
    from guard.executors.declared_record_absence import declared_branch
    by_side = dict(zip(SIDES, environments, strict=True)) if environments is not None else {}
    out = {}
    for cid in config["update"]["allowed_checks"]:
        check = pack.checks[cid]
        required = run_binding.config_keys(check)
        missing, files_missing, files_required = {}, {}, set()
        for side in SIDES:
            raw = for_side(config, side)
            declared = (raw.get("run_binding") or {}).get(cid)
            settings = for_check(raw, check.executor, cid).get(check.executor) if check.executor else None
            if _engine_path(cid, settings):
                required = frozenset()
            absent = sorted(required - set(declared if type(declared) is dict else ()))
            if absent:
                missing[side] = absent
            record_absence = (side in by_side and check.executor is not None
                              and declared_branch(by_side[side], check.executor, cid, settings) is not None)
            fields = _executor_files(check, settings if type(settings) is dict else {}, record_absence=record_absence)
            files_required.update(".".join(path) for path in fields)
            lacking = []
            for path in fields:
                node = settings
                for part in path:
                    node = node.get(part) if type(node) is dict else None
                if type(node) is not str or not node:
                    lacking.append(".".join(path))
            if lacking:
                files_missing[side] = lacking
        if required or files_required:
            out[cid] = {"executor": check.executor, "required": sorted(required), "missing": missing,
                        "executor_files": sorted(files_required), "executor_files_missing": files_missing}
    return out


class FragmentConflict(ValueError):
    pass


def load_fragment(path):
    """A producer output: guard TOML/JSON config or J02 spec (YAML/JSON)."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".toml":
        return tomllib.loads(text)
    if path.suffix in {".yaml", ".yml"}:
        import yaml
        return yaml.safe_load(text)
    return json.loads(text)


def _fragment_parts(document, executors, target_sides):
    """{side: {"check_config", "run_binding", "sections"}} and the dropped top-level keys."""
    if type(document) is not dict:
        raise FragmentConflict("CAMPAIGN_FRAGMENT_INVALID")
    parts = {side: {"check_config": {}, "run_binding": {}, "sections": {}} for side in SIDES}
    dropped = set()

    def take(source, sides, where):
        for key, value in source.items():
            if key in ("check_config", "run_binding") and type(value) is dict:
                for side in sides:
                    _merge_into(parts[side][key], deepcopy(value), f"{where}.{key}")
            elif key == "checks" and type(value) is dict:  # J02 spec: checks.<CID>.{executor, run_binding}
                for cid, entry in value.items():
                    if type(entry) is not dict:
                        raise FragmentConflict("CAMPAIGN_FRAGMENT_INVALID")
                    for field, section in (("executor", "check_config"), ("run_binding", "run_binding")):
                        if type(entry.get(field)) is dict:
                            for side in sides:
                                _merge_into(parts[side][section], {cid: deepcopy(entry[field])}, f"{where}.checks")
            elif key == "executors" and type(value) is dict and all(type(v) is dict for v in value.values()):
                take(value, sides, f"{where}.executors")  # J02 spec per-side executor sections
            elif key in executors and type(value) is dict:
                for side in sides:
                    _merge_into(parts[side]["sections"], {key: deepcopy(value)}, where)
            elif key not in ("sides", "shared"):
                dropped.add(f"{where}.{key}")

    take(document, target_sides, "fragment")
    if type(document.get("shared")) is dict:
        take(document["shared"], SIDES, "fragment.shared")
    for side, section in (document.get("sides") or {}).items():
        if side not in SIDES or type(section) is not dict:
            raise FragmentConflict("CAMPAIGN_FRAGMENT_SIDE_INVALID")
        if side in target_sides:
            take(section, (side,), f"fragment.sides.{side}")
    return parts, sorted(dropped)


def _merge_into(target, source, where):
    for key, value in source.items():
        if key not in target:
            target[key] = value
        elif type(target[key]) is dict and type(value) is dict:
            _merge_into(target[key], value, f"{where}.{key}")
        elif target[key] != value:
            raise FragmentConflict(f"CAMPAIGN_FRAGMENT_CONFLICT:{where}.{key}")


def _check_effective(effective, source, where):
    """A fragment may add to the campaign view of a side, never change what it already says."""
    for key, value in source.items():
        if key not in effective:
            continue
        if type(effective[key]) is dict and type(value) is dict:
            _check_effective(effective[key], value, f"{where}.{key}")
        elif effective[key] != value:
            raise FragmentConflict(f"CAMPAIGN_FRAGMENT_CONFLICT:{where}.{key}")


def merge_fragments(config, pack, fragments):
    """Merge producer outputs into the campaign's per-side sections, in place.

    `fragments` is a list of (side or None, document). A document without a
    side applies to both sides unless it carries its own `sides`. Run scope
    keys (`update.allowed_checks`, `audit`, ...) are dropped and reported, so
    a producer cannot turn the campaign back into per-check runs. Equal values
    may repeat; a different value for anything the campaign or an earlier
    fragment already set stops the merge. Returns the merge report.
    """
    from guard.configuration import for_side
    executors = {check.executor for check in pack.checks.values() if check.executor}
    report = {"fragments": [], "dropped": []}
    for index, item in enumerate(fragments):
        side, document, check_id = (*item, None)[:3]
        if side is not None and side not in SIDES:
            raise FragmentConflict("CAMPAIGN_FRAGMENT_SIDE_INVALID")
        if check_id is not None and (check_id not in config["update"]["allowed_checks"]
                                     or not pack.checks[check_id].executor):
            raise FragmentConflict("CAMPAIGN_FRAGMENT_CHECK_INVALID")
        parts, dropped = _fragment_parts(document, executors, (side,) if side else SIDES)
        merged = {}
        for name in SIDES:
            effective = for_side(config, name)
            out = config["sides"].setdefault(name, {})
            if check_id is not None:
                # A single-check producer writes its executor section; it belongs to that check only.
                executor = pack.checks[check_id].executor
                section = parts[name]["sections"].pop(executor, None)
                if section:
                    _check_effective(effective.get(executor) or {}, {k: v for k, v in section.items() if k == "target"},
                                     f"{name}.{executor}")
                    _merge_into(parts[name]["check_config"], {check_id: section}, f"{name}.check_config")
                dropped.extend(f"fragment.{other}:other-executor" for other in parts[name]["sections"])
                parts[name]["sections"] = {}
            for key in ("check_config", "run_binding"):
                if parts[name][key]:
                    _check_effective(effective.get(key) or {}, parts[name][key], f"{name}.{key}")
                    _merge_into(out.setdefault(key, {}), parts[name][key], f"{name}.{key}")
            for executor, section in parts[name]["sections"].items():
                if executor not in config["executors"]:
                    dropped.append(f"fragment.{executor}:not-selected")
                    continue
                _check_effective(effective.get(executor) or {}, section, f"{name}.{executor}")
                _merge_into(out.setdefault(executor, {}), section, f"{name}.{executor}")
            merged[name] = sorted({*parts[name]["check_config"], *parts[name]["run_binding"]})
        report["fragments"].append({"index": index, "side": side, "check": check_id, "checks": merged})
        report["dropped"].extend(f"#{index}:{key}" for key in sorted(set(dropped)))
    _single_callback_session(config, pack)
    _single_lifecycle_session(config, pack)
    return report


def _single_lifecycle_session(config, pack):
    """One engine Pod carries one lifecycle session: the shared members of a side share one `prepared`."""
    from guard.configuration import for_check, for_side
    for side in SIDES:
        raw = for_side(config, side)
        prepared = set()
        for cid in config["update"]["allowed_checks"]:
            if cid in SHARED_LIFECYCLE_SESSION_ORDER:
                executor = pack.checks[cid].executor
                value = (for_check(raw, executor, cid).get(executor) or {}).get("prepared")
                if value:
                    prepared.add(value)
        if len(prepared) > 1:
            raise FragmentConflict(f"CAMPAIGN_LIFECYCLE_PREPARED_DIVERGES:{side}")


def _single_callback_session(config, pack):
    """One engine Pod carries one callback session: engine sensor checks of a side share one `prepared`."""
    from guard.configuration import for_check, for_side
    for side in SIDES:
        raw = for_side(config, side)
        prepared = set()
        for cid in config["update"]["allowed_checks"]:
            if pack.checks[cid].executor == "engine_sensor":
                value = (for_check(raw, "engine_sensor", cid).get("engine_sensor") or {}).get("prepared")
                if value:
                    prepared.add(value)
        if len(prepared) > 1:
            raise FragmentConflict(f"CAMPAIGN_ENGINE_SENSOR_PREPARED_DIVERGES:{side}")


INITIALIZATION_SCENARIO_CHECKS = ("LIF-07", "LIF-09")
SCENARIO_SCHEMA = "byul-campaign-initialization-scenario/1"


def scenario_document(pack, check_id, side, environment):
    """The declared initialization scenario (`[run_binding.<CHECK>].scenario`).

    The executor does not interpret it: the run binding hashes it and the
    evidence keeps it as `declared_scenario_sha256`. It repeats the check
    definition and names the side's ENV; it states no observation.
    """
    check = pack.checks[check_id]
    return {"schema": SCENARIO_SCHEMA, "check_id": check_id, "side": side,
            "environment_ref": environment.ref().model_dump(mode="json"),
            "pack_ref": pack.ref().model_dump(mode="json"),
            "question": check.question, "normal_control": check.normal_control,
            "challenge_steps": list(check.challenge_steps), "observed": False}


def declare_scenarios(config, pack, environments, directory):
    """Write declared scenarios for selected initialization checks without one; return written paths."""
    from guard.configuration import for_side
    written = {}
    selected = set(config["update"]["allowed_checks"])
    for side, environment in zip(SIDES, environments, strict=True):
        for cid in INITIALIZATION_SCENARIO_CHECKS:
            declared = ((for_side(config, side).get("run_binding") or {}).get(cid) or {})
            if cid not in selected or declared.get("scenario"):
                continue
            path = Path(directory) / side / f"{cid}-scenario.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("x", encoding="utf-8") as stream:
                stream.write(json.dumps(scenario_document(pack, cid, side, environment),
                                        ensure_ascii=False, indent=1, sort_keys=True) + "\n")
            run_binding = config["sides"].setdefault(side, {}).setdefault("run_binding", {})
            run_binding.setdefault(cid, {})["scenario"] = str(path)
            written[f"{side}:{cid}"] = str(path)
    return written


def write(config, path):
    text = dumps_toml(config)
    if tomllib.loads(text) != config:
        raise ValueError("CAMPAIGN_CONFIG_TOML_ROUNDTRIP_FAILED")
    Path(path).write_text(text, encoding="utf-8")
    return text


def _side_path(value):
    """`[baseline=|candidate=]PATH` -> (side or None, path)."""
    head, _, rest = value.partition("=")
    return (head, rest) if head in SIDES and rest else (None, value)


def main(argv=None):
    from guard.models import Environment, Policy, load_pack
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pack", type=Path, default=Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True, help="baseline ENV JSON")
    parser.add_argument("--candidate", type=Path, required=True, help="candidate ENV JSON")
    parser.add_argument("--baseline-target", type=Path, required=True)
    parser.add_argument("--candidate-target", type=Path, required=True,
                        help="written by the operator after baseline termination when the binding is after_baseline")
    parser.add_argument("--sides", type=Path, help="operator per-side sections (JSON)")
    parser.add_argument("--fragment", action="append", default=[], metavar="[SIDE=]PATH",
                        help="producer output to merge (guard TOML/JSON or J02 spec YAML); repeatable")
    parser.add_argument("--check-fragment", action="append", default=[], metavar="CHECK:[SIDE=]PATH",
                        help="single-check producer output; its executor section goes to [check_config.CHECK]")
    parser.add_argument("--lifecycle-prepared", action="append", default=[], metavar="[SIDE=]PATH",
                        help="the per-version shared lifecycle prepared manifest (all shared-session members)")
    parser.add_argument("--prepared", action="append", default=[], metavar="CHECK:[SIDE=]PATH",
                        help="prepared file of one check (e.g. LIF-10, LIF-14 from cloud_native_assets)")
    parser.add_argument("--declare-scenarios", type=Path, metavar="DIR",
                        help="write declared LIF-07/09 scenarios for sides that have none")
    parser.add_argument("--binding", choices=sorted(CANDIDATE_BINDINGS), default="after_baseline")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.out.exists():
        raise SystemExit("CAMPAIGN_OUTPUT_EXISTS")
    pack = load_pack(args.pack)
    environments = [Environment.model_validate_json(path.read_bytes()) for path in (args.baseline, args.candidate)]
    policy = Policy.model_validate_json(args.policy.read_bytes())
    sides = json.loads(args.sides.read_text(encoding="utf-8")) if args.sides else None
    checks = selected_checks(pack, environments, policy)
    config = build(pack, environments, checks,
                   {"baseline": args.baseline_target, "candidate": args.candidate_target},
                   sides=sides, binding=args.binding)
    fragments = [(side, load_fragment(path)) for side, path in map(_side_path, args.fragment)]
    for item in args.check_fragment:
        check_id, _, rest = item.partition(":")
        side, path = _side_path(rest)
        fragments.append((side, load_fragment(path), check_id))
    for item in args.prepared:
        check_id, _, rest = item.partition(":")
        side, path = _side_path(rest)
        if check_id not in pack.checks or not pack.checks[check_id].executor:
            raise SystemExit("CAMPAIGN_PREPARED_CHECK_INVALID")
        fragments.append((side, {pack.checks[check_id].executor: {"prepared": path}}, check_id))
    for item in args.lifecycle_prepared:
        side, path = _side_path(item)
        members = lifecycle_overlay_members(dict(zip(SIDES, environments, strict=True)).get(side))
        fragments.extend((side, {pack.checks[cid].executor: {"prepared": path}}, cid)
                         for cid in SHARED_LIFECYCLE_SESSION_ORDER
                         if cid in config["update"]["allowed_checks"] and cid in members)
    merged = merge_fragments(config, pack, fragments)
    scenarios = declare_scenarios(config, pack, environments, args.declare_scenarios) if args.declare_scenarios else {}
    write(config, args.out)
    excluded = sorted({check.id for check in pack.active_checks()} - set(checks))
    declarations = operator_declarations(pack, config, environments)
    print(json.dumps({"out": str(args.out), "selected": len(checks), "executors": sorted(config["executors"]),
                      "not_selected": excluded, "fragments": merged, "declared_scenarios": scenarios,
                      "input_matrix_dispatch": input_matrix_dispatch(environments, checks, sides),
                      "engine_record_absence_dispatch": engine_record_absence_dispatch(environments, checks),
                      "run_binding_missing": {cid: row["missing"] for cid, row in declarations.items() if row["missing"]},
                      "executor_files_missing": {cid: row["executor_files_missing"] for cid, row in declarations.items()
                                                 if row["executor_files_missing"]}},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
