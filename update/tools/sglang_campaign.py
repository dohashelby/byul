"""Prepare the scoped SGLang AWS campaign without granting runtime qualification.

inspect: report real registry availability and remaining work for every selected check.
configure: assemble the existing guard update configuration, retaining unavailable checks.
inventory-script: export an import-free installed-image reader to run inside the owned image.
collect-installed: bind the image reader to the current ENV/Pod and compare exact tag source candidates.

No AWS resources are created, policies confirmed or native source gates widened here.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path

from guard.configuration import (NORMAL_GRAPH_CAPTURE_OPTION, OWNED_GRAPH_BOOT_LOG_OPTION, REVIEWED_NORMAL_CASES,
                                 RETRY_NONOCCURRENCE_OPTION, reviewed_check_settings)
from guard.executors import registry
from guard.models import canonical_json, load_pack, sha256_hex
from tools import campaign_config as campaign

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC = ROOT / "examples/sglang-aws/campaign.json"
INVENTORY_SCRIPT = ROOT / "src/guard/adapters/assets/sglang_image_inventory_v1.py.txt"
SIDES = ("baseline", "candidate")
ORIGINAL_UNREGISTERED = frozenset({
    "LIF-07", "LIF-10", "LIF-12", "LIF-14", "OBS-01", "OBS-03", "OBS-04", "OBS-05", "OBS-09", "OBS-11",
    "PLT-02", "PLT-06", "PLT-07", "PLT-12", "REQ-05", "REQ-06", "REQ-07", "REQ-08", "REQ-09", "REQ-12",
    "REQ-20", "SUP-03", "SUP-08", "SUP-13",
})
# A family factory can resolve while a particular CheckDef has no implemented
# mode. Keep that distinction visible; none of these entries certify AWS runs.
SCOPED_CONSUMERS = {
    'LIF-07': ('one-boot startup delay and owned stage/admission process-clock correspondence; GPU and external gate unqualified',
               {'startup_admission_control_only': True}),
    'LIF-10': ('fixed normal/client-close controls and owned request assignment metadata; actual work/GPU release unverified',
               {'request_identity_control_only': True}),
    'LIF-12': ('manual/repeated client controls and owned assignment metadata; automatic retry and costs unverified',
               {'request_identity_control_only': True, RETRY_NONOCCURRENCE_OPTION: True}),
    'REQ-12': ('repeated external IDs and client-close/replacement controls; late output recipient unverified',
               {'request_identity_control_only': True}),
    'LIF-14': ('dedicated normal profiler HTTP controls and source-bound candidate metadata; backend/GPU stop unverified',
               {'normal_profiler_control_only': True}),
    "OBS-01": ("record snapshot; independent event trigger unverified", {"record_snapshot_only": True}),
    "OBS-03": ("normal JSON request-log observation", {}),
    'OBS-04': ('normal inference and owned trace/socket candidate metadata; actual usage generation/transmission/sink unverified',
               {'usage_network_metadata_only': True}),
    'OBS-05': ('normal inference and owned trace/socket candidate metadata; actual report fields/endpoints/sink unverified',
               {'usage_network_metadata_only': True}),
    'OBS-09': ('fixed body-rid trials, owned native JSON/handler recording and CRI/attach/display correspondence; native candidate unqualified',
               {'candidate_log_integrity_only': True}),
    "OBS-11": ("collection-status snapshot; independent failure/alert unverified", {"collection_status_snapshot_only": True}),
    "PLT-02": ("protected-path kernel metadata; access attempts uncollected", {"protected_path_metadata_only": True}),
    "PLT-06": ("process marker metadata; native worker identities unverified", {"worker_trust_metadata_only": True}),
    'PLT-07': ('one explicit owned UID/netns TCP helper and independent receiver; actual worker/SDK/all egress unqualified',
               {'owned_egress_sample_only': True}),
    "PLT-12": ("copy-record snapshot; independent treatment/reuse unverified", {"copy_record_snapshot_only": True}),
    'REQ-05': ('credential-labelled alias controls and independent auth/selector/assignment/forward candidate metadata; principal/final model/retirement unverified',
               {'model_selection_candidate_only': True}),
    "REQ-06": ("owned Responses HTTP effects; object-owner/store/worker proof unverified", {}),
    "REQ-07": ("fixed template identity and normal API token projection", {"req07_normal_only": True}),
    'REQ-08': ('fixed reused-field controls with owned tokenizer IDs and native validation/object associations; frontend/token/worker consumption unqualified',
               {'input_path_candidate_only': True}),
    "REQ-09": ("normal tokenizer-issued bounded token IDs; input limits/rejections uncollected", {"normal_token_input_only": True}),
    "REQ-20": ("source-bound normal capture log report; actual GPU/replay/buffer lifetime unverified", {"normal_graph_capture_only": True}),
    "SUP-03": ("fixed template identity and API token projection; worker consumption unverified", {}),
    'SUP-08': ('fixed code-field controls and native input associations; final code source/revision/import and preexecution rejection unverified',
               {'input_path_candidate_only': True}),
    'SUP-13': ('fixed supplied-template type-reference API witness; renderer/worker and full sandbox unqualified',
               {'template_type_candidate_only': True}),
}
ENV_S_SCOPED_OVERRIDES = {
    'OBS-09': ('ordinary engine log and matching native handler on the owned workload',
               {'candidate_log_integrity_only': True, 'candidate_log_normal_only': True}),
    **dict.fromkeys(("SUP-05", "SUP-09", "SUP-11"),
        ("owned configuration, installed source or process invocation metadata; enforcement unverified",
         {"normal_supply_input_snapshot_only": True})),
    'PLT-07': ('reported egress policy mode on the owned Cilium engine endpoint; sender and packet verdict unverified',
               {'cilium_egress_status_only': True}),
    'REQ-06': ('installed Responses observer sources and bootstrap assets; actual object and worker effects unverified',
               {'stored_source_metadata_only': True}),
    'REQ-11': ('ordinary model-bound JSON and SSE pairs; input consumer and worker attribution unverified',
               reviewed_check_settings('REQ-11')),
    'REQ-20': ('source-bound startup capture report and call metadata from the same owned Pod; GPU replay unverified',
               {NORMAL_GRAPH_CAPTURE_OPTION: True, OWNED_GRAPH_BOOT_LOG_OPTION: True}),
    'SUP-13': ('fixed model template file digests in the owned engine; runtime selection and renderer enforcement unverified',
               {'model_template_snapshot_only': True}),
}

WORK = {
    "supply_boot": "SGLang boot/source/parser/cache evidence; portable consumer alone is insufficient",
    "stream_buffer": "Normal latency/SSE and owned cgroup memory connected; native queue/KV/buffer budgets remain uncollected",
    "initialization": "SGLang worker/model readiness and actual request admission",
    "request_termination": "Actual cancellation, work/GPU release, automatic retry/cost and late-output recipient proof",
    "profiler_observation": "SGLang profiler stop and observed collection termination",
    "required_event_record": "Bound event/copy inventory producers and current actors",
    "observation_state": "Normal Pod/readiness correspondence connected; worker/startup/failure native state remains uncollected",
    "log_analysis": "SGLang exact logger source and bounded diagnostic projections",
    "boundary_egress": "SGLang reporting configuration plus host/network egress evidence",
    "log_integrity": "SGLang log injection/collection continuity and sealed record producer",
    "unix_ipc": "SGLang process/socket roles and worker trust boundary",
    "model_authorization": "SGLang final model selection and actual grants",
    "stored_responses": "SGLang selected release API availability and object authorization",
    "template_validation": "SGLang tokenizer/template file consumption and rendering semantics",
    "input_validation": "SGLang native input/rejection/code-selection source and producers",
    "sampling_validation": "Normal sampling HTTP collection connected; native consumption/rejection/structured-output proof remains uncollected",
    "engine_sensor": "SGLang normal CUDA graph capture source/callsite; no full graph safety claim",
}

ADDITIONAL_SCOPED_CONSUMERS = {
    'LIF-01': ('owned startup load-call interval; GPU completion and whole resource budgets unverified',
               {'normal_startup_load_only': True}),
    'SUP-07': ('owned cache/compiler call metadata; writer/integrity/consumption scope unverified',
               {'normal_compile_cache_only': True}),
    'SUP-12': ('owned native safe_open constructor metadata; dependency/fallback/effects scope unverified',
               {'normal_safetensors_reader_only': True}),
}


def read_spec(path=DEFAULT_SPEC):
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if (value.get("schema") != "guard-sglang-aws-campaign/1" or value.get("engine") != "sglang"
            or set(value.get("releases", {})) != set(SIDES)
            or type(value.get("expected_checks")) is not int
            or type(value.get("additional_excluded")) is not dict):
        raise ValueError("SGLANG_CAMPAIGN_SPEC_INVALID")
    for release in value["releases"].values():
        if not all(type(release.get(key)) is str and release[key] for key in ("version", "image_tag")):
            raise ValueError("SGLANG_CAMPAIGN_SPEC_INVALID")
    return value


def checks(pack, spec):
    base = set(campaign.campaign_checks(pack))
    excluded = set(spec["additional_excluded"])
    selected = sorted(base - excluded)
    if not excluded <= base or len(selected) != spec["expected_checks"]:
        raise ValueError("SGLANG_CAMPAIGN_SCOPE_CHANGED")
    return selected


def inspect(pack, spec):
    """Static availability is not evidence of a successful execution or security result."""
    rows = []
    for cid in checks(pack, spec):
        check = pack.checks[cid]
        registered = {side: registry.resolve_executor(check.executor, "kubernetes", engine=spec["engine"],
                      version=spec["releases"][side]["version"]) is not None for side in SIDES}
        mode = reviewed_check_settings(cid) if cid in REVIEWED_NORMAL_CASES else {}
        scope = SCOPED_CONSUMERS.get(cid) or ADDITIONAL_SCOPED_CONSUMERS.get(cid)
        if scope is not None:
            mode = scope[1]
        rows.append({"check_id": cid, "question": check.question, "executor": check.executor,
                     "kubernetes_registered": registered, "campaign_mode": mode,
                     "originally_unregistered": cid in ORIGINAL_UNREGISTERED,
                     "executable_scope": scope[0] if scope else (
                         "UNIMPLEMENTED" if cid in ORIGINAL_UNREGISTERED else "existing portable consumer; verify per-check mode"),
                     "whole_check_complete": False,
                     "remaining": WORK.get(check.executor, "Current target/policy bindings and AWS qualification"),
                     "runtime_qualified": False, "execution_status": "NOT_RUN"})
    return {"schema": "guard-sglang-implementation-inventory/1", "spec_sha256": sha256_hex(canonical_json(spec)),
            "pack_ref": pack.ref().model_dump(mode="json"), "releases": spec["releases"],
            "check_count": len(rows), "executor_count": len({r["executor"] for r in rows}),
            "registered_check_count": {s: sum(r["kubernetes_registered"][s] for r in rows) for s in SIDES},
            "registered_executor_count": {s: len({r["executor"] for r in rows if r["kubernetes_registered"][s]})
                                          for s in SIDES},
            "originally_unregistered_count": len(ORIGINAL_UNREGISTERED),
            "originally_unregistered_with_scoped_consumer": len(SCOPED_CONSUMERS),
            "additional_excluded": spec["additional_excluded"], "checks": rows,
            "runtime_qualified": False, "gpu_execution": False}


def configure(pack, spec, environments, policy, targets, *, sides=None, binding="after_baseline", environment_s=False):
    """Never silently omit a check or fall back to a local/managed executor."""
    if len(environments) != len(SIDES):
        raise ValueError("SGLANG_CAMPAIGN_TWO_SIDES_REQUIRED")
    for side, env in zip(SIDES, environments):
        if env.engine.name != spec["engine"] or env.engine.version != spec["releases"][side]["version"]:
            raise ValueError("SGLANG_CAMPAIGN_RELEASE_MISMATCH:" + side)
    wanted = checks(pack, spec)
    if campaign.selected_checks(pack, environments, policy) != wanted:
        raise ValueError("SGLANG_CAMPAIGN_POLICY_SCOPE_MISMATCH")
    result = campaign.build(pack, environments, wanted, targets, sides=sides, binding=binding)
    scoped_consumers = {**SCOPED_CONSUMERS, **ENV_S_SCOPED_OVERRIDES} if environment_s else SCOPED_CONSUMERS
    # Generic campaign defaults must not re-enable a different mode on the
    # engine adapter. Explicit side inputs are conflicts, never silently erased.
    replacements = ORIGINAL_UNREGISTERED | (ENV_S_SCOPED_OVERRIDES.keys() if environment_s else set())
    for cid in replacements & set(wanted):
        generated = reviewed_check_settings(cid) if cid in REVIEWED_NORMAL_CASES else {}
        mode = scoped_consumers.get(cid, ('', {}))[1]
        for key in set(generated) - set(mode):
            for side in SIDES:
                raw = result.get('sides', {}).get(side, {})
                for explicit in (raw.get(pack.checks[cid].executor, {}), raw.get('check_config', {}).get(cid, {})):
                    if key in explicit: raise ValueError('SGLANG_CAMPAIGN_MODE_CONFLICT:' + side + ':' + cid)
            section = result.get('check_config', {}).get(cid, {})
            if key in section:
                if section[key] != generated[key]: raise ValueError('SGLANG_CAMPAIGN_MODE_CONFLICT:' + cid)
                del section[key]
    for cid, (_, mode) in scoped_consumers.items():
        if cid in wanted and mode:
            section = result.setdefault('check_config', {}).setdefault(cid, {})
            for key, value in mode.items():
                if key in section and section[key] != value:
                    raise ValueError('SGLANG_CAMPAIGN_MODE_CONFLICT:' + cid)
                for side in SIDES:
                    raw = result.get('sides', {}).get(side, {})
                    for explicit in (raw.get(pack.checks[cid].executor, {}), raw.get('check_config', {}).get(cid, {})):
                        if key in explicit and explicit[key] != value:
                            raise ValueError('SGLANG_CAMPAIGN_MODE_CONFLICT:' + side + ':' + cid)
                section[key] = value
    for name in sorted({pack.checks[cid].executor for cid in wanted}):
        result["executors"][name] = "kubernetes"
        for side in SIDES:
            section = result["sides"][side].setdefault(name, {})
            if section.get("target", str(targets[side])) != str(targets[side]):
                raise ValueError("SGLANG_CAMPAIGN_TARGET_MISMATCH:" + side)
            section.setdefault("target", str(targets[side]))
    return result


def summarize(report, spec, pack):
    """Project the original RPT, preserving NOT_RUN, failure tags, refs and gaps."""
    from guard.models import Mode, Report
    report = Report.model_validate(report)
    wanted = set(checks(pack, spec))
    selected = [row for row in report.by_check if row.selected]
    if report.mode != Mode.update or len(selected) != len(wanted) or {r.check_id for r in selected} != wanted:
        raise ValueError("SGLANG_CAMPAIGN_REPORT_SCOPE_MISMATCH")
    rows, counts = [], {s: Counter() for s in SIDES}
    for row in sorted(selected, key=lambda row: row.check_id):
        item = {"check_id": row.check_id, "comparison": row.comparison,
                "gaps": [gap.value for gap in row.gaps]}
        for side in SIDES:
            value = getattr(row, side)
            if value is None:
                counts[side]["MISSING_SIDE"] += 1
                item[side] = None
            else:
                item[side] = value.model_dump(mode="json", exclude_none=True)
                counts[side][value.execution_status.value if value.execution_status else "EXECUTION_UNRECORDED"] += 1
        rows.append(item)
    return {"schema": "guard-sglang-campaign-result-summary/1", "report_ref": report.ref().model_dump(mode="json"),
            "official": report.official, "check_count": len(rows), "execution_counts": {s: dict(v) for s, v in counts.items()},
            "release_identity_verified": False, "checks": rows,
            "limitations": ["Scope-only projection: verify RPT input ENV image/version refs independently.",
                            "A security FAIL may represent missing evidence or NOT_RUN; preserve its tags."]}


def _write_new(path, value):
    with Path(path).open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n")


def startup_target(environment, target):
    """Prepare the separate startup identity; never change the ordinary target."""
    from guard.runtime.kubernetes_http import _validate
    from guard.adapters.sglang_serving_sources import source_profile
    if (not environment.hash_ok() or environment.engine.name != 'sglang' or environment.runtime.gpu_count != 1
            or (environment.runtime.tp_size, environment.runtime.pp_size, environment.runtime.dp_size) != (1,1,1)
            or target.get('lab') is not False or target.get('environment_ref') != environment.ref().model_dump(mode='json')):
        raise ValueError('SGLANG_STARTUP_TARGET_SCOPE_INVALID')
    source_profile(environment.engine.version)
    _validate(target, environment)
    from copy import deepcopy
    result=deepcopy(target)
    result['lab']=True
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, default=DEFAULT_SPEC)
    parser.add_argument("--pack", type=Path, default=ROOT / "packs/PACK-BASELINE")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("inspect").add_argument("--out", type=Path, required=True)
    startup=sub.add_parser('startup-target')
    startup.add_argument('--environment',type=Path,required=True)
    startup.add_argument('--target',type=Path,required=True)
    startup.add_argument('--out',type=Path,required=True)
    export = sub.add_parser("inventory-script")
    export.add_argument("--out", type=Path, required=True)
    profiler = sub.add_parser("profiler-assets")
    profiler.add_argument("--version", required=True)
    profiler.add_argument("--out", type=Path, required=True)
    session = sub.add_parser("profiler-session")
    session.add_argument("--version", required=True)
    session.add_argument("--out", type=Path, required=True)
    round_sessions = sub.add_parser('environment-s-sessions')
    round_sessions.add_argument('--out', type=Path, required=True)
    round_sessions.add_argument('--delay-stage', choices=('model-load', 'worker-ready'), required=True)
    round_sessions.add_argument('--delay-max-hold-ms', type=int, required=True)
    round_sessions.add_argument('--observe-source-consumption', action='store_true')
    supply_sessions = sub.add_parser('environment-s-check-supply-sessions')
    supply_sessions.add_argument('--sessions', type=Path, required=True)
    supply_sessions.add_argument('--config', type=Path, required=True)
    supply_sessions.add_argument('--side', action='append', choices=SIDES)
    workloads = sub.add_parser('environment-s-workloads')
    for field in ('sessions', 'inputs', 'out'):
        workloads.add_argument(f'--{field}', type=Path, required=True)
    stage_node = sub.add_parser('environment-s-stage-node')
    stage_node.add_argument('--sessions', type=Path, required=True)
    stage_node.add_argument('--workloads', type=Path, required=True)
    stage_node.add_argument('--side', choices=SIDES, required=True)
    policy = sub.add_parser('environment-s-policy')
    policy.add_argument('--declarations', type=Path, required=True)
    policy.add_argument('--out', type=Path, required=True)
    environments = sub.add_parser('environment-s-environments')
    targets = sub.add_parser('environment-s-targets')
    for command_parser in (environments, targets):
        for field in ('node', 'gpu-query', 'model-inventory', 'out'):
            command_parser.add_argument(f'--{field}', type=Path, required=True)
        command_parser.add_argument('--example', action='store_true')
    for field in ('workloads', 'environment', 'namespace', 'engine-pod', 'probe-pod'):
        targets.add_argument(f'--{field}', type=Path, required=True)
    for field in ('cilium-namespace', 'cilium-daemonset', 'cilium-pod'):
        targets.add_argument(f'--{field}', type=Path)
    targets.add_argument('--context', required=True)
    targets.add_argument('--side', choices=SIDES, required=True)
    gateway = sub.add_parser('environment-s-gateway')
    for field in ('environment', 'target', 'expectations', 'namespace', 'gateway-before', 'gateway-after',
                  'service', 'endpoint-slices', 'status', 'out'):
        gateway.add_argument(f'--{field}', type=Path, required=True)
    gateway_status = sub.add_parser('environment-s-gateway-status')
    for field in ('expectations', 'out'):
        gateway_status.add_argument(f'--{field}', type=Path, required=True)
    gateway_status.add_argument('--port', type=int, required=True)
    gateway_status.add_argument('--kind', choices=('gateway', 'collectors'), default='gateway')
    gateway_response = sub.add_parser('environment-s-gateway-response')
    for field in ('gateway', 'environment', 'target', 'out'):
        gateway_response.add_argument(f'--{field}', type=Path, required=True)
    gateway_response.add_argument('--port', type=int, required=True)
    obs01 = sub.add_parser('environment-s-obs01-record')
    for field in ('gateway', 'status', 'journal', 'producer', 'out'):
        obs01.add_argument(f'--{field}', type=Path, required=True)
    for field in ('producer-sha256', 'request-sha256', 'actor-sha256'):
        obs01.add_argument(f'--{field}', required=True)
    obs01.add_argument('--collection-session')
    obs01.add_argument('--response-capture', type=Path)
    snapshot = sub.add_parser('environment-s-obs11-snapshot')
    snapshot.add_argument('--kind', choices=('management-source', 'observations', 'collector-status'), required=True)
    snapshot.add_argument('--journal', type=Path, required=True)
    snapshot.add_argument('--out', type=Path, required=True)
    obs11 = sub.add_parser('environment-s-obs11-package')
    for field in ('sessions', 'environment', 'target', 'policy', 'selection', 'source', 'before', 'after', 'out'):
        obs11.add_argument(f'--{field}', type=Path, required=True)
    for field in ('outage-selection', 'collector-before', 'collector-failed', 'during', 'recovered-journal', 'collector-recovered'):
        obs11.add_argument(f'--{field}', type=Path)
    obs11.add_argument('--notice-marker', type=Path)
    obs11.add_argument('--notice-acknowledgement', type=Path)
    obs11.add_argument('--side', choices=SIDES, required=True)
    obs11.add_argument('--runtime-environment', required=True)
    obs11.add_argument('--max-source-clock-error-ms', type=int, required=True)
    obs11_publish = sub.add_parser('environment-s-obs11-publish')
    for field in ('bundle', 'workloads', 'environment', 'target'):
        obs11_publish.add_argument(f'--{field}', type=Path, required=True)
    obs11_publish.add_argument('--side', choices=SIDES, required=True)
    obs11_mark = sub.add_parser('environment-s-obs11-mark-gap')
    for field in ('environment', 'target', 'policy', 'source', 'normal-after', 'during', 'failed', 'out'):
        obs11_mark.add_argument(f'--{field}', type=Path, required=True)
    for field in ('runtime-environment', 'record', 'event-id'):
        obs11_mark.add_argument(f'--{field}', required=True)
    obs11_mark.add_argument('--max-source-clock-error-ms', type=int, required=True)
    obs11_ack = sub.add_parser('environment-s-obs11-acknowledge')
    obs11_ack.add_argument('--marker', type=Path, required=True)
    obs11_ack.add_argument('--out', type=Path, required=True)
    combined = sub.add_parser('combined-session')
    combined.add_argument('--version', required=True)
    combined.add_argument('--out', type=Path, required=True)
    combined.add_argument('--include-log-integrity', action='store_true')
    combined.add_argument('--include-initialization', action='store_true')
    combined.add_argument('--include-usage-network', action='store_true')
    combined.add_argument('--include-model-selection', action='store_true')
    combined.add_argument('--include-input-path', action='store_true')
    combined.add_argument('--include-request-flow', action='store_true')
    combined.add_argument('--include-scheduler-flow', action='store_true')
    combined.add_argument('--include-cuda-graph', action='store_true')
    combined.add_argument('--include-stored-responses', action='store_true')
    combined.add_argument('--include-audit-auth', action='store_true')
    combined.add_argument('--include-supply', action='store_true')
    supply_collect = sub.add_parser('collect-supply')
    for field in ('environment', 'target', 'prepared', 'out'):
        supply_collect.add_argument('--' + field, type=Path, required=True)
    supply_collect.add_argument('--slot', choices=('sup07', 'sup12', 'supconsumption'), required=True)
    supply_collect.add_argument('--seal', action='store_true')
    supply_collect.add_argument('--kubectl', default='kubectl')
    combined.add_argument('--initialization-delay-stage', choices=('model-load', 'worker-ready'))
    combined.add_argument('--initialization-delay-max-hold-ms', type=int)
    recording = sub.add_parser("profiler-recording")
    recording.add_argument("--prepared", type=Path, required=True)
    recording.add_argument("--recording", type=Path, required=True)
    recording.add_argument("--out", type=Path, required=True)
    identity_recording = sub.add_parser("request-identity-recording")
    identity_recording.add_argument("--prepared", type=Path, required=True)
    identity_recording.add_argument("--recording", type=Path, required=True)
    identity_recording.add_argument("--out", type=Path, required=True)
    log_recording = sub.add_parser('log-integrity-recording')
    log_recording.add_argument('--prepared', type=Path, required=True)
    log_recording.add_argument('--recording', type=Path, required=True)
    log_recording.add_argument('--out', type=Path, required=True)
    log_collect = sub.add_parser('collect-log-integrity')
    for field in ('environment', 'target', 'prepared', 'out'):
        log_collect.add_argument('--' + field, type=Path, required=True)
    log_collect.add_argument('--seal', action='store_true')
    log_collect.add_argument('--kubectl', default='kubectl')
    init_recording = sub.add_parser('initialization-recording')
    for field in ('prepared', 'recording', 'out'):
        init_recording.add_argument('--' + field, type=Path, required=True)
    init_recording.add_argument('--component', choices=('stages', 'admission', 'delay'), required=True)
    init_collect = sub.add_parser('collect-initialization')
    for field in ('environment', 'target', 'prepared', 'out'):
        init_collect.add_argument('--' + field, type=Path, required=True)
    init_collect.add_argument('--component', choices=('stages', 'admission', 'delay'), required=True)
    init_collect.add_argument('--seal', action='store_true')
    init_collect.add_argument('--kubectl', default='kubectl')
    init_trial = sub.add_parser('startup-candidate')
    for field in ('environment', 'target', 'prepared', 'out'):
        init_trial.add_argument('--' + field, type=Path, required=True)
    init_trial.add_argument('--kubectl', default='kubectl')
    init_scenario = sub.add_parser('initialization-scenario')
    init_scenario.add_argument('--prepared', type=Path, required=True)
    init_scenario.add_argument('--out', type=Path, required=True)
    usage_collect = sub.add_parser('collect-usage-network')
    for field in ('environment', 'target', 'prepared', 'out'):
        usage_collect.add_argument('--' + field, type=Path, required=True)
    usage_collect.add_argument('--slot', choices=('obs04', 'obs05', 'plt07'), required=True)
    usage_collect.add_argument('--seal', action='store_true')
    usage_collect.add_argument('--kubectl', default='kubectl')
    usage_recording = sub.add_parser('usage-network-recording')
    for field in ('prepared', 'recording', 'out'):
        usage_recording.add_argument('--' + field, type=Path, required=True)
    usage_recording.add_argument('--slot', choices=('obs04', 'obs05', 'plt07'), required=True)
    model_collect = sub.add_parser('collect-model-selection')
    for field in ('environment', 'target', 'prepared', 'out'):
        model_collect.add_argument('--' + field, type=Path, required=True)
    model_collect.add_argument('--seal', action='store_true')
    model_collect.add_argument('--kubectl', default='kubectl')
    model_recording = sub.add_parser('model-selection-recording')
    for field in ('prepared', 'recording', 'out'):
        model_recording.add_argument('--' + field, type=Path, required=True)
    input_collect = sub.add_parser('collect-input-path')
    for field in ('environment', 'target', 'prepared', 'out'):
        input_collect.add_argument('--' + field, type=Path, required=True)
    input_collect.add_argument('--slot', choices=('req08', 'req09', 'sup08', 'sup13'), required=True)
    input_collect.add_argument('--seal', action='store_true')
    input_collect.add_argument('--kubectl', default='kubectl')
    input_recording = sub.add_parser('input-path-recording')
    for field in ('prepared', 'recording', 'out'):
        input_recording.add_argument('--' + field, type=Path, required=True)
    input_recording.add_argument('--slot', choices=('req08', 'req09', 'sup08', 'sup13'), required=True)
    profiler_collect = sub.add_parser("collect-profiler")
    for field in ('environment', 'target', 'prepared', 'out'):
        profiler_collect.add_argument('--' + field, type=Path, required=True)
    profiler_collect.add_argument('--kubectl', default='kubectl')
    profiler_collect.add_argument('--seal', action='store_true', help='Close owned observer files only; does not stop the native profiler')
    identity_collect = sub.add_parser('collect-request-identity')
    for field in ('environment', 'target', 'prepared', 'out'):
        identity_collect.add_argument('--' + field, type=Path, required=True)
    identity_collect.add_argument('--slot', choices=('lif10', 'lif12', 'req12'), required=True)
    identity_collect.add_argument('--kubectl', default='kubectl')
    identity_collect.add_argument('--seal', action='store_true', help='Close this observer session only; does not cancel an engine request')
    audit_collect=sub.add_parser('collect-audit-auth')
    for field in ('environment','target','prepared','out'):
        audit_collect.add_argument('--'+field,type=Path,required=True)
    audit_collect.add_argument('--slot',choices=('obs01','plt12'),required=True)
    audit_collect.add_argument('--kubectl',default='kubectl')
    audit_collect.add_argument('--seal',action='store_true')
    summary = sub.add_parser("summarize")
    summary.add_argument("--report", type=Path, required=True)
    summary.add_argument("--out", type=Path, required=True)
    installed = sub.add_parser("collect-installed")
    installed.add_argument("--environment", type=Path, required=True)
    installed.add_argument("--target", type=Path, required=True)
    installed.add_argument("--out", type=Path, required=True)
    installed.add_argument("--kubectl", default="kubectl")
    config = sub.add_parser("configure")
    for field in ("policy", "baseline", "candidate", "baseline-target", "candidate-target", "out"):
        config.add_argument("--" + field, type=Path, required=True)
    config.add_argument("--sides", type=Path)
    config.add_argument("--fragment", action="append", default=[], metavar="[SIDE=]PATH")
    config.add_argument('--environment-s-sessions', type=Path)
    config.add_argument('--environment-s-obs01-producer', type=Path)
    config.add_argument('--environment-s-obs01-producer-sha256')
    config.add_argument('--environment-s-plt12-mounted-file', action='store_true')
    config.add_argument('--environment-s-observe-source-consumption', action='store_true')
    config.add_argument('--environment-s-obs11-dependencies', type=Path)
    for side in SIDES:
        config.add_argument(f'--{side}-startup-target', type=Path)
    config.add_argument("--binding", choices=sorted(campaign.CANDIDATE_BINDINGS), default="after_baseline")
    args = parser.parse_args(argv)
    if getattr(args, 'out', None) is not None and args.out.exists():
        raise SystemExit("SGLANG_CAMPAIGN_OUTPUT_EXISTS")
    if args.command == 'environment-s-sessions':
        from tools import sglang_env_s_sessions

        sglang_env_s_sessions.validate_releases(read_spec(args.spec))
        result = sglang_env_s_sessions.prepare(args.out, delay_stage=args.delay_stage,
            delay_max_hold_ms=args.delay_max_hold_ms, observe_source_consumption=args.observe_source_consumption)
        print(json.dumps({'out': str(args.out), 'versions': [row['version'] for row in result['sides'].values()],
                          'obs11_records_prepared': 0, 'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'environment-s-workloads':
        from tools import sglang_env_s_workloads

        result = sglang_env_s_workloads.render(args.sessions, args.inputs, args.out, read_spec(args.spec))
        print(json.dumps({'out': str(args.out), 'versions': [row['version'] for row in result['sides'].values()],
                          'live_target_bound': result['live_target_bound'], 'gpu_execution': result['gpu_execution']}))
        return
    if args.command == 'environment-s-check-supply-sessions':
        import tomllib
        from tools import sglang_env_s_sessions

        raw = args.config.read_text(encoding='utf-8')
        config = json.loads(raw) if args.config.suffix == '.json' else tomllib.loads(raw)
        verified = sglang_env_s_sessions.validate_supply_bindings(
            args.sessions, config, load_pack(args.pack), sides=tuple(args.side or SIDES))
        print(json.dumps({'verified_supply_bindings': verified}))
        return
    if args.command == 'environment-s-stage-node':
        from tools import sglang_env_s_workloads

        result = sglang_env_s_workloads.stage_node(args.sessions, args.workloads, args.side)
        print(json.dumps(result))
        return
    if args.command == 'environment-s-policy':
        from tools import sglang_env_s_policy

        result = sglang_env_s_policy.prepare(load_pack(args.pack), read_spec(args.spec), args.declarations, args.out)
        print(json.dumps({'out': str(args.out), 'checks_per_side': result['checks_per_side'],
                          'execution_rows': result['execution_rows'], 'data_origin': result['data_origin']}))
        return
    if args.command in {'environment-s-environments', 'environment-s-targets'}:
        from tools import sglang_env_s_targets

        if args.command == 'environment-s-environments':
            result = sglang_env_s_targets.prepare_environments(spec=read_spec(args.spec), node_path=args.node,
                gpu_path=args.gpu_query, inventory_path=args.model_inventory, example=args.example, out=args.out)
            print(json.dumps({'out': str(args.out), 'environments': sorted(result['environments']),
                              'data_origin': result['data_origin'], 'live_cluster_contacted': False}))
            return
        cilium = {name: getattr(args, name.replace('-', '_')) for name in (
            'cilium-namespace', 'cilium-daemonset', 'cilium-pod') if getattr(args, name.replace('-', '_')) is not None}
        result = sglang_env_s_targets.prepare(spec=read_spec(args.spec), workload_path=args.workloads, side=args.side,
            environment_path=args.environment, namespace_path=args.namespace, engine_path=args.engine_pod,
            probe_path=args.probe_pod, node_path=args.node, gpu_path=args.gpu_query, inventory_path=args.model_inventory,
            context=args.context, example=args.example, out=args.out, cilium_paths=cilium or None)
        print(json.dumps({'out': str(args.out), 'side': result['side'], 'version': result['version'],
                          'data_origin': result['data_origin'], 'live_cluster_contacted': False, 'gpu_execution': False}))
        return
    if args.command in {'environment-s-gateway', 'environment-s-gateway-status', 'environment-s-gateway-response'}:
        from tools import sglang_env_s_gateway

        if args.command == 'environment-s-gateway-response':
            receipt = sglang_env_s_gateway.capture_response(gateway=args.gateway, environment=args.environment,
                target=args.target, port=args.port, out=args.out)
            print(json.dumps({'out': str(args.out), 'request_sha256': receipt['request_sha256'],
                              'response_body_sha256': receipt['response_body_sha256']}))
            return
        if args.command == 'environment-s-gateway-status':
            digest = sglang_env_s_gateway.capture_status(expectations=args.expectations, port=args.port, out=args.out,
                                                         kind=args.kind)
            print(json.dumps({'out': str(args.out), 'status_sha256': digest}))
            return
        paths = {name: getattr(args, name.replace('-', '_')) for name in (
            'environment', 'target', 'expectations', 'namespace', 'gateway-before', 'gateway-after',
            'service', 'endpoint-slices', 'status')}
        result = sglang_env_s_gateway.prepare(paths=paths, out=args.out)
        print(json.dumps({'out': str(args.out), 'data_origin': result['data_origin'],
                          'policy_profile': result['policy_profile'], 'saved_records_consistent': True}))
        return
    if args.command == 'environment-s-obs11-snapshot':
        from tools import sglang_env_s_obs11

        result = sglang_env_s_obs11.snapshot(args.journal, args.out, kind=args.kind)
        print(json.dumps({'out': str(args.out), 'journal_sha256': result['journal_sha256']}))
        return
    if args.command == 'environment-s-obs01-record':
        from tools import sglang_env_s_obs01

        result = sglang_env_s_obs01.prepare(gateway=args.gateway, status=args.status, journal=args.journal,
            producer=args.producer, producer_sha256=args.producer_sha256, request_sha256=args.request_sha256,
            actor_sha256=args.actor_sha256, out=args.out, collection_session=args.collection_session,
            response_capture=args.response_capture)
        print(json.dumps({'out': str(args.out), 'record_sha256': result['record_sha256'],
                          'data_origin': result['data_origin']}))
        return
    if args.command == 'environment-s-obs11-package':
        from guard.collectors.file import load_bounded_json, load_environment, load_policy
        from tools import sglang_env_s_obs11, sglang_env_s_obs11_outage

        outage = {field: getattr(args, field.replace('-', '_')) for field in sglang_env_s_obs11_outage.SOURCES}
        if (args.outage_selection is not None or any(outage.values())) and not (args.outage_selection and all(outage.values())):
            parser.error('OBS-11 outage inputs must be provided together')
        notice = {'marker': args.notice_marker, 'acknowledgement': args.notice_acknowledgement}
        if any(notice.values()) and not all(notice.values()):
            parser.error('OBS-11 notice marker and acknowledgement must be provided together')
        result = sglang_env_s_obs11.package(rounds=args.sessions, side=args.side, env=load_environment(args.environment),
            target=load_bounded_json(args.target), policy=load_policy(args.policy, load_pack(args.pack)),
            runtime_environment=args.runtime_environment, selection=load_bounded_json(args.selection),
            max_source_clock_error_ms=args.max_source_clock_error_ms, source=args.source, before=args.before,
            after=args.after, out=args.out, outage=outage if args.outage_selection else None,
            outage_selection=load_bounded_json(args.outage_selection) if args.outage_selection else None,
            notice=notice if all(notice.values()) else None)
        print(json.dumps({'out': str(args.out), 'normal_arrival_count': result['normal_arrival_count'],
                          'recovered_outage_count': result['recovered_outage_count'],
                          'data_origin': result['data_origin'], 'outage_and_alert_assessed': False,
                          'notices_observed': len(result.get('notice_timing', ())), 'gpu_execution': False}))
        return
    if args.command in {'environment-s-obs11-mark-gap', 'environment-s-obs11-acknowledge'}:
        from guard.collectors.file import load_bounded_json, load_environment, load_policy
        from tools import sglang_env_s_obs11_notice

        if args.command == 'environment-s-obs11-acknowledge':
            result = sglang_env_s_obs11_notice.acknowledge(args.marker, args.out)
        else:
            result = sglang_env_s_obs11_notice.mark(source=args.source, normal_after=args.normal_after,
                during=args.during, failed=args.failed, env=load_environment(args.environment),
                target=load_bounded_json(args.target), policy=load_policy(args.policy, load_pack(args.pack)),
                environment=args.runtime_environment, record=args.record, event_id=args.event_id,
                clock_error_ms=args.max_source_clock_error_ms, out=args.out)
        print(json.dumps({'out': str(args.out), 'schema': result['schema']}))
        return
    if args.command == 'environment-s-obs11-publish':
        from guard.collectors.file import load_bounded_json, load_environment
        from tools import sglang_env_s_obs11

        result = sglang_env_s_obs11.publish(bundle=args.bundle, workloads_path=args.workloads,
            env=load_environment(args.environment), target=load_bounded_json(args.target), side=args.side)
        print(json.dumps(result))
        return
    if args.command == 'startup-target':
        from guard.collectors.file import load_bounded_json
        from guard.models import Environment
        environment=Environment.model_validate(load_bounded_json(args.environment))
        target=load_bounded_json(args.target)
        result=startup_target(environment,target)
        _write_new(args.out,result)
        print(json.dumps({'schema':'guard-sglang-startup-target-preparation/1',
            'ordinary_target_sha256':sha256_hex(canonical_json(target)),
            'startup_target_sha256':sha256_hex(canonical_json(result)),
            'environment_ref':environment.ref().model_dump(mode='json'),
            'runtime_qualified':False,'gpu_execution':False,'workloads_mutated':False}))
        return 0
    if args.command == 'combined-session':
        from guard.adapters.sglang_combined_preparation import write_session
        delay = None
        if args.initialization_delay_stage is not None or args.initialization_delay_max_hold_ms is not None:
            if not args.include_initialization or args.initialization_delay_stage is None or args.initialization_delay_max_hold_ms is None:
                raise SystemExit('SGLANG_INITIALIZATION_EXPLICIT_DELAY_OPTIONS_REQUIRED')
            delay = {'stage': args.initialization_delay_stage, 'tp_rank': 0, 'pp_rank': 0,
                     'max_hold_ms': args.initialization_delay_max_hold_ms}
        receipt = write_session(args.out, args.version, include_log_integrity=args.include_log_integrity,
                                include_initialization=args.include_initialization, initialization_delay=delay,
                                include_usage_network=args.include_usage_network, include_model_selection=args.include_model_selection,
                                include_input_path=args.include_input_path, include_request_flow=args.include_request_flow,
                                include_scheduler_flow=args.include_scheduler_flow,include_cuda_graph=args.include_cuda_graph,include_stored_responses=args.include_stored_responses,include_audit_auth=args.include_audit_auth,include_supply=args.include_supply)
        print(json.dumps({'out': str(args.out), 'public_assets': len(receipt['assets']),
            'private_file_count': len(receipt['private_files']), 'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'collect-supply':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json, load_environment
        from guard.collectors.owned_profiler import collect
        from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        env, target, prepared = load_environment(args.environment), load_bounded_json(args.target), load_bounded_json(args.prepared)
        strategy = get_provider(env.engine.name).evidence_contract('supply_candidate_collection', env, prepared,
            args.slot, 'seal' if args.seal else 'read')
        value = collect(KubernetesHTTP(target, env, duration=60, binary=args.kubectl, profile=REQUEST_BINDING_PROFILE),
            strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='supply')
        _write_new(args.out, value)
        print(json.dumps({'out': str(args.out), 'slot': args.slot, 'data_origin': value['data_origin'],
                          'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'collect-audit-auth':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json,load_environment
        from guard.collectors.owned_profiler import collect
        from guard.runtime.engine_http import KubernetesHTTP,REQUEST_BINDING_PROFILE
        env,target,prepared=load_environment(args.environment),load_bounded_json(args.target),load_bounded_json(args.prepared)
        strategy=get_provider(env.engine.name).evidence_contract('audit_auth_candidate_collection',env,prepared,args.slot,'seal' if args.seal else 'read')
        value=collect(KubernetesHTTP(target,env,duration=60,binary=args.kubectl,profile=REQUEST_BINDING_PROFILE),strategy,
            target=target,target_sha256=sha256_hex(canonical_json(target)),kind='audit-auth')
        _write_new(args.out,value)
        print(json.dumps({'out':str(args.out),'slot':args.slot,'data_origin':value['data_origin'],
            'audit_record_delivery_verified':False,'copy_treatment_verified':False,'runtime_qualified':False,'gpu_execution':False}))
        return
    if args.command == 'collect-input-path':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json, load_environment
        from guard.collectors.owned_profiler import collect
        from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        env, target, prepared = load_environment(args.environment), load_bounded_json(args.target), load_bounded_json(args.prepared)
        strategy = get_provider(env.engine.name).evidence_contract('input_path_candidate_collection', env, prepared,
            args.slot, 'seal' if args.seal else 'read')
        value = collect(KubernetesHTTP(target, env, duration=60, binary=args.kubectl, profile=REQUEST_BINDING_PROFILE),
            strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='input-path')
        _write_new(args.out, value)
        print(json.dumps({'out': str(args.out), 'slot': args.slot, 'data_origin': value['data_origin'], 'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'input-path-recording':
        from guard.collectors.file import load_bounded_json
        from guard.adapters.sglang_input_path_preparation import validate_session
        from guard.adapters.sglang_input_path_recording import parse_recording
        prepared = load_bounded_json(args.prepared)
        if 'input_path' in prepared:
            from guard.adapters.sglang_combined_preparation import validate_session as validate_combined
            validate_combined(prepared);prepared = prepared['input_path'][args.slot]
        validate_session(prepared)
        if prepared['slot'] != args.slot: raise ValueError('SGLANG_INPUT_SLOT_INVALID')
        with args.recording.open('rb') as stream: raw = stream.read(2 * 1024**2 + 1)
        rows, summary = parse_recording(raw, prepared)
        _write_new(args.out, {'schema': 'guard-unbound-input-path-recording-report/1', 'summary': summary,
            'recording_sha256': sha256_hex(raw), 'record_count': len(rows), 'data_origin': 'DECLARED',
            'runtime_qualified': False, 'gpu_execution': False, 'is_product_evidence_or_report': False})
        return
    if args.command == 'collect-model-selection':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json, load_environment
        from guard.collectors.owned_profiler import collect
        from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        env, target, prepared = load_environment(args.environment), load_bounded_json(args.target), load_bounded_json(args.prepared)
        strategy = get_provider(env.engine.name).evidence_contract('model_selection_candidate_collection', env, prepared,
            'seal' if args.seal else 'read')
        value = collect(KubernetesHTTP(target, env, duration=60, binary=args.kubectl, profile=REQUEST_BINDING_PROFILE),
            strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='model-selection')
        _write_new(args.out, value)
        print(json.dumps({'out': str(args.out), 'data_origin': value['data_origin'], 'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'model-selection-recording':
        from guard.collectors.file import load_bounded_json
        from guard.adapters.sglang_model_selection_preparation import validate_session
        from guard.adapters.sglang_model_selection_recording import parse_recording
        prepared = load_bounded_json(args.prepared)
        if 'model_selection' in prepared:
            from guard.adapters.sglang_combined_preparation import validate_session as validate_combined
            validate_combined(prepared)
            prepared = prepared['model_selection']
        validate_session(prepared)
        with args.recording.open('rb') as stream: raw = stream.read(2 * 1024**2 + 1)
        rows, summary = parse_recording(raw, prepared)
        _write_new(args.out, {'schema': 'guard-unbound-model-selection-recording-report/1', 'summary': summary,
            'recording_sha256': sha256_hex(raw), 'record_count': len(rows), 'data_origin': 'DECLARED',
            'runtime_qualified': False, 'gpu_execution': False, 'is_product_evidence_or_report': False})
        return
    if args.command == 'initialization-recording':
        from guard.collectors.file import load_bounded_json
        from guard.adapters.sglang_initialization_preparation import validate_session
        from guard.adapters.sglang_initialization_recording import parse_recording as parse_stages
        from guard.adapters.sglang_initialization_delay_recording import parse_recording as parse_delay
        from guard.adapters.sglang_request_identity_recording import parse_recording as parse_admission
        prepared = load_bounded_json(args.prepared)
        digest = sha256_hex(canonical_json(prepared))
        if type(prepared) is dict and 'initialization' in prepared:
            from guard.adapters.sglang_combined_preparation import validate_session as validate_combined
            validate_combined(prepared)
            prepared = prepared['initialization']
        validate_session(prepared)
        with args.recording.open('rb') as stream:
            raw = stream.read(2 * 1024**2 + 1)
        rows, summary = (parse_stages(raw, prepared) if args.component == 'stages'
                         else parse_delay(raw, prepared) if args.component == 'delay'
                         else parse_admission(raw, prepared['admission']))
        _write_new(args.out, {'schema': 'guard-unbound-initialization-recording-report/1',
            'component': args.component, 'data_origin': 'DECLARED', 'prepared_sha256': digest,
            'recording_sha256': sha256_hex(raw), 'record_count': len(rows), 'summary': summary,
            'gaps': ['current_container_process_and_source_binding_unverified', 'native_producer_unregistered',
                     'startup_delay_and_gate_correspondence_unverified'],
            'runtime_qualified': False, 'gpu_execution': False, 'is_product_evidence_or_report': False})
        print(json.dumps({'out': str(args.out), 'component': args.component, 'record_count': len(rows),
                          'runtime_qualified': False, 'gpu_execution': False, 'is_product_evidence_or_report': False}))
        return
    if args.command == 'initialization-scenario':
        from guard.collectors.file import load_bounded_json
        from guard.adapters.sglang_initialization_control import scenario
        _write_new(args.out, scenario(load_bounded_json(args.prepared)))
        print(json.dumps({'out': str(args.out), 'is_policy': False, 'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'usage-network-recording':
        from guard.collectors.file import load_bounded_json
        from guard.adapters.sglang_usage_network_preparation import validate_session
        from guard.adapters.sglang_usage_network_recording import parse_recording
        prepared = load_bounded_json(args.prepared)
        digest = sha256_hex(canonical_json(prepared))
        if type(prepared) is dict and 'usage_network' in prepared:
            from guard.adapters.sglang_combined_preparation import validate_session as validate_combined
            validate_combined(prepared)
            prepared = prepared['usage_network'][args.slot]
        validate_session(prepared)
        if prepared['slot'] != args.slot: raise ValueError('SGLANG_USAGE_NETWORK_RECORDING_SLOT_MISMATCH')
        with args.recording.open('rb') as stream: raw = stream.read(2 * 1024**2 + 1)
        rows, summary = parse_recording(raw, prepared)
        _write_new(args.out, {'schema': 'guard-unbound-usage-network-recording-report/1',
            'prepared_sha256': digest, 'recording_sha256': sha256_hex(raw), 'slot': args.slot, 'record_count': len(rows),
            'summary': summary, 'data_origin': 'DECLARED', 'runtime_qualified': False, 'gpu_execution': False,
            'is_product_evidence_or_report': False})
        print(json.dumps({'out': str(args.out), 'slot': args.slot, 'runtime_qualified': False,
                          'gpu_execution': False, 'is_product_evidence_or_report': False}))
        return
    if args.command == 'collect-usage-network':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json, load_environment
        from guard.collectors.owned_profiler import collect
        from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        env, target, prepared = load_environment(args.environment), load_bounded_json(args.target), load_bounded_json(args.prepared)
        strategy = get_provider(env.engine.name).evidence_contract('usage_network_candidate_collection', env, prepared,
            args.slot, 'seal' if args.seal else 'read')
        transport = KubernetesHTTP(target, env, duration=60, binary=args.kubectl, profile=REQUEST_BINDING_PROFILE)
        result = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='usage-network')
        _write_new(args.out, result)
        print(json.dumps({'out': str(args.out), 'slot': args.slot, 'data_origin': result['data_origin'],
            'runtime_qualified': False, 'gpu_execution': False, 'all_network_traffic_observed': False}))
        return
    if args.command == 'startup-candidate':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json, load_environment
        from guard.runtime.kubernetes_candidate_initialization import KubernetesCandidateInitializationHTTP
        from guard.runtime.candidate_startup_campaign import run
        env, target, prepared = load_environment(args.environment), load_bounded_json(args.target), load_bounded_json(args.prepared)
        strategy = get_provider(env.engine.name).evidence_contract('candidate_initialization_control', env, prepared, args.prepared)
        transport = KubernetesCandidateInitializationHTTP(target, env, strategy=strategy['http'], binary=args.kubectl)
        result = run(transport, strategy, target=target)
        _write_new(args.out, result)
        print(json.dumps({'out': str(args.out), 'data_origin': result['data_origin'], 'gaps': result['gaps'],
            'runtime_qualified': False, 'gpu_execution': False, 'is_product_evidence_or_report': False}))
        return
    if args.command == 'collect-initialization':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json, load_environment
        from guard.collectors.owned_profiler import collect
        from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        env, target, prepared = load_environment(args.environment), load_bounded_json(args.target), load_bounded_json(args.prepared)
        strategy = get_provider(env.engine.name).evidence_contract('initialization_candidate_collection', env, prepared,
            args.component, 'seal' if args.seal else 'read')
        transport = KubernetesHTTP(target, env, duration=60, binary=args.kubectl, profile=REQUEST_BINDING_PROFILE)
        result = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='initialization')
        _write_new(args.out, result)
        print(json.dumps({'out': str(args.out), 'component': args.component, 'data_origin': result['data_origin'],
            'observer_files_collected': True, 'actual_service_admission_verified': False,
            'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'log-integrity-recording':
        from guard.collectors.file import load_bounded_json
        from guard.adapters.sglang_log_integrity_recording import parse_recording
        prepared = load_bounded_json(args.prepared)
        prepared_sha256 = sha256_hex(canonical_json(prepared))
        if type(prepared) is dict and 'log_integrity' in prepared:
            from guard.adapters.sglang_combined_preparation import validate_session
            validate_session(prepared)
            if 'log_integrity' not in prepared:
                raise SystemExit('SGLANG_LOG_INTEGRITY_COMBINED_SESSION_REQUIRED')
            prepared = prepared['log_integrity']
        with args.recording.open('rb') as stream:
            raw = stream.read(2 * 1024**2 + 1)
        rows, summary = parse_recording(raw, prepared)
        _write_new(args.out, {'schema': 'guard-unbound-log-integrity-recording-report/1',
            'data_origin': 'DECLARED', 'prepared_sha256': prepared_sha256,
            'recording_sha256': sha256_hex(raw), 'record_count': len(rows), 'summary': summary,
            'gaps': ['current_container_process_and_source_binding_unverified', 'native_producer_unregistered',
                     'raw_stdout_boundary_and_display_unverified'],
            'runtime_qualified': False, 'gpu_execution': False, 'is_product_evidence_or_report': False})
        print(json.dumps({'out': str(args.out), 'record_count': len(rows), 'runtime_qualified': False,
                          'gpu_execution': False, 'is_product_evidence_or_report': False}))
        return
    if args.command == 'collect-log-integrity':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json, load_environment
        from guard.collectors.owned_profiler import collect
        from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        env, target, prepared = load_environment(args.environment), load_bounded_json(args.target), load_bounded_json(args.prepared)
        strategy = get_provider(env.engine.name).evidence_contract('log_integrity_candidate_collection', env, prepared,
            'seal' if args.seal else 'read')
        transport = KubernetesHTTP(target, env, duration=60, binary=args.kubectl, profile=REQUEST_BINDING_PROFILE)
        result = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='log-integrity')
        _write_new(args.out, result)
        print(json.dumps({'out': str(args.out), 'data_origin': result['data_origin'],
            'observer_files_collected': True, 'stdout_delivery_verified': False,
            'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'collect-request-identity':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json, load_environment
        from guard.collectors.owned_profiler import collect
        from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        env, target, prepared = load_environment(args.environment), load_bounded_json(args.target), load_bounded_json(args.prepared)
        strategy = get_provider(env.engine.name).evidence_contract('request_identity_candidate_collection', env, prepared,
            args.slot, 'seal' if args.seal else 'read')
        transport = KubernetesHTTP(target, env, duration=60, binary=args.kubectl, profile=REQUEST_BINDING_PROFILE)
        value = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='request-identity')
        _write_new(args.out, value)
        print(json.dumps({'out': str(args.out), 'slot': args.slot, 'data_origin': value['data_origin'],
            'observer_files_collected': True, 'engine_request_cancel_requested': False,
            'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'request-identity-recording':
        from guard.adapters.sglang_request_identity_recording import parse_recording
        from guard.collectors.file import load_bounded_json
        prepared = load_bounded_json(args.prepared)
        with args.recording.open('rb') as stream:
            raw = stream.read(2 * 1024**2 + 1)
        rows, summary = parse_recording(raw, prepared)
        _write_new(args.out, {'schema': 'guard-unbound-request-identity-recording-report/1',
            'data_origin': 'DECLARED', 'prepared_sha256': sha256_hex(canonical_json(prepared)),
            'recording_sha256': sha256_hex(raw), 'record_count': len(rows), 'summary': summary,
            'gaps': ['current_container_process_and_source_binding_unverified', 'native_producer_unregistered',
                     'per_check_collection_boundaries_unverified', 'actual_retry_output_and_gpu_release_unverified'],
            'runtime_qualified': False, 'gpu_execution': False, 'is_product_evidence_or_report': False})
        print(json.dumps({'out': str(args.out), 'record_count': len(rows), 'runtime_qualified': False,
                          'gpu_execution': False, 'is_product_evidence_or_report': False}))
        return
    if args.command == 'collect-profiler':
        from guard.adapters.engine_provider import get_provider
        from guard.collectors.file import load_bounded_json, load_environment
        from guard.collectors.owned_profiler import collect
        from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        env = load_environment(args.environment)
        target = load_bounded_json(args.target)
        prepared = load_bounded_json(args.prepared)
        strategy = get_provider(env.engine.name).evidence_contract('profiler_candidate_collection', env, prepared,
            'seal' if args.seal else 'read')
        transport = KubernetesHTTP(target, env, duration=60, binary=args.kubectl, profile=REQUEST_BINDING_PROFILE)
        value = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)))
        _write_new(args.out, value)
        print(json.dumps({'out': str(args.out), 'data_origin': value['data_origin'],
            'observer_files_collected': True, 'native_profiler_stop_requested': False,
            'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == 'profiler-recording':
        from guard.adapters.sglang_profiler_recording import parse_recording
        from guard.collectors.file import load_bounded_json
        prepared = load_bounded_json(args.prepared)
        prepared_digest=sha256_hex(canonical_json(prepared))
        if type(prepared) is dict and 'profiler' in prepared:
            from guard.adapters.sglang_combined_preparation import validate_session as validate_combined
            validate_combined(prepared);prepared=prepared['profiler']
        with args.recording.open('rb') as stream:
            raw = stream.read(2 * 1024**2 + 1)
        rows, summary = parse_recording(raw, prepared)
        _write_new(args.out, {'schema': 'guard-unbound-profiler-recording-report/1',
            'data_origin': 'DECLARED', 'prepared_sha256': prepared_digest,
            'recording_sha256': sha256_hex(raw), 'record_count': len(rows), 'summary': summary,
            'gaps': ['current_container_process_and_source_binding_unverified', 'native_producer_unregistered',
                     'actual_profiler_collection_and_gpu_release_unverified'],
            'runtime_qualified': False, 'gpu_execution': False, 'is_product_evidence_or_report': False})
        print(json.dumps({'out': str(args.out), 'record_count': len(rows), 'runtime_qualified': False,
                          'gpu_execution': False, 'is_product_evidence_or_report': False}))
        return
    if args.command in {'profiler-assets', 'profiler-session'}:
        from guard.adapters.sglang_profiler_preparation import candidate_assets, candidate_session
        assets, receipt = (candidate_session if args.command == 'profiler-session' else candidate_assets)(args.version)
        args.out.mkdir(mode=0o700, parents=True)
        for name, raw in assets.items():
            with (args.out / name).open('xb') as stream:
                stream.write(raw)
        _write_new(args.out / 'candidate-assets.json', receipt)
        print(json.dumps({'out': str(args.out), 'assets': len(assets),
                          'runtime_qualified': False, 'gpu_execution': False}))
        return
    if args.command == "inventory-script":
        with args.out.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(INVENTORY_SCRIPT.read_text(encoding="utf-8"))
        print(json.dumps({"out": str(args.out), "sha256": sha256_hex(args.out.read_bytes()), "gpu_execution": False}))
        return
    spec, pack = read_spec(args.spec), load_pack(args.pack)
    if args.command == "collect-installed":
        from guard.adapters.engine_provider import get_provider
        from guard.adapters.sglang_serving_sources import assess_inventory
        from guard.collectors.file import load_environment, load_bounded_json
        from guard.collectors.installed_sources import capture
        from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        env = load_environment(args.environment)
        if env.engine.name != spec["engine"]:
            raise ValueError("SGLANG_CAMPAIGN_ENGINE_MISMATCH")
        profile = get_provider(env.engine.name).evidence_contract("installed_source_profile", env)
        target = load_bounded_json(args.target)
        transport = KubernetesHTTP(target, env, duration=30, binary=args.kubectl, profile=REQUEST_BINDING_PROFILE)
        value = capture(transport, profile, target_sha256=sha256_hex(canonical_json(target)))
        value["source_assessment"] = assess_inventory(value["inventory"], profile)
        _write_new(args.out, value)
        print(json.dumps({"out": str(args.out), "container_identity_stable": True, "runtime_qualified": False}))
        return
    if args.command == "inspect":
        value = inspect(pack, spec)
    elif args.command == "summarize":
        value = summarize(json.loads(args.report.read_text(encoding="utf-8")), spec, pack)
    else:
        from guard.collectors.file import load_bounded_json, load_environment, load_policy
        environments = [load_environment(args.baseline), load_environment(args.candidate)]
        policy = load_policy(args.policy, pack)
        sides = json.loads(args.sides.read_text(encoding="utf-8")) if args.sides else None
        value = configure(pack, spec, environments, policy,
                          {"baseline": args.baseline_target, "candidate": args.candidate_target},
                          sides=sides, binding=args.binding, environment_s=args.environment_s_sessions is not None)
        fragments = [(side, campaign.load_fragment(path)) for side, path in map(campaign._side_path, args.fragment)]
        startup_targets = (args.baseline_startup_target, args.candidate_startup_target)
        if any(startup_targets) and not args.environment_s_sessions:
            raise ValueError('SGLANG_ENV_S_STARTUP_TARGETS_REQUIRE_SESSIONS')
        if (args.environment_s_obs01_producer is not None or args.environment_s_obs01_producer_sha256 is not None
                ) and not args.environment_s_sessions:
            raise ValueError('SGLANG_ENV_S_OBS01_REQUIRES_SESSIONS')
        if args.environment_s_plt12_mounted_file and not args.environment_s_sessions:
            raise ValueError('SGLANG_ENV_S_PLT12_REQUIRES_SESSIONS')
        if args.environment_s_observe_source_consumption and not args.environment_s_sessions:
            raise ValueError('SGLANG_ENV_S_SOURCE_CONSUMPTION_REQUIRES_SESSIONS')
        if args.environment_s_obs11_dependencies is not None and not args.environment_s_sessions:
            raise ValueError('SGLANG_ENV_S_OBS11_REQUIRES_SESSIONS')
        if args.environment_s_sessions:
            from tools import sglang_env_s_sessions

            sglang_env_s_sessions.validate_releases(spec)
            required_checks = set(sglang_env_s_sessions.PREPARED_CHECKS) | {'OBS-11'}
            if args.binding != 'after_baseline' or not required_checks <= set(value['update']['allowed_checks']):
                raise ValueError('SGLANG_ENV_S_SESSION_CAMPAIGN_SCOPE_INVALID')
            if not all(startup_targets):
                raise ValueError('SGLANG_ENV_S_STARTUP_TARGETS_REQUIRED')
            targets = (args.baseline_target, args.candidate_target, *startup_targets)
            if len({path.resolve() for path in targets}) != len(targets):
                raise ValueError('SGLANG_ENV_S_TARGET_PATH_REUSED')
            if args.candidate_target.exists() or args.candidate_startup_target.exists():
                raise ValueError('KUBERNETES_CANDIDATE_BINDING_MUST_BE_FRESH')
            value['update']['baseline_evidence_checkpoint'] = True
            fragment = sglang_env_s_sessions.fragment(args.environment_s_sessions,
                obs01_producer=args.environment_s_obs01_producer,
                obs01_producer_sha256=args.environment_s_obs01_producer_sha256,
                plt12_mounted_file=args.environment_s_plt12_mounted_file,
                observe_source_consumption=args.environment_s_observe_source_consumption)
            if args.environment_s_obs11_dependencies is not None:
                from guard.configuration import COLLECTION_DEPENDENCIES_OPTION
                from guard.executors.log_collection_gap import validate_dependencies, validate_policy_shape

                declarations = load_bounded_json(args.environment_s_obs11_dependencies)
                values = policy.values.get('OBS-11')
                validate_policy_shape(values)
                validate_dependencies(declarations, records=values['required_records'], checks=pack.checks,
                                      allowed=set(value['update']['allowed_checks']))
                for side in SIDES:
                    fragment['sides'][side]['check_config']['OBS-11'] = {COLLECTION_DEPENDENCIES_OPTION: declarations}
            for side, path in zip(SIDES, startup_targets, strict=True):
                fragment['sides'][side]['check_config']['LIF-07']['target'] = str(path)
            fragments.append((None, fragment))
        merged = campaign.merge_fragments(value, pack, fragments)
        if args.environment_s_sessions:
            sglang_env_s_sessions.validate_supply_bindings(args.environment_s_sessions, value, pack)
        campaign.write(value, args.out, exclusive=True)
        print(json.dumps({"out": str(args.out), "selected": len(value["update"]["allowed_checks"]),
                          "fragments": merged, "declarations": campaign.operator_declarations(pack, value)},
                         ensure_ascii=False))
        return
    _write_new(args.out, value)
    print(json.dumps({"out": str(args.out), "selected": value["check_count"]}))


if __name__ == "__main__":
    main()
