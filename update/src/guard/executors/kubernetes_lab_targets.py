"""Kubernetes checks whose readers or owned objects accept only an owned lab target (2026-12-02).

Their Kubernetes executors initialize or control the engine (LIF-07, LIF-14), read usage
reports through engine env and a sink Pod (OBS-05), capture engine native input (REQ-08)
or create and cancel their own stored Responses (REQ-06); each refuses a target without
`lab: true`. On a stock target the run stops before any access as NOT_RUN with this
cause instead of an executor failure (2026-12-01 user decision: these stay UNKNOWN with
the cause recorded).

The lifecycle sensor record readers gated here (LIF-12, REQ-12) also accept a stock target
whose hashed declaration names the exact guard sensor overlay (2026-12-03 user decision
D1): record reads only. The running Pod is checked against that declaration inside the
executor (`sensor_overlay_target.qualify`); here only the static declaration is read.
LIF-10 reads the same records but is not gated here: its reviewed-normal dispatch checks
come first, and its reader refuses an unqualified target inside the executor.

The code stays `KUBERNETES_LAB_TARGET_REQUIRED`; a per-check cause code follows it after
"; " (2026-12-03 user decision D6).
"""
from __future__ import annotations

from guard.collectors.file import load_bounded_json

LAB_TARGET_REQUIRED = "KUBERNETES_LAB_TARGET_REQUIRED"
# (check, pack executor) -> the cause a stock target cannot remove.
LAB_TARGET_CAUSES = {
    # Initialization HTTP accepts only an owned lab target; its evidence is EXAMPLE on every target.
    ("LIF-07", "initialization"): "LAB_CAUSE_INITIALIZATION_OWNED_LAB_ONLY",
    # Profiler start/stop changes engine state; its evidence is EXAMPLE on every target.
    ("LIF-14", "profiler_observation"): "LAB_CAUSE_PROFILER_CONTROL_STATE_CHANGE",
    # Usage report: engine env and a sink Pod; inactive when the policy forbids usage reporting.
    ("OBS-05", "boundary_egress"): "LAB_CAUSE_USAGE_SINK_AND_ENGINE_ENV",
    # Owned stored Responses are created, kept and cancelled: a state change.
    ("REQ-06", "stored_responses"): "LAB_CAUSE_STORED_OBJECT_STATE_CHANGE",
    # Native input capture accepts only an owned lab target (stage 2, separate decision).
    ("REQ-08", "input_validation"): "LAB_CAUSE_NATIVE_INPUT_CAPTURE_OWNED_LAB_ONLY",
    # Sensor record reads: a stock target qualifies only with its exact declared overlay.
    ("LIF-12", "request_termination"): "LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED",
    ("REQ-12", "request_termination"): "LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED",
}
LAB_TARGET_CHECKS = frozenset(LAB_TARGET_CAUSES)
# Reader-only checks a stock target with a valid static overlay declaration passes.
SENSOR_OVERLAY_CHECKS = frozenset({("LIF-12", "request_termination"), ("REQ-12", "request_termination")})


def lab_target_gap(check_id, executor, section):
    """`LAB_TARGET_REQUIRED; <cause>` when the configured target is readable and not admitted.

    An absent or unreadable target is left to the executor's own configuration check.
    """
    if (check_id, executor) not in LAB_TARGET_CHECKS or type(section) is not dict:
        return None
    path = section.get("target")
    if type(path) is not str or not path:
        return None
    try:
        target = load_bounded_json(path)
    except (OSError, ValueError, TypeError):
        return None
    if type(target) is not dict:
        return None
    if target.get("lab") is True:
        return None
    if (check_id, executor) in SENSOR_OVERLAY_CHECKS:
        from .sensor_overlay_target import statically_declared
        if statically_declared(target):
            return None
    return f"{LAB_TARGET_REQUIRED}; {LAB_TARGET_CAUSES[(check_id, executor)]}"
