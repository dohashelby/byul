"""Kubernetes checks whose readers or owned objects accept only an owned lab target (2026-12-02).

Its Kubernetes executor reads usage reports through engine env and a sink Pod (OBS-05)
and refuses a target without `lab: true`. On a stock target the run stops
before any access as NOT_RUN with this cause instead of an executor failure.

REQ-08·09·10·19·20 (2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다", third
branch): their stock overlay path reads re-qualified producers. It opens only when the
live stock-producer registry (`stock_producer_registration`) names each producer's
current source SHA-256 for the target's engine image, and the hashed target declares
the sensor part the check reads. Until a reviewed GPU qualification run adds those rows
the path stops as NOT_RUN with `LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED`. The normal-only
campaign entries of REQ-08·09·10·19·20 (`*_only` options) are a different path and not gated:
they read no producer record, REQ-08's entry keeps every state `accepted_unverified`, and
REQ-19's entry sends valid-length completions only and never claims full scope.

The lifecycle sensor record readers gated here (LIF-12, REQ-12) also accept a stock target
whose hashed declaration names the exact guard sensor overlay (2026-12-03 user decision
D1): record reads only. The running Pod is checked against that declaration inside the
executor (`sensor_overlay_target.qualify`); here only the static declaration is read.
LIF-10 reads the same records but is not gated here: its reviewed-normal dispatch checks
come first, and its reader refuses an unqualified target inside the executor.

The 2026-12-04 user decision "lab 전용 점검을 기본 대상에서 연다" replaces the D6 lab-only
stop of initialization (LIF-07), profiler control (LIF-14) and owned stored Responses
(REQ-06) with the same static declaration here and, inside the executor, the stock
overlay admission (`sensor_overlay_target.admit`): the running Pod qualified and, for the
state-changing LIF-14 and REQ-06, every bound role namespace owned (`byul.lab/owned=true`).
REQ-06 reads no sensor record, so its declaration needs no sensor part; since 2026-12-13 it also
passes with no overlay key at all when the target's declared engine release (`engine_kind`,
`observed_version`) runs its stock campaign without guard overlay by provider data
(`sensor_overlay_target.overlay_free_release`: SGLang rows with a `stock_campaign` admission).

OBS-05 under a policy that forbids usage reporting (2026-12-11 user decision, NOT_RUN 0) runs the
OBS-04 local observation path on the stock target (`local_observation_only`): fixed reads of the
engine's report files and one normal inference, no sink and no engine env change. This gate passes
that entry only when the run's policy has `usage_allowed` false (the executor checks the same again);
under an allowing policy the entry keeps this gate and its cause.

The code stays `KUBERNETES_LAB_TARGET_REQUIRED`; a per-check cause code follows it after
"; " (2026-12-03 user decision D6).
"""
from __future__ import annotations

from guard.collectors.file import load_bounded_json

LAB_TARGET_REQUIRED = "KUBERNETES_LAB_TARGET_REQUIRED"
OVERLAY_UNDECLARED = "LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED"
# Stock overlay path whose producers are not registered for this image (2026-12-04 decision, third branch).
PRODUCER_UNREGISTERED = "LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED"
# (check, pack executor) -> the cause a stock target cannot remove.
LAB_TARGET_CAUSES = {
    # Usage report: engine env and a sink Pod; inactive when the policy forbids usage reporting.
    ("OBS-05", "boundary_egress"): "LAB_CAUSE_USAGE_SINK_AND_ENGINE_ENV",
    # Native input capture: a stock target needs its registered producer and the native-input overlay part.
    ("REQ-08", "input_validation"): OVERLAY_UNDECLARED,
    # A stock target qualifies only with its exact declared overlay (D1; 2026-12-04 for the rest).
    ("LIF-12", "request_termination"): OVERLAY_UNDECLARED,
    ("REQ-12", "request_termination"): OVERLAY_UNDECLARED,
    ("LIF-07", "initialization"): OVERLAY_UNDECLARED,
    ("LIF-14", "profiler_observation"): OVERLAY_UNDECLARED,
    ("REQ-06", "stored_responses"): OVERLAY_UNDECLARED,
    # Full-scope paths of the re-qualified producers; their normal-only campaign entries are not gated.
    ("REQ-09", "input_validation"): OVERLAY_UNDECLARED,
    ("REQ-10", "sampling_validation"): OVERLAY_UNDECLARED,
    ("REQ-19", "engine_sensor"): OVERLAY_UNDECLARED,
    ("REQ-20", "engine_sensor"): OVERLAY_UNDECLARED,
}
LAB_TARGET_CHECKS = frozenset(LAB_TARGET_CAUSES)
# Checks a stock target with a valid static overlay declaration passes -> the sensor parts it reads.
STOCK_OVERLAY_PARTS = {
    ("LIF-12", "request_termination"): frozenset({"lifecycle"}),
    ("REQ-12", "request_termination"): frozenset({"lifecycle"}),
    ("LIF-07", "initialization"): frozenset({"lifecycle"}),
    ("LIF-14", "profiler_observation"): frozenset({"lifecycle"}),
    ("REQ-06", "stored_responses"): frozenset(),
    ("REQ-08", "input_validation"): frozenset({"native_input"}),
    ("REQ-09", "input_validation"): frozenset({"native_input"}),
    ("REQ-10", "sampling_validation"): frozenset({"engine_callbacks"}),
    ("REQ-19", "engine_sensor"): frozenset({"engine_callbacks"}),
    ("REQ-20", "engine_sensor"): frozenset({"engine_callbacks"}),
}
SENSOR_OVERLAY_CHECKS = frozenset(STOCK_OVERLAY_PARTS)
# Checks whose stock overlay path also needs a registered re-qualified producer for the target image.
REGISTERED_PRODUCER_CHECKS = frozenset({("REQ-08", "input_validation"), ("REQ-09", "input_validation"),
                                        ("REQ-10", "sampling_validation"), ("REQ-19", "engine_sensor"),
                                        ("REQ-20", "engine_sensor")})
# Checks whose local observation entry (`local_observation_only`) needs no lab target.
LOCAL_USAGE_CHECKS = frozenset({("OBS-05", "boundary_egress")})


def _normal_only(check_id, section):
    """The reviewed normal-only entry of REQ-08·09·10·19·20 (`configuration._NORMAL_ONLY_CASES`) and OBS-05's
    local observation entry are not this path."""
    from guard.configuration import KUBERNETES_BOUND_CHECK_OPTIONS
    option = KUBERNETES_BOUND_CHECK_OPTIONS.get(check_id)
    return option is not None and section.get(option) is True


def lab_target_gap(check_id, executor, section, policy_values=None):
    """`LAB_TARGET_REQUIRED; <cause>` when the configured target is readable and not admitted.

    An absent or unreadable target is left to the executor's own configuration check.
    For the re-qualified producers the registration comes first: without a registry row
    of the current producer SHA-256 for the target's engine image the cause is
    `LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED`, whatever the overlay declaration says.
    OBS-05's local observation entry passes only while the run's policy forbids usage reporting
    (`usage_allowed` exactly false): an allowing policy keeps the lab cause as NOT_RUN instead of
    reaching the executor's local-scope refusal as an executor failure.
    """
    if (check_id, executor) not in LAB_TARGET_CHECKS or type(section) is not dict:
        return None
    if (check_id, executor) in REGISTERED_PRODUCER_CHECKS and _normal_only(check_id, section):
        return None
    if ((check_id, executor) in LOCAL_USAGE_CHECKS and _normal_only(check_id, section)
            and type(policy_values) is dict and policy_values.get("usage_allowed") is False):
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
    if (check_id, executor) in REGISTERED_PRODUCER_CHECKS:
        from .stock_producer_registration import registration_gap
        engine = target.get("engine") if type(target.get("engine")) is dict else {}
        if registration_gap(check_id, engine.get("image_digest")) is not None:
            return f"{LAB_TARGET_REQUIRED}; {PRODUCER_UNREGISTERED}"
    if (check_id, executor) in STOCK_OVERLAY_PARTS:
        from .sensor_overlay_target import overlay_free_release, statically_declared
        # The target's declared engine release decides (provider data) whether its stock target may
        # carry no overlay; the executor re-decides from the sealed ENV before any access.
        # Only an overlay-free release passes the extra flag; every other call keeps the original shape.
        extra = ({"overlay_free": True}
                 if overlay_free_release(target.get("engine_kind"), target.get("observed_version"), executor) else {})
        if statically_declared(target, STOCK_OVERLAY_PARTS[(check_id, executor)], **extra):
            return None
    return f"{LAB_TARGET_REQUIRED}; {LAB_TARGET_CAUSES[(check_id, executor)]}"
