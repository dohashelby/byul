"""Kubernetes checks whose readers or owned objects accept only an owned lab target (2026-12-02).

Their Kubernetes executors read the lifecycle sensor (LIF-12, REQ-12), usage reports
(OBS-05), engine native-input capture (REQ-08) or create and cancel their own stored
Responses (REQ-06); each refuses a target without `lab: true`. On a stock target the
run stops before any access as NOT_RUN with this cause instead of an executor failure
(2026-12-01 user decision: these stay UNKNOWN with the cause recorded).
"""
from __future__ import annotations

from guard.collectors.file import load_bounded_json

LAB_TARGET_REQUIRED = "KUBERNETES_LAB_TARGET_REQUIRED"
# (check, pack executor) whose Kubernetes implementation needs `lab: true`.
LAB_TARGET_CHECKS = frozenset({("LIF-12", "request_termination"), ("REQ-12", "request_termination"),
                               ("OBS-05", "boundary_egress"), ("REQ-06", "stored_responses"),
                               ("REQ-08", "input_validation")})


def lab_target_gap(check_id, executor, section):
    """`LAB_TARGET_REQUIRED` when the configured target is readable and not a lab target.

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
    return None if target.get("lab") is True else LAB_TARGET_REQUIRED
