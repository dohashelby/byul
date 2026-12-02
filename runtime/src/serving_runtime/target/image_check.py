"""Independent check of the running engine image against the approved digest.

The engine node's own report covers the model files. This reads the engine Pod's
image digest from the Kubernetes API on the control node and compares it with the
digest approved in the target registration, so a node cannot vouch for its own
image. The answer is kept under its own key beside the node report, never inside it.

A different image is an integrity failure in the same record and counting as a
changed file. A failed or inconclusive read is "unknown", and an approved digest with
no way to read the Pod is "not_configured": both are recorded, never called a match,
and do not change the verdict the rest of the record gives.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import subprocess
from typing import Any, Callable

_READ_FAILURES = (OSError, ValueError, subprocess.SubprocessError)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _record(state: str, reason: str | None, approved: str, observed: list[dict[str, Any]], origin: Any, **extra: Any) -> dict[str, Any]:
    return {
        "state": state,
        "reason": reason,
        "approved_digest": approved,
        "observed": observed,
        "origin": origin,
        "checked_at": _now(),
        **extra,
    }


def not_configured(approved: str, reason: str) -> dict[str, Any]:
    """An approved digest exists but nothing here can read the running image: say so, never stay silent."""

    return _record("not_configured", reason, approved, [], None)


def check_running_image(approved: str, collect: Callable[[], tuple[dict[str, Any], str]]) -> dict[str, Any]:
    """Compare every running engine Pod's image digest with the approved one."""

    try:
        summary, origin = collect()
    except _READ_FAILURES as error:
        return _record("unknown", "POD_READ_FAILED", approved, [], None, error_kind=type(error).__name__)
    note = summary.get("origin_note")
    extra = {"origin_note": note} if isinstance(note, str) else {}
    running = [
        pod
        for pod in summary["pods"]
        if not pod["deleting"] and pod["phase"] not in {"Failed", "Succeeded"} and pod["container"] and pod["container"]["running"]
    ]
    if not running:
        return _record("unknown", "NO_RUNNING_POD", approved, [], origin, **extra)
    observed = [{"pod": pod["name"], "digest": pod["container"]["image_digest"]} for pod in running]
    if any(row["digest"] is not None and row["digest"] != approved for row in observed):
        return _record("mismatch", "IMAGE_DIGEST_MISMATCH", approved, observed, origin, **extra)
    if any(row["digest"] is None for row in observed):
        return _record("unknown", "IMAGE_DIGEST_UNREADABLE", approved, observed, origin, **extra)
    return _record("match", None, approved, observed, origin, **extra)


def apply_image_check(report: dict[str, Any], image_check: dict[str, Any], container: str) -> dict[str, Any]:
    """Return the asset record with the image check added under its own key.

    A mismatch turns the record not intact and adds one changed item, the way a
    changed model file does, so the existing revalidation sees one more change.
    A match or an unknown never turns a "not intact" record intact.
    """

    result = copy.deepcopy(report)
    result["image_check"] = image_check
    if image_check["state"] != "mismatch":
        return result
    wrong = next(row["digest"] for row in image_check["observed"] if row["digest"] not in {None, image_check["approved_digest"]})
    result["items"].append(
        {
            "path": f"image:{container}",
            "state": "changed",
            "expected_digest": image_check["approved_digest"],
            "actual_digest": wrong,
        }
    )
    result["counts"]["changed"] += 1
    result["total"] += 1
    result["intact"] = False
    return result
