"""SGLang release data for the one-boot stock campaign (2026-12-13).

Image pins, launch spelling and the stock-campaign admission of each SGLang release are data
(`assets/sglang_release_profiles.json`), read the same way as the vLLM rows. A row never certifies
installed bytes, a GPU run or a producer registration.
"""
from copy import deepcopy
import json
from pathlib import Path

ADMISSION_SCHEMA = "guard-stock-campaign-admission/1"


def _catalog():
    catalog = json.loads((Path(__file__).with_name("assets") / "sglang_release_profiles.json").read_bytes())
    if catalog.get("schema") != "guard-release-profiles/1" or catalog.get("engine") != "sglang":
        raise ValueError("RELEASE_PROFILE_CATALOG_INVALID")
    return catalog


def release_profile(version):
    rows = [row for row in _catalog()["profiles"] if row["version"] == version]
    if len(rows) > 1:
        raise ValueError("RELEASE_PROFILE_AMBIGUOUS")
    return deepcopy(rows[0]) if rows else None


def versions():
    return tuple(row["version"] for row in _catalog()["profiles"])


def stock_campaign(version):
    """The release's stock-campaign admission (executors and declared engine-record absences), or None."""
    row = release_profile(version)
    admission = (row or {}).get("stock_campaign")
    if admission is None:
        return None
    if (type(admission) is not dict or admission.get("schema") != ADMISSION_SCHEMA
            or type(admission.get("executors")) is not list or type(admission.get("engine_records")) is not dict
            or not set(admission["engine_records"]) <= set(admission["executors"])):
        raise ValueError("STOCK_CAMPAIGN_ADMISSION_INVALID")
    overlays = [admission.get(key) for key in ("lifecycle_overlay", "callback_overlay")]
    for overlay in overlays:
        if overlay is None:
            continue
        declared = {cid for row in admission["engine_records"].values() for cid in (row or {}).get("checks", [])}
        if (type(overlay) is not dict or set(overlay) != {"profile", "checks"} or type(overlay["profile"]) is not str
                or type(overlay["checks"]) is not list or not overlay["checks"]
                or any(type(cid) is not str or len(cid) != 6 for cid in overlay["checks"])
                or len(set(overlay["checks"])) != len(overlay["checks"]) or declared & set(overlay["checks"])):
            raise ValueError("STOCK_CAMPAIGN_ADMISSION_INVALID")
    lifecycle, callback = overlays
    # The callback part writes its rows under the lifecycle part's data mount: it never comes alone, and the
    # two overlays read different checks.
    if callback is not None and (lifecycle is None or set(lifecycle["checks"]) & set(callback["checks"])):
        raise ValueError("STOCK_CAMPAIGN_ADMISSION_INVALID")
    return admission


def lifecycle_overlay(version):
    """The release's stock lifecycle overlay (2026-12-18): {profile, checks} or None.

    The front step attaches this lifecycle profile through the sensor chain only (no launch change)
    and gives its prepared manifest to the named checks; their engine records are read, not declared
    absent. A row without it attaches nothing (the 2026-12-13 stock path).
    """
    admission = stock_campaign(version)
    overlay = (admission or {}).get("lifecycle_overlay")
    return deepcopy(overlay) if overlay is not None else None


def callback_overlay(version):
    """The release's stock engine-callback overlay (2026-12-18, step 3): {profile, checks} or None.

    The front step attaches this callback profile as the sensor chain's `engine_callbacks` part beside the
    lifecycle overlay (no launch change) and gives its prepared session and case manifests to the named checks
    (REQ-17, REQ-18); their engine callback records are read, not declared absent.
    """
    admission = stock_campaign(version)
    overlay = (admission or {}).get("callback_overlay")
    return deepcopy(overlay) if overlay is not None else None


def http_profile(version, image):
    """HTTP review data of the exact release and image; a candidate is not a run or refusal proof."""
    row = release_profile(version)
    if row is None or image not in row["images"] or "http" not in row:
        return None
    return {**row["http"], "pin_status": row["pin_status"]}
