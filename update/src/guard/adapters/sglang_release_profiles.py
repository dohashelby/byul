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
    return admission


def http_profile(version, image):
    """HTTP review data of the exact release and image; a candidate is not a run or refusal proof."""
    row = release_profile(version)
    if row is None or image not in row["images"] or "http" not in row:
        return None
    return {**row["http"], "pin_status": row["pin_status"]}
