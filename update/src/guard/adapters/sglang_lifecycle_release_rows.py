"""Host-side reader of the SGLang lifecycle release rows (2026-12-18 user decision).

The stock-overlay observer (`sglang_lifecycle_campaign_sensor`, profile /2) selects its pins from
`assets/sglang_lifecycle_release_rows.json` by the installed SGLang release. Readers, parsers and
projections take the same pins from here: by the recording's START `commit` (the row's image
digest) for /2, or from the `/1` observer's own constants for /1. A row is a tag-source candidate;
it never certifies installed bytes, a GPU run or a producer registration.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from guard.adapters import sglang_lifecycle_campaign_sensor as campaign
from guard.adapters import sglang_request_termination_sensor as observer

ROWS_FILE = Path(__file__).with_name("assets") / "sglang_lifecycle_release_rows.json"
ROWS_ASSET = "sglang-lifecycle-release-rows.json"
OBSERVER_ASSET = "guard_sglang_termination.py"
SGLANG_PROFILES = frozenset({observer.PROFILE, campaign.PROFILE})
CAMPAIGN_PROFILE = campaign.PROFILE


def raw():
    data = ROWS_FILE.read_bytes()
    if hashlib.sha256(data).hexdigest() != campaign.ROWS_SHA256:
        raise ValueError("SGLANG_LIFECYCLE_ROWS_PIN_MISMATCH")
    return data


def rows():
    return campaign.validate_rows(json.loads(raw()))


def row(version):
    return campaign.release_row(rows(), version)


def by_commit(commit):
    found = [value for value in rows().values() if value["commit"] == commit]
    if len(found) != 1:
        raise ValueError("SGLANG_LIFECYCLE_RELEASE_COMMIT_UNKNOWN")
    return found[0]


def pins(profile, commit=None):
    """{profile, schema, commit, source_sha256, version} a recording of `profile` is bound to."""
    if profile == observer.PROFILE:
        return {"profile": observer.PROFILE, "schema": observer.SCHEMA, "commit": observer.COMMIT,
                "source_sha256": dict(observer.SOURCE_SHA), "version": "0.5.22"}
    if profile == campaign.PROFILE:
        value = by_commit(commit)
        return {"profile": campaign.PROFILE, "schema": campaign.SCHEMA, "commit": value["commit"],
                "source_sha256": dict(value["source_sha256"]), "version": value["version"]}
    raise ValueError("SGLANG_LIFECYCLE_PROFILE_UNSUPPORTED")


def matches(commit, version, image):
    """True when the /2 row of `commit` is the exact `version` and `image` is that row's digest reference."""
    try:
        selected = by_commit(commit)
    except (TypeError, ValueError):
        return False
    return (type(version) is str and selected["version"] == version and type(image) is str
            and image.endswith("@sha256:" + selected["commit"]))
