"""Reviewed SGLang request log contracts (OBS-09) kept as adapter data (2026-12-18, "SGLang 새 정책").

A row in `assets/sglang_native_log_contract_rows.json` is served only when:

- its review record (bound by SHA-256) verifies: same schema, a named reviewer, the non-affecting
  judgment, every reviewed point and region non-affecting with its meaning held, and the record
  repeats this row (version, images, source commit, pin status, contract digest);
- its contract digest (canonical JSON) equals `contract_sha256` and the contract builds a closed
  collection profile (`native_log_profiles.collection_profile`);
- its images, source commit and the contract launch arguments and environment equal the release row
  (`sglang_release_profiles.json` `launch.request_logging`).

A contract is a deep copy, served only for the exact (image, version). Any malformed file serves no
rows (fail closed). The pins are tag-source candidates until compared with installed bytes.
"""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

ASSETS = Path(__file__).with_name("assets")
ROWS = ASSETS / "sglang_native_log_contract_rows.json"
SCHEMA = "guard-sglang-native-log-contract-rows/1"
REVIEW_SCHEMA = "guard-obs09-native-log-review/1"
NAME = "native_log_contract"
ENGINE = "sglang"
ROW_FIELDS = ("version", "images", "source_commit", "pin_status", "contract_sha256")


def contract_sha256(contract):
    """`guard.models.canonical_json` digest (sorted keys, UTF-8, no spaces)."""
    return hashlib.sha256(json.dumps(contract, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def _record_ok(row):
    name, digest = row.get("review_record"), row.get("review_record_sha256")
    if type(name) is not str or not name.endswith(".json") or "/" in name or "\\" in name or name.startswith("."):
        return False
    path = ASSETS / name
    if path.is_symlink() or not path.is_file():
        return False
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        return False
    record = json.loads(raw)
    points, reviewed = record.get("points"), record.get("rows")
    if type(points) is not list or not points or type(reviewed) is not list:
        return False
    regions = [region for point in points for region in point.get("regions", [])]
    expected = {key: row.get(key) for key in ROW_FIELDS}
    return (record.get("schema") == REVIEW_SCHEMA and record.get("check_id") == "OBS-09"
            and record.get("contract_profile") == row["contract"].get("profile")
            and type(record.get("reviewer")) is str and bool(record["reviewer"].strip())
            and record.get("judgment") == "non_affecting"
            and all(point.get("meaning_holds") is True for point in points)
            and all(region.get("judgment") == "non_affecting" for region in regions)
            and sum(1 for item in reviewed if type(item) is dict and item == expected) == 1)


def _release_ok(row):
    from .sglang_release_profiles import release_profile
    release = release_profile(row["version"])
    if type(release) is not dict:
        return False
    declared = (release.get("launch") or {}).get("request_logging")
    contract = row["contract"]
    return (release.get("images") == row["images"] and release.get("source_commit") == row["source_commit"]
            and type(declared) is dict and type(contract.get("launch")) is dict
            and declared.get("args") == contract["launch"].get("args")
            and declared.get("environment") == contract.get("environment"))


@lru_cache(maxsize=1)
def rows():
    """Rows whose review record, contract digest, profile and release row verify; a malformed file serves none."""
    from .native_log_profiles import collection_profile
    try:
        data = json.loads(ROWS.read_bytes())
        if data.get("schema") != SCHEMA or type(data.get("rows")) is not list:
            return ()
        out = []
        for row in data["rows"]:
            if (type(row) is dict and row.get("engine") == ENGINE and row.get("name") == NAME
                    and type(row.get("version")) is str and type(row.get("images")) is list and row["images"]
                    and all(type(image) is str for image in row["images"])
                    and type(row.get("source_commit")) is str and type(row.get("contract")) is dict
                    and row["contract"].get("pin_status") == row.get("pin_status")
                    and contract_sha256(row["contract"]) == row.get("contract_sha256")
                    and collection_profile(row["contract"]) is not None
                    and collection_profile(row["contract"]).legacy is False
                    and _release_ok(row) and _record_ok(row)):
                out.append(row)
        if len({row["version"] for row in out}) != len(out):
            return ()
        return tuple(out)
    except (OSError, ValueError, AttributeError, TypeError, KeyError):
        return ()


def reviewed_contract(name, *args):
    """The reviewed SGLang request log contract for (image_digest, engine_version), or None."""
    if name != NAME or len(args) != 2:
        return None
    image_digest, engine_version = args
    if type(image_digest) is not str or type(engine_version) is not str:
        return None
    for row in rows():
        if row["version"] == engine_version and image_digest in row["images"]:
            return deepcopy(row["contract"])
    return None
