"""Reviewed vLLM consumer-source contract rows kept as adapter data.

Each row in `assets/vllm_consumer_contract_rows.json` is the `candidate_row` of a line derivation tool
(currently `tools/req11_release_row.py`) over installed image bytes, bound to its review record by
SHA-256. Kept out of `vllm.py`, whose bytes are part of other producer qualifications. A row whose
record is missing, changed or not fully judged non-affecting is not served (the contract stays absent).
"""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from functools import lru_cache
from pathlib import Path

ASSETS = Path(__file__).with_name("assets")
ROWS = ASSETS / "vllm_consumer_contract_rows.json"
SCHEMA = "guard-vllm-consumer-contract-rows/1"
REVIEW_SCHEMA = "guard-req11-consumer-line-review/1"
ROW_STATUS = "reviewed_line_derivation"
SERVED = frozenset({"request_binding_contract"})


def _record_ok(name, digest, version, images):
    if type(name) is not str or not name.endswith(".json") or "/" in name or "\\" in name or name.startswith("."):
        return False
    path = ASSETS / name
    if path.is_symlink() or not path.is_file():
        return False
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        return False
    record = json.loads(raw)
    regions = [r for scope in record.get("scopes", []) for r in scope.get("regions", [])]
    return (record.get("schema") == REVIEW_SCHEMA and type(record.get("reviewer")) is str and record["reviewer"].strip()
            and (record.get("side") or {}).get("version") == version
            and (record.get("side") or {}).get("image") in images
            and all(r.get("judgment") == "non_affecting" for r in regions))


@lru_cache(maxsize=1)
def rows():
    """Rows whose review record verifies; any malformed file serves no rows (fail closed)."""
    try:
        data = json.loads(ROWS.read_bytes())
        if data.get("schema") != SCHEMA or type(data.get("rows")) is not list:
            return ()
        out = []
        for row in data["rows"]:
            if (row.get("engine") == "vllm" and row.get("status") == ROW_STATUS and row.get("name") in SERVED
                    and type(row.get("version")) is str and type(row.get("images")) is list
                    and isinstance(row.get("contract"), dict)
                    and _record_ok(row.get("review_record"), row.get("review_record_sha256"),
                                   row["version"], row["images"])):
                out.append(row)
        return tuple(out)
    except (OSError, ValueError, AttributeError, TypeError):
        return ()


def reviewed_contract(name, *args):
    """The reviewed row contract for (image_digest, engine_version), keeping the caller's image spelling."""
    if name not in SERVED or len(args) != 2:
        return None
    image_digest, engine_version = args
    if type(image_digest) is not str or type(engine_version) is not str:
        return None
    for row in rows():
        if row["name"] == name and row["version"] == engine_version and image_digest in row["images"]:
            return {**deepcopy(row["contract"]), "engine_version": engine_version, "image_digest": image_digest,
                    "review_record": row["review_record"], "review_record_sha256": row["review_record_sha256"]}
    return None
