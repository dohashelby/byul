"""Exact official tag sources for installed-image comparison, not GPU admission."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).with_name("assets")
SCHEMA = "guard-sglang-serving-source-candidates/1"
INVENTORY_SCHEMA = "guard-sglang-installed-image-inventory/1"


def source_profile(version):
    data = json.loads((ROOT / "sglang_serving_sources.json").read_bytes())
    if data.get("schema") != SCHEMA:
        raise ValueError("SGLANG_SERVING_SOURCE_CATALOG_INVALID")
    matches = [row for row in data["releases"] if row["version"] == version]
    if len(matches) != 1:
        raise ValueError("SGLANG_SERVING_RELEASE_UNREVIEWED")
    raw = (ROOT / "sglang_image_inventory_v1.py.txt").read_bytes()
    if hashlib.sha256(raw).hexdigest() != data["inventory_script_sha256"]:
        raise ValueError("SGLANG_INVENTORY_SCRIPT_CHANGED")
    return {**deepcopy(matches[0]), "inventory_script": raw.decode("utf-8"),
            "inventory_script_sha256": data["inventory_script_sha256"]}


def assess_inventory(inventory, profile):
    """Report exact file matches; never infer that a native observer is qualified."""
    if (type(inventory) is not dict or inventory.get("schema") != INVENTORY_SCHEMA
            or type(inventory.get("packages")) is not dict
            or inventory["packages"].get("sglang") != [profile["version"]]
            or type(inventory.get("sources")) is not list or len(inventory["sources"]) > 64
            or inventory.get("runtime_qualified") is not False
            or inventory.get("engine_started") is not False or inventory.get("gpu_execution") is not False
            or inventory.get("diagnostics") != []):
        raise ValueError("SGLANG_INSTALLED_INVENTORY_UNVERIFIED")
    files = {}
    for row in inventory["sources"]:
        if type(row) is not dict or type(row.get("path")) is not str or row["path"] in files:
            raise ValueError("SGLANG_INSTALLED_INVENTORY_UNVERIFIED")
        files[row["path"]] = row
    groups = {}
    for name, required in profile["groups"].items():
        missing, mismatched = [], []
        for path in required:
            actual, expected = files.get(path), profile["sources"][path]
            if actual is None or actual.get("status") != "READ":
                missing.append(path)
            elif (type(actual.get("size")) is not int or actual["size"] != expected["size"]
                  or actual.get("sha256") != expected["sha256"]):
                mismatched.append(path)
        groups[name] = {"source_bytes_match": not (missing or mismatched),
                        "missing": missing, "mismatched": mismatched}
    return {"schema": "guard-sglang-installed-source-assessment/1", "engine_version": profile["version"],
            "tag": profile["tag"], "tag_commit": profile["source_commit"], "source_groups": groups,
            "runtime_qualified": False, "native_observer_admitted": False, "gpu_execution": False}
