"""Stage the explicit SGLang-only draft rules for the unchanged SUP-04 question."""

from pathlib import Path

from guard.models import canonical_json, load_pack, sha256_hex

from .catalog import validate_pack_scope


_PACK_ID = "PACK-SGLANG-SUPPLY-ENV-S"
_CHECK = "checks/SUP-04.yaml"
_USED = "supply_execution_unapproved_used"


def stage_supply_pack(baseline, directory):
    """Materialize a separate draft. JSON is valid YAML for the existing pack loader."""
    baseline = load_pack(baseline)
    validate_pack_scope(baseline)
    definition = baseline.checks["SUP-04"].model_dump(mode="json")
    definition["revision"] += 1
    definition["required_observations"].append({"key": _USED, "type": "bool"})
    rules = definition["judge"]["params"]
    rules["pass_when_all"] = [
        {"obs": key, "op": "eq", "value": value}
        for key, value in [
            ("running_image_identity_verified", True),
            ("running_image_approved", True),
            ("supply_execution_scope_complete", True),
            (_USED, False),
        ]
    ]
    rules["fail_when_any"].append({"obs": _USED, "op": "eq", "value": True})
    definition["limitations"].append(
        "SGLang ENV S draft. Image approval, entrypoint, installed dependencies, runtime mount changes and the "
        "original change-detection challenge must all be observed for complete scope. A detected blocked change "
        "does not establish use of unapproved execution code."
    )
    updated = canonical_json(definition)
    files = {}
    for item in baseline.manifest.files_sha256:
        raw = (baseline.path / item.path).read_bytes()
        if sha256_hex(raw) != item.sha256:
            raise ValueError("SGLANG_SUPPLY_BASE_PACK_CHANGED")
        files[item.path] = updated if item.path == _CHECK else raw
    manifest = baseline.manifest.model_dump(mode="json")
    manifest.update(pack_id=_PACK_ID, revision=1, engines=["sglang"], review={"status": "DRAFT"})
    manifest["files_sha256"] = [
        {"path": path, "sha256": sha256_hex(raw)} for path, raw in files.items()
    ]
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    for path, raw in {**files, "pack.yaml": canonical_json(manifest)}.items():
        destination = directory / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as stream:
            stream.write(raw)
    pack = load_pack(directory)
    return {
        "schema": "guard-sglang-sup04-pack-preparation/1",
        "source_pack": baseline.ref().model_dump(mode="json"),
        "pack": pack.ref().model_dump(mode="json"),
        "check_id": "SUP-04",
        "definition_sha256": sha256_hex(updated),
        "pack_reviewed": False,
        "field_execution": False,
    }
