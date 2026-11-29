"""Prepare a product native17 role and locate the unmodified sensor's actual journals."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys


PROFILE = "vllm-native-lifecycle-metadata/17"
REFERENCE_SHA256 = "edb49912a757df5b7d6b27a6101a4835541151e2d6d6287a774a79a60ec03c62"
MOUNT = Path("/guard-lifecycle")
ASSETS = {"guard_lifecycle_sensor.py", "guard_lifecycle_base.py", "guard_weight_iteration.py",
          "sitecustomize.py", "settings.json", "model-read-scope.json"}
ASSET_LIMIT = 262144
JOURNAL_LIMIT = 2 * 1024**2


def read_regular(path, bound):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= bound:
            raise ValueError("NATIVE_ROLE_FILE_BOUND")
        raw = stream.read(bound + 1)
        after = os.fstat(stream.fileno())
        if (len(raw), after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
                before.st_size, before.st_size, before.st_mtime_ns, before.st_ctime_ns):
            raise ValueError("NATIVE_ROLE_FILE_CHANGED")
        return raw


def prepare_native_role(repository, env, target, reference_manifest, role_work_dir, output):
    """Create role-bound model scope and the product's unchanged, deployable native assets."""
    from guard.collectors.lifecycle import load_prepared, prepare_assets
    from guard.collectors.model_read_scope import build_scope, validate_binding
    from guard.models import canonical_json

    reference_manifest, role_work_dir, output = Path(reference_manifest), Path(role_work_dir), Path(output)
    if sha256(read_regular(reference_manifest, ASSET_LIMIT)).hexdigest() != REFERENCE_SHA256:
        raise ValueError("NATIVE_ROLE_REFERENCE_UNVERIFIED")
    if not role_work_dir.is_absolute():
        raise ValueError("NATIVE_ROLE_WORK_PATH_INVALID")
    # Native17's legacy scope admits declared files above the hash limit. They
    # remain explicit gaps; only actual reads within the limit can be hashed.
    scope = build_scope(env, target, reference_manifest, str(role_work_dir / "model"),
                        nonsecret_model_weights=True, hash_model_bytes=True)
    if scope["manifest_bytes_sha256"] != REFERENCE_SHA256:
        raise ValueError("NATIVE_ROLE_REFERENCE_UNVERIFIED")
    output.mkdir(mode=0o700)
    scope_path = output / "model-read-scope-input.json"
    scope_path.write_bytes(canonical_json(scope))
    assets = output / "native17"
    prepare_assets(assets, repository, profile=PROFILE, model_read_scope=scope_path)
    manifest = assets / "manifest.json"
    manifest_sha256 = sha256(read_regular(manifest, ASSET_LIMIT)).hexdigest()
    prepared = load_prepared(manifest, expected_sha256=manifest_sha256)
    validate_binding(prepared, env, target)
    return {"assets_dir": str(assets), "manifest_path": str(manifest), "manifest_sha256": manifest_sha256,
            "session": prepared["session"], "sensor_profile": PROFILE, "hash_byte_limit": scope["max_hash_bytes"],
            "oversize_reference_paths_sha256": [entry["normalized_path_sha256"] for entry in scope["files"]
                                                if entry["bytes"] > scope["max_hash_bytes"]]}


def session_directory(session):
    if re.fullmatch(r"[0-9a-f]{32}", session) is None:
        raise ValueError("NATIVE_ROLE_SESSION_INVALID")
    return MOUNT / "data" / session


def boot_environment(session, manifest_sha256):
    """Enable original sitecustomize unchanged in the parent and Python workers."""
    sink = session_directory(session)
    info = sink.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or any(sink.iterdir())):
        raise ValueError("NATIVE_ROLE_SINK_NOT_FRESH")
    raw = read_regular(MOUNT / "manifest.json", ASSET_LIMIT)
    if sha256(raw).hexdigest() != manifest_sha256:
        raise ValueError("NATIVE_ROLE_MANIFEST_BAD_DIGEST")
    manifest = json.loads(raw)
    if manifest["profile"] != PROFILE or manifest["session"] != session or set(manifest["assets"]) != ASSETS:
        raise ValueError("NATIVE_ROLE_MANIFEST_INCONSISTENT")
    for name, spec in manifest["assets"].items():
        asset = read_regular(MOUNT / name, ASSET_LIMIT)
        if len(asset) != spec["bytes"] or sha256(asset).hexdigest() != spec["sha256"]:
            raise ValueError("NATIVE_ROLE_ASSET_CHANGED")
    return {"PYTHONPATH": str(MOUNT), "PYTHONNOUSERSITE": "1", "PYTHONSAFEPATH": "1",
            "GUARD_LIFECYCLE_CONFIG": str(MOUNT / "settings.json")}


def installed_before_import():
    """Read observer install identity without invoking internal recording methods."""
    module = sys.modules.get("guard_lifecycle_sensor")
    if module is None or getattr(module, "__file__", None) != str(MOUNT / "guard_lifecycle_sensor.py"):
        return False
    base = getattr(module, "_BASE", None)
    return base is not None and getattr(base, "_OBSERVER", None) is not None


def inventory(session):
    """Inventory already-written original journals. Product independently validates their contents."""
    sink = session_directory(session)
    journals = []
    missing = []
    try:
        for path in sorted(sink.iterdir()):
            if re.fullmatch(r"pid-[1-9][0-9]*-[1-9][0-9]*\.jsonl", path.name) is None:
                continue
            if len(journals) >= 32:
                missing.append("native_journal_inventory_bound")
                break
            try:
                raw = read_regular(path, JOURNAL_LIMIT)
                journals.append({"file": path.name, "bytes": len(raw), "sha256": sha256(raw).hexdigest()})
            except (OSError, ValueError):
                missing.append("native_journal_unreadable")
    except OSError:
        missing.append("native_session_directory_unavailable")
    if not journals:
        missing.append("native_journal_unobserved")
    return {"session": session, "profile": PROFILE, "journals": journals, "missing": sorted(set(missing))}
