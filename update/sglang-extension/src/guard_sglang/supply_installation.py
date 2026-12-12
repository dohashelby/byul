"""Compare installed SUP-04 metadata against a separately pinned approval."""

from guard.models import sha256_hex
from guard.runtime.bounded import strict_json

from .catalog import RELEASES


def review_supply_installation(approved_raw, observed_raw, *, version, approval_sha256, observation_sha256):
    """Return differences without turning a metadata comparison into an admission receipt."""
    if version not in RELEASES.values():
        raise ValueError("SGLANG_SUPPLY_INSTALLATION_VERSION_UNSUPPORTED")
    approved = _read(approved_raw, approval_sha256, version, "approved")
    observed = _read(observed_raw, observation_sha256, version, "observed")
    compared = sorted(set(approved) & set(observed))
    missing = sorted(set(approved) - set(observed))
    unexpected = sorted(set(observed) - set(approved))
    changed = [name for name in compared if approved[name] != observed[name]]
    return {
        "schema": "guard-sglang-sup04-installation-review/1",
        "version": version,
        "approval_sha256": approval_sha256, "observation_sha256": observation_sha256,
        "missing": missing, "unexpected": unexpected, "changed": changed,
        "inventory_matches": not (missing or unexpected or changed),
        "authorized_runtime_source_verified": False,
        "unapproved_configuration_used": None,
        "whole_scope_complete": False,
    }


def _read(raw, sha, version, role):
    if type(raw) is not bytes or sha256_hex(raw) != sha:
        raise ValueError("SGLANG_SUPPLY_INSTALLATION_ORIGINAL_CHANGED")
    return _records(strict_json(raw, limit=2 * 1024 * 1024), version, role)


def validate_approval_inventory(data, version):
    _records(data, version, "approved")


def _records(data, version, role):
    keys = {"schema", "version", "kind", "package_entries", "launch_argv_sha256", "mount_entries"}
    if (type(data) is not dict or set(data) != keys or data["schema"] != "guard-sglang-sup04-installation/1"
            or data["version"] != version or data["kind"] != role or not _is_hash(data["launch_argv_sha256"])):
        raise ValueError("SGLANG_SUPPLY_INSTALLATION_SCOPE_INVALID")
    # The reader and the approval describe the same kind of path/package
    # identifiers. Contents, command arguments, mount volumes and keys stay private.
    records = {"launch": data["launch_argv_sha256"]}
    for section in ("package_entries", "mount_entries"):
        entries = data[section]
        if (type(entries) is not dict or len(entries) > 4096 or section == "package_entries" and not entries
                or any(not _is_hash(key) or not _is_hash(value) for key, value in entries.items())):
            raise ValueError("SGLANG_SUPPLY_INSTALLATION_ENTRIES_INVALID")
        for name, value in entries.items():
            records[f"{section}/{name}"] = value
    return records


def _is_hash(value):
    return type(value) is str and len(value) == 64 and all(char in "0123456789abcdef" for char in value)
