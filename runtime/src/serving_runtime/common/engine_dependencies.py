"""Canonical, bounded engine dependency inventory and version differences."""

from __future__ import annotations

import hashlib
from importlib import metadata
import json
import re
import sys

INVENTORY_SCHEMA = "runtime-engine-dependency-inventory/1.0"
IMPORT_SCHEMA = "runtime-engine-dependency-import/1.0"
PACKAGE_LIMIT = 1024
MODULE_LIMIT = 1024
INVENTORY_BYTES = 96 * 1024
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,126}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_!-]{0,126}")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,126}")
_INVENTORY_FIELDS = {"installed_packages", "loaded_packages", "loaded_modules"}


def package_name(value):
    return re.sub(r"[-_.]+", "-", value).lower() if isinstance(value, str) else ""


def module_root(name):
    if isinstance(name, str):
        root = name.partition(".")[0]
        if _MODULE.fullmatch(root):
            return root
    return None


def normalize_modules(raw):
    if not isinstance(raw, list) or len(raw) > MODULE_LIMIT:
        raise ValueError("invalid dependency module list")
    if any(module_root(name) != name or name is None for name in raw):
        raise ValueError("invalid dependency module name")
    return sorted(set(raw))


def _package_pairs(raw):
    if not isinstance(raw, list) or len(raw) > PACKAGE_LIMIT:
        raise ValueError("invalid dependency package list")
    pairs = set()
    for row in raw:
        if not isinstance(row, dict) or set(row) != {"name", "version"}:
            raise ValueError("invalid dependency package")
        name, version = package_name(row["name"]), row["version"]
        if not _PACKAGE.fullmatch(name) or not isinstance(version, str) or not _VERSION.fullmatch(version):
            raise ValueError("invalid dependency name or version")
        pairs.add((name, version))
    return pairs


def _package_rows(pairs):
    return [{"name": name, "version": version} for name, version in sorted(pairs)]


def canonical_inventory(value):
    if not isinstance(value, dict) or value.keys() != _INVENTORY_FIELDS:
        raise ValueError("invalid dependency inventory fields")
    installed, loaded = (_package_pairs(value[k]) for k in ("installed_packages", "loaded_packages"))
    if not loaded <= installed:
        raise ValueError("loaded dependency is absent from the installed inventory")
    return {
        "installed_packages": _package_rows(installed),
        "loaded_packages": _package_rows(loaded),
        "loaded_modules": normalize_modules(value["loaded_modules"]),
    }


def inventory_sha256(inventory):
    raw = json.dumps(canonical_inventory(inventory), sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > INVENTORY_BYTES:
        raise ValueError("dependency inventory exceeds size limit")
    return hashlib.sha256(raw).hexdigest()


def capture_inventory(*, module_names=None):
    names = tuple(sys.modules) if module_names is None else module_names
    roots = sorted({root for name in names if (root := module_root(name)) is not None})
    installed = set()
    for dist in metadata.distributions():
        name, version = package_name(dist.metadata.get("Name")), dist.version
        if _PACKAGE.fullmatch(name) and isinstance(version, str) and _VERSION.fullmatch(version):
            installed.add((name, version))
    associations = metadata.packages_distributions()
    loaded_names = {package_name(package) for root in roots for package in associations.get(root, ())}
    return canonical_inventory({
        "installed_packages": _package_rows(installed),
        "loaded_packages": _package_rows(pair for pair in installed if pair[0] in loaded_names),
        "loaded_modules": roots,
    })


def _package_difference(approved, observed):
    def versions(rows):
        grouped = {}
        for row in rows:
            grouped.setdefault(row["name"], []).append(row["version"])
        return grouped

    before, after = versions(approved), versions(observed)
    changed = []
    for name in sorted(before.keys() & after.keys()):
        if before[name] != after[name]:
            old, new = before[name], after[name]
            changed.append({
                "name": name, "expected": old[0] if len(old) == 1 else old,
                "observed": new[0] if len(new) == 1 else new,
            })
    return {
        "added": [row for row in observed if row["name"] not in before],
        "removed": [row for row in approved if row["name"] not in after],
        "changed": changed,
    }


def inventory_difference(approved, observed):
    before, after = set(approved["loaded_modules"]), set(observed["loaded_modules"])
    return {
        "installed_packages": _package_difference(approved["installed_packages"], observed["installed_packages"]),
        "loaded_packages": _package_difference(approved["loaded_packages"], observed["loaded_packages"]),
        "loaded_modules": {"added": sorted(after - before), "removed": sorted(before - after)},
    }
