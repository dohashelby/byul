"""Find and bind existing full-role supply inputs, using the product's own checks."""
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
import stat
import tomllib

from guard.configuration import for_check, for_side
from guard.executors import run_binding
from guard.executors.kubernetes_supply_boot import KubernetesSupplyBootExecutor
from guard.executors.supply_boot_contract import CHECK_PROFILES, ROLES
from guard.update_validation import _plain_path
from tools.mvp_a_input_preflight import _read

CHECKS = tuple(sorted(set(CHECK_PROFILES) - {"SUP-06"}))
REQUESTED = ("OBS-11", *CHECKS)
ROLE_INPUTS_FILENAME = "role-inputs.toml"


class HandoffError(ValueError):
    pass


def _owned(path, kind):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return (kind(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022
            and (not stat.S_ISREG(info.st_mode) or info.st_nlink == 1))


def _roots(paths):
    roots = []
    for path in paths:
        try:
            path = Path(path)
            if ".." in path.parts:
                raise ValueError
            root = _plain_path(path)
            if root == Path(root.anchor) or not _owned(root, stat.S_ISDIR):
                raise ValueError
            for parent in root.parents:
                info = parent.lstat()
                if info.st_uid not in (0, os.geteuid()) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
                    raise ValueError
        except (OSError, TypeError, ValueError):
            raise HandoffError("SUPPLY_HANDOFF_ROOT_INVALID") from None
        roots.append(root)
    return tuple(sorted(set(roots)))


def _owned_file(path, roots):
    path = Path.cwd() / path
    for root in roots:
        if not path.is_relative_to(root):
            continue
        current = root
        parts = path.relative_to(root).parts
        for index, part in enumerate(parts):
            if part == "..":
                if current == root:
                    break
                current = current.parent
                continue
            current /= part
            last = index == len(parts) - 1
            if not _owned(current, stat.S_ISREG if last else stat.S_ISDIR):
                raise HandoffError("SUPPLY_HANDOFF_FILE_INVALID")
            if last:
                return current
    raise HandoffError("SUPPLY_HANDOFF_OUTSIDE_ROOT")


def inventory(roots):
    configs, records, unreadable = [], [], []
    roots = _roots(roots)
    skip = {".git", ".venv", "__pycache__", "main-tree", "stores", "cache", "approved-model", "node_modules"}
    for root in roots:
        for directory, dirs, files in os.walk(root, onerror=lambda err: unreadable.append(str(err.filename))):
            dirs[:] = [d for d in dirs if d not in skip and _owned(Path(directory) / d, stat.S_ISDIR)]
            for name in files:
                path = Path(directory) / name
                if not _owned(path, stat.S_ISREG):
                    continue
                if name == "boot-record.json":
                    records.append(str(path))
                if name.endswith(".toml") and (name == ROLE_INPUTS_FILENAME or "guard" in name or "supply" in name):
                    configs.append(path)
    return sorted(set(configs)), {"searched_roots": [str(r) for r in roots], "closed_record_files": sorted(set(records)),
                                 "candidate_config_count": len(set(configs)), "unreadable": sorted(unreadable)}


def _path(base, value, roots):
    if type(value) is not str or not value:
        raise HandoffError("SUPPLY_HANDOFF_PATH_INVALID")
    return str(_owned_file(base / value, roots))


def _role_inputs(source, check, env, pol, side, base, roots):
    executor = for_check(source, check.executor, check.id).get(check.executor, {})
    binding = run_binding.run_config(source, check.id)
    if not binding and not any(role in executor for role in ROLES):
        return None
    if (type(binding) is not dict or set(binding) != {"record_producer"} or not set(ROLES) <= set(executor)
            or set(executor) - {*ROLES, "kubectl_binary", "max_duration_seconds", "target"}):
        raise HandoffError("FULL_ROLE_INPUTS_REQUIRED")
    roles = {}
    for role in ROLES:
        if set(executor[role]) != {"target", "prepared"}:
            raise HandoffError("FULL_ROLE_FILES_REQUIRED")
        roles[role] = {key: _path(base, value, roots) for key, value in executor[role].items()}
    binding = {"record_producer": _path(base, binding["record_producer"], roots)}
    _, effective = run_binding.effective_values(
        check, roles, env, pol.values.get(check.id, {}), side=side, attempt_id=None,
        issued_at=datetime.now(timezone.utc), run_cfg=binding, policy_ref=pol.ref())
    KubernetesSupplyBootExecutor(roles).prepared_supply_roles(check, env, effective)
    return roles, binding


def bind_inputs(cfg, paths, pack, env, pol, side, *, roots=None):
    declared = _roots(roots) if roots is not None else None
    cfg.pop("supply_boot", None)  # A stock request target cannot name either lifecycle role.
    for section in ("check_config", "run_binding"):
        for cid in CHECKS:
            cfg.get(section, {}).pop(cid, None)
    rows = {cid: {"status": "NO_FULL_ROLE_INPUT", "matched_configs": [], "rejected": []} for cid in CHECKS}
    invalid_files = []
    matches = {}
    for path in sorted(set(map(Path, paths))):
        try:
            allowed = declared if declared is not None else _roots([path.parent])
            path = _owned_file(path, allowed)
            data, _ = _read(path, max_bytes=1024 * 1024)
            source = for_side(tomllib.loads(data.decode()), side)
            receipt = {"path": str(path), "sha256": sha256(data).hexdigest()}
        except (OSError, ValueError, TypeError, KeyError) as exc:
            invalid_files.append({"path": str(path), "error": str(exc) if isinstance(exc, HandoffError)
                                  else "SUPPLY_CONFIG_INVALID"})
            continue
        for cid in CHECKS:
            try:
                pair = _role_inputs(source, pack.checks[cid], env, pol, side, path.parent, allowed)
            except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
                rows[cid]["rejected"].append({**receipt, "error": str(exc) if isinstance(exc, HandoffError)
                                             else "SUPPLY_ROLE_INPUT_INVALID"})
                continue
            if pair is not None:
                rows[cid]["matched_configs"].append(receipt)
                if pair not in matches.setdefault(cid, []):
                    matches[cid].append(pair)
    for cid, items in matches.items():
        if len(items) != 1:
            rows[cid]["status"] = "AMBIGUOUS_FULL_ROLE_INPUTS"
            continue
        roles, binding = items[0]
        cfg.setdefault("check_config", {})[cid] = roles
        cfg.setdefault("run_binding", {})[cid] = binding
        rows[cid]["status"] = "BOUND_FOR_LIVE_READ"
    return {"environment_ref": env.ref().model_dump(mode="json"), "side": side, "rows": rows,
            "invalid_files": invalid_files}
