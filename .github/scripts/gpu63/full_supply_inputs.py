"""Find and bind existing full-role supply inputs, using the product's own checks."""
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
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


def inventory(roots):
    configs, records, unreadable = [], [], []
    skip = {".git", ".venv", "__pycache__", "main-tree", "stores", "cache", "approved-model", "node_modules"}
    for root in roots:
        if not root.is_dir():
            continue
        for directory, dirs, files in os.walk(root, onerror=lambda err: unreadable.append(str(err.filename))):
            dirs[:] = [d for d in dirs if d not in skip and not (Path(directory) / d).is_symlink()]
            for name in files:
                path = Path(directory) / name
                if name == "boot-record.json":
                    records.append(str(path))
                if name.endswith(".toml") and (name == ROLE_INPUTS_FILENAME or "guard" in name or "supply" in name):
                    configs.append(path)
    return sorted(set(configs)), {"searched_roots": [str(r) for r in roots], "closed_record_files": sorted(records),
                                 "candidate_config_count": len(set(configs)), "unreadable": sorted(unreadable)}


def _path(base, value):
    if type(value) is not str or not value:
        raise ValueError("SUPPLY_HANDOFF_PATH_INVALID")
    return str(_plain_path(base / value))


def _role_inputs(source, check, env, pol, side, base):
    executor = for_check(source, check.executor, check.id).get(check.executor, {})
    binding = run_binding.run_config(source, check.id)
    if not binding and not any(role in executor for role in ROLES):
        return None
    if (type(binding) is not dict or set(binding) != {"record_producer"} or not set(ROLES) <= set(executor)
            or set(executor) - {*ROLES, "kubectl_binary", "max_duration_seconds", "target"}):
        raise ValueError("FULL_ROLE_INPUTS_REQUIRED")
    roles = {}
    for role in ROLES:
        if set(executor[role]) != {"target", "prepared"}:
            raise ValueError("FULL_ROLE_FILES_REQUIRED")
        roles[role] = {key: _path(base, value) for key, value in executor[role].items()}
    binding = {"record_producer": _path(base, binding["record_producer"])}
    _, effective = run_binding.effective_values(
        check, roles, env, pol.values.get(check.id, {}), side=side, attempt_id=None,
        issued_at=datetime.now(timezone.utc), run_cfg=binding, policy_ref=pol.ref())
    KubernetesSupplyBootExecutor(roles).prepared_supply_roles(check, env, effective)
    return roles, binding


def bind_inputs(cfg, paths, pack, env, pol, side):
    cfg.pop("supply_boot", None)  # A stock request target cannot name either lifecycle role.
    rows = {cid: {"status": "NO_FULL_ROLE_INPUT", "matched_configs": [], "rejected": []} for cid in CHECKS}
    invalid_files = []
    matches = {}
    for path in sorted(set(paths)):
        try:
            data, _ = _read(_plain_path(path), max_bytes=1024 * 1024)
            source = for_side(tomllib.loads(data.decode()), side)
            receipt = {"path": str(path), "sha256": sha256(data).hexdigest()}
        except (OSError, ValueError, TypeError, KeyError) as exc:
            invalid_files.append({"path": str(path), "error": type(exc).__name__})
            continue
        for cid in CHECKS:
            try:
                pair = _role_inputs(source, pack.checks[cid], env, pol, side, path.parent)
            except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
                rows[cid]["rejected"].append({**receipt, "error": str(exc)[:160]})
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
