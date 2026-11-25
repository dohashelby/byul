"""Tetragon 1.7.1 TracingPolicyNamespaced candidate renderer."""

from __future__ import annotations

from typing import Any
import copy

from .intent import EnforcementIntent
from .exec_policy_render import execution_policy
from .attribution import KERNEL_DATA
from .codeload import CODE_SUFFIXES, RULE_ID, watch_prefixes


_STATUS = "candidate-cluster-unapplied-unverified"


def render_monitor_manifests(intent: EnforcementIntent) -> dict[str, dict[str, Any]]:
    """Initial synchronization never activates enforcement actions."""
    manifests = render_manifests(intent)
    for manifest in manifests.values():
        options = manifest["spec"].setdefault("options", [])
        options[:] = [o for o in options if o.get("name") != "policy-mode"]
        options.append({"name": "policy-mode", "value": "monitor"})
    return manifests


_OBSERVATION_ACTIONS = frozenset({"Post", "NoPost"})
_PROBE_TYPES = ("kprobes", "lsmhooks", "tracepoints", "uprobes")
_ACTION_FIELDS = ("matchActions", "matchReturnActions")


def has_only_observation_actions(spec: dict[str, Any]) -> bool:
    """Check the actions that could be installed or restored by the product."""
    if set(spec) - {"podSelector", "containerSelector", "options", *_PROBE_TYPES}:
        return False
    return all(
        action.get("action") in _OBSERVATION_ACTIONS
        for kind in _PROBE_TYPES
        for probe in spec.get(kind, [])
        for selector in probe.get("selectors", [])
        for field in _ACTION_FIELDS
        for action in selector.get(field, [])
    )


def _project_observation_actions(probe: dict[str, Any]) -> None:
    for selector in probe.get("selectors", []):
        for field in _ACTION_FIELDS:
            if field not in selector:
                continue
            actions = [action for action in selector[field] if action["action"] in _OBSERVATION_ACTIONS]
            selector[field] = actions or [{"action": "Post"}]


def render_observation_manifests(intent: EnforcementIntent) -> dict[str, dict[str, Any]]:
    """Render product Tetragon policies without process or file enforcement."""
    manifests = render_monitor_manifests(intent)
    manifests.pop("tetragon-tg-deny-01.json", None)
    for manifest in manifests.values():
        spec = manifest["spec"]
        annotations = manifest["metadata"]["annotations"]
        if annotations.pop("serving-runtime.local/enforce-method", None) is not None:
            annotations["serving-runtime.local/limit"] = "observed events only; kernel hook and target filters apply"
        annotations.pop("serving-runtime.local/serving-impact", None)
        for kind in _PROBE_TYPES:
            for probe in spec.get(kind, []):
                _project_observation_actions(probe)
        if not has_only_observation_actions(spec):
            raise ValueError("Tetragon product render contains an unrecognized action or probe")
    return manifests


def comparable_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Ignore only observed 1.7.1 CRD defaults on kprobe argument definitions."""
    result = copy.deepcopy(spec)
    for probe in result.get("kprobes", []) + result.get("lsmhooks", []):
        if probe.get("return") is False:
            probe.pop("return")
        arguments = list(probe.get("args", [])) + list(probe.get("data", []))
        if isinstance(probe.get("returnArg"), dict):
            arguments.append(probe["returnArg"])
        for argument in arguments:
            for key in ("maxData", "returnCopy"):
                if argument.get(key) is False:
                    argument.pop(key)
            if argument.get("resolve") == "":
                argument.pop("resolve")
    return result


def _policy(
    intent: EnforcementIntent,
    rule_id: str,
    path_values: list[str],
    access_mask: int,
    *,
    exact_path: bool = False,
    override: bool = False,
) -> dict[str, Any]:
    actions: list[dict[str, Any]] = [{"action": "Post"}]
    if override:
        # Reuse TG-DENY-01's -EPERM: L-05 already measures this errno, so the
        # first read-denial trial can compare the same kernel override behavior.
        actions.append({"action": "Override", "argError": -1})
    description = (
        (
            "kernel override support and effect unverified; probe path only"
            if rule_id == "TG-DENY-01"
            else "kernel override support and effect unverified; exact files only"
        )
        if override
        else "monitor only"
    )
    return {
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicyNamespaced",
        "metadata": {
            "name": f"runtime-{rule_id.lower()}",
            "namespace": intent.namespace,
            "annotations": {
                "serving-runtime.local/rule-id": rule_id,
                "serving-runtime.local/status": _STATUS,
                "serving-runtime.local/syntax-target": "Tetragon 1.7.1",
                "serving-runtime.local/limit": description,
            },
        },
        "spec": {
            "podSelector": {"matchLabels": dict(intent.engine.labels)},
            "kprobes": [
                {
                    "call": "security_file_permission",
                    "syscall": False,
                    "return": True,
                    "args": [
                        {"index": 0, "type": "file"},
                        {"index": 1, "type": "int"},
                    ],
                    "returnArg": {"index": 0, "type": "int"},
                    "selectors": [
                        {
                            "matchArgs": [
                                {
                                    "index": 0,
                                    "operator": "Equal" if exact_path else "Prefix",
                                    "values": path_values,
                                },
                                {
                                    "index": 1,
                                    "operator": "Equal",
                                    "values": [str(access_mask)],
                                },
                            ],
                            "matchActions": actions,
                        }
                    ],
                }
            ],
        },
    }


def _secret_enforcement_policy(intent: EnforcementIntent) -> dict[str, Any]:
    """New explicit methods start in monitor mode with their action loaded."""
    method = intent.enforce_method("TG-SECRET-01")
    exact = list(intent.protected_paths.enforce_exact_files)
    if method == "lsm_file_open":
        manifest = _policy(intent, "TG-SECRET-01", exact, 4, exact_path=True)
        del manifest["spec"]["kprobes"]
        manifest["spec"]["lsmhooks"] = [
            {
                "hook": "file_open",
                "args": [{"index": 0, "type": "file"}],
                "selectors": [
                    {
                        "matchArgs": [{"index": 0, "operator": "Equal", "values": exact}],
                        "matchActions": [{"action": "Post"}, {"action": "Override", "argError": -13}],
                    }
                ],
            }
        ]
        limit = "BPF LSM file_open; exact files; denies opens, process survives; existing descriptors unaffected"
    elif method == "override_lsm":
        manifest = _policy(intent, "TG-SECRET-01", exact, 4, exact_path=True, override=True)
        probe = manifest["spec"]["kprobes"][0]
        probe["selectors"][0]["matchActions"].append({"action": "Sigkill"})
        limit = "Override + Sigkill; requires injectable security_file_permission; process terminates"
    elif method == "sigkill_fd_install":
        manifest = _policy(intent, "TG-SECRET-01", exact, 4, exact_path=True)
        manifest["spec"]["kprobes"] = [
            {
                "call": "fd_install",
                "syscall": False,
                "args": [{"index": 0, "type": "int"}, {"index": 1, "type": "file"}],
                "selectors": [
                    {
                        "matchArgs": [{"index": 1, "operator": "Equal", "values": exact}],
                        "matchActions": [{"action": "Sigkill"}],
                    }
                ],
            }
        ]
        limit = "Sigkill at fd_install; process terminates; operation prevention not guaranteed"
    elif method == "override_syscall":
        manifest = _policy(intent, "TG-SECRET-01", exact, 4, exact_path=True)
        manifest["spec"]["kprobes"] = [
            {
                # Tetragon 1.7.1 resolves the architecture prefix for syscall:true.
                "call": "sys_openat",
                "syscall": True,
                # Only filename participates in this selector. Tetragon 1.7.1
                # counts args + identity data toward its five-field maximum.
                "args": [{"index": 1, "type": "string"}],
                "selectors": [
                    {
                        "matchArgs": [
                            {
                                "index": 1,
                                "operator": "Equal",
                                # Keep the legacy terminator for manifest compatibility.
                                # Tetragon 1.7.1 trims trailing NULs for string Equal.
                                "values": [path + "\u0000" for path in exact],
                            }
                        ],
                        "matchActions": [{"action": "Post"}, {"action": "Override", "argError": -13}],
                    }
                ],
            }
        ]
        manifest["metadata"]["annotations"]["serving-runtime.local/openat-symbol"] = intent.tetragon_openat_symbol
        limit = "openat path string only; relative paths, symlinks, TOCTOU, openat2 and io_uring can bypass; process survives"
    else:
        raise ValueError("unknown TG-SECRET-01 enforcement method")
    manifest["spec"]["options"] = [{"name": "policy-mode", "value": "monitor"}]
    manifest["metadata"]["annotations"]["serving-runtime.local/enforce-method"] = method
    manifest["metadata"]["annotations"]["serving-runtime.local/limit"] = limit
    manifest["metadata"]["annotations"]["serving-runtime.local/serving-impact"] = (
        "file open denied only; process survives"
        if method in {"lsm_file_open", "override_syscall"}
        else "engine process termination -> Gateway target check fails -> 503 without engine delivery -> Kubernetes restart"
    )
    return manifest


def _code_policy(intent: EnforcementIntent) -> dict[str, Any]:
    manifest = _policy(intent, RULE_ID, [], 4)
    prefixes = watch_prefixes(intent)
    manifest["spec"]["options"] = [{"name": "policy-mode", "value": "monitor"}]
    manifest["spec"]["kprobes"] = [
        {
            "call": "security_file_open",
            "syscall": False,
            # Two copies of the same file pointer use distinct spec argument slots.
            # v1.7.1 args:[n] selects the slot, index selects the function argument.
            # This avoids two operators on one index. With kernel identity: 2+3=5.
            "args": [
                {"index": 0, "type": "file", "label": "watch_path"},
                {"index": 0, "type": "file", "label": "code_path"},
            ],
            "selectors": [
                {
                    "matchArgs": [
                        {"args": [0], "operator": "Prefix", "values": prefixes[i : i + 8]},
                        {"args": [1], "operator": "Postfix", "values": list(CODE_SUFFIXES)},
                    ],
                    "matchActions": [{"action": "Post"}],
                }
                for i in range(0, len(prefixes), 8)
            ],
        }
    ]
    manifest["metadata"]["annotations"]["serving-runtime.local/limit"] = (
        "monitor only; code open attempt, not proof of import/execution; phase classified in adapter; kernel >=5.3; path coverage limited"
    )
    return manifest


def render_manifests(intent: EnforcementIntent) -> dict[str, dict[str, Any]]:
    """Render reviewed policies; monitor-only execution remains adapter-only."""

    paths = intent.protected_paths
    assets = intent.assets
    # With 1.1 assets the cache policy watches the whole cache root so the
    # adapter can tell current-generation writes from other generations (CACHE-02).
    # When only the current generation is mounted (cache_mount_path), the engine
    # cannot see other generations; the policy watches that mount instead.
    cache_prefix = assets.engine_cache_watch_root if assets is not None else paths.cache_dir
    manifests = {
        "tetragon-tg-asset-01.json": _policy(intent, "TG-ASSET-01", [paths.model_dir], 2),
        "tetragon-tg-cache-01.json": _policy(intent, "TG-CACHE-01", [cache_prefix], 2),
    }
    if assets is not None and assets.tokenizer_dir is not None:
        manifests["tetragon-tg-asset-02.json"] = _policy(intent, "TG-ASSET-02", [assets.tokenizer_dir], 2)
    if paths.secret_paths:
        secret_enforce = "enforce" in intent.allowed_modes("TG-SECRET-01")
        if secret_enforce and intent.enforce_method("TG-SECRET-01"):
            manifests["tetragon-tg-secret-01.json"] = _secret_enforcement_policy(intent)
        else:
            manifests["tetragon-tg-secret-01.json"] = _policy(
                intent,
                "TG-SECRET-01",
                list(paths.secret_paths),
                4,
                exact_path=secret_enforce,
                override=secret_enforce,
            )
    if intent.tetragon_mode == "enforce_probe":
        manifests["tetragon-tg-deny-01.json"] = _policy(
            intent,
            "TG-DENY-01",
            [intent.probe_path or ""],
            2,
            exact_path=True,
            override=True,
        )
    manifests["tetragon-tg-code-01.json"] = _code_policy(intent)
    if "enforce" in intent.allowed_modes("TG-EXEC-01"):
        manifests["tetragon-tg-exec-01.json"] = execution_policy(intent)
    for filename, manifest in manifests.items():
        # Code-open classification requires confirmed identity even when the
        # other file policies retain their legacy, opt-in instrumentation.
        if intent.tetragon_kernel_identity or filename == "tetragon-tg-code-01.json":
            # LsmHookSpec in 1.7.1 has no data field. Never claim kernel identity
            # for that policy; native workload attribution is still required.
            if "lsmhooks" in manifest["spec"]:
                manifest["metadata"]["annotations"]["serving-runtime.local/identity-limit"] = (
                    "Tetragon 1.7.1 LsmHookSpec has no data field; native attribution required"
                )
                continue
            for probe in manifest["spec"].get("kprobes", []):
                probe["data"] = copy.deepcopy(KERNEL_DATA)
            manifest["metadata"]["annotations"]["serving-runtime.local/kernel-identity"] = "v2"
    return manifests
