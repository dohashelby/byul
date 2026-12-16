"""Allowlisted declared launch settings; never retain the original argv."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from serving_runtime.common.engine_dependencies import canonical_inventory, inventory_sha256

LEGACY_KEYS = (
    "trust_remote_code",
    "trust_request_mm_kwargs",
    "code_revision",
    "revision",
    "tokenizer_revision",
    "enable_multimodal",
)
# Defaults for vLLM 0.31.0 and SGLang 0.5.22, only for applicable flags.
# Rechecked against the vLLM v0.34.0 source (62d4bc3c): trust_remote_code,
# revision, code_revision and tokenizer_revision keep these defaults in
# vllm/config/model.py and vllm/engine/arg_utils.py. trust_request_mm_kwargs
# was not found in those two files at v0.34.0 and needs a separate check.
DEFAULTS = {
    "vllm": {
        "trust_remote_code": False,
        "trust_request_mm_kwargs": False,
        "code_revision": None,
        "revision": None,
        "tokenizer_revision": None,
    },
    "sglang": {"trust_remote_code": False, "revision": None, "enable_multimodal": False},
}


# A version label alone does not identify the reviewed distributed image.
REVIEWED_IMAGES = {
    "vllm": "sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484",  # 0.34.0
    "sglang": "sha256:f7876bef696ccf9cf75a2bf7ccb82970f5fac577f082fb8ca95c9a59d2160eb5",  # 0.5.23
}
EXTENDED_DEFAULTS = {
    "vllm": {
        "enable_lora": False,
        "lora_modules_configured": False,
        "lora_target_modules_configured": False,
        "enable_auto_tool_choice": False,
        "tool_call_parser_configured": False,
        "tool_parser_plugin_configured": False,
        "trust_request_chat_template": False,
        "tool_server_mode": "disabled",
        "language_model_only": False,
        "enable_mm_embeds": False,
        "allowed_local_media_path_configured": False,
        "allowed_media_domains_configured": False,
        "limit_mm_per_prompt": {},
        "vllm_allow_runtime_lora_updating": False,
        "vllm_plugins_mode": "default",
        "vllm_plugins_allowlist": [],
        "vllm_max_n_sequences": 16384,
        "vllm_media_url_allow_redirects": True,
        "scheduling_policy": "fcfs",
        "byul_audit_lab_inject": False,
        "byul_audit_resource_usage": True,
        "byul_audit_plugin_sha256": None,
        "byul_audit_lab_wheel_sha256": None,
        "byul_audit_resource_usage": True,
    },
    "sglang": {
        "enable_lora": False,
        "lora_modules_configured": False,
        "lora_target_modules_configured": False,
        "tool_call_parser_configured": False,
        "tool_server_mode": "disabled",
        "allowed_media_domains_configured": False,
        "limit_mm_per_prompt": {},
        "media_url_max_file_size_mb": 64,
    },
}
EXTENDED_KEYS = tuple(dict.fromkeys(key for values in EXTENDED_DEFAULTS.values() for key in values))
KEYS = LEGACY_KEYS + EXTENDED_KEYS
BOOL_KEYS = {"trust_remote_code", "trust_request_mm_kwargs", "enable_multimodal"} | {
    key for values in EXTENDED_DEFAULTS.values() for key, value in values.items() if type(value) is bool
}
ENUMS = {"tool_server_mode": {"disabled", "demo", "configured"},
         "vllm_plugins_mode": {"default", "disabled", "allowlisted"},
         "scheduling_policy": {"fcfs", "priority"}}
INT_MIN = {"vllm_max_n_sequences": 1, "media_url_max_file_size_mb": 0}
MODALITIES = {"image", "video", "audio"}
MEDIA_OPTIONS = {"count", "num_frames", "width", "height"}
_PLUGIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_PLUGIN_ALLOWLIST = 64
VALUE_ARGS = {
    "vllm": {
        "lora-modules": "lora_modules_configured",
        "lora-target-modules": "lora_target_modules_configured",
        "tool-server": "tool_server_mode",
        "tool-call-parser": "tool_call_parser_configured",
        "tool-parser-plugin": "tool_parser_plugin_configured",
        "allowed-local-media-path": "allowed_local_media_path_configured",
        "allowed-media-domains": "allowed_media_domains_configured",
        "limit-mm-per-prompt": "limit_mm_per_prompt",
        "scheduling-policy": "scheduling_policy",
    },
    "sglang": {
        "lora-paths": "lora_modules_configured",
        "lora-target-modules": "lora_target_modules_configured",
        "tool-call-parser": "tool_call_parser_configured",
        "tool-server": "tool_server_mode",
        "allowed-media-domains": "allowed_media_domains_configured",
        # SGLang 0.5.23 has a request count limit and no local-media path flag.
        "limit-mm-data-per-request": "limit_mm_per_prompt",
        "media-url-max-file-size-mb": "media_url_max_file_size_mb",
    },
}
TOGGLE_ARGS = {
    "vllm": {
        "enable-lora": ("enable_lora", True),
        "disable-lora": ("enable_lora", False),
        "enable-auto-tool-choice": ("enable_auto_tool_choice", True),
        "disable-auto-tool-choice": ("enable_auto_tool_choice", False),
        "trust-request-chat-template": ("trust_request_chat_template", True),
        "no-trust-request-chat-template": ("trust_request_chat_template", False),
        "language-model-only": ("language_model_only", True),
        "no-language-model-only": ("language_model_only", False),
        "enable-mm-embeds": ("enable_mm_embeds", True),
        "disable-mm-embeds": ("enable_mm_embeds", False),
    },
    "sglang": {
        "enable-lora": ("enable_lora", True),
    },
}
VLLM_ENV = {
    "VLLM_ALLOW_RUNTIME_LORA_UPDATING": "vllm_allow_runtime_lora_updating",
    "VLLM_PLUGINS": "vllm_plugins_mode",
    "VLLM_MAX_N_SEQUENCES": "vllm_max_n_sequences",
    "VLLM_MEDIA_URL_ALLOW_REDIRECTS": "vllm_media_url_allow_redirects",
    "BYUL_AUDIT_RESOURCE_USAGE": "byul_audit_resource_usage",
    "BYUL_AUDIT_LAB_INJECT": "byul_audit_lab_inject",
    "BYUL_AUDIT_PLUGIN_SHA256": "byul_audit_plugin_sha256",
    "BYUL_AUDIT_LAB_WHEEL_SHA256": "byul_audit_lab_wheel_sha256",
    "BYUL_AUDIT_RESOURCE_USAGE": "byul_audit_resource_usage",
}


def reviewed_image_id(image_id: Any) -> str | None:
    if not isinstance(image_id, str):
        return None
    match = re.fullmatch(r"(?:(?:[A-Za-z0-9._:/-]+@)|(?:[a-z]+://))?(sha256:[a-f0-9]{64})", image_id)
    return match.group(1) if match and match.group(1) in REVIEWED_IMAGES.values() else None


def _number(value: Any, minimum: int = 0) -> bool:
    return type(value) in {int, float} and minimum <= value <= 2**31 - 1 and int(value) == value


def _media_limits(value: Any, engine: str | None = None) -> bool:
    return isinstance(value, dict) and set(value) <= MODALITIES and all(
        _number(limit)
        or (engine != "sglang" and isinstance(limit, dict) and "count" in limit
            and set(limit) <= MEDIA_OPTIONS and all(_number(number) for number in limit.values()))
        for limit in value.values()
    )


def _plugin_allowlist(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) <= _MAX_PLUGIN_ALLOWLIST
        and len(set(value)) == len(value)
        and all(isinstance(item, str) and bool(_PLUGIN_NAME_RE.fullmatch(item)) for item in value)
    )


def _safe_value(key: str, value: Any, engine: str | None = None) -> bool:
    if key in BOOL_KEYS:
        return type(value) is bool
    if key in ENUMS:
        return isinstance(value, str) and value in ENUMS[key]
    if key in INT_MIN:
        return _number(value, INT_MIN[key])
    if key == "limit_mm_per_prompt":
        return _media_limits(value, engine)
    if key == "vllm_plugins_allowlist":
        return _plugin_allowlist(value)
    if key in {"byul_audit_plugin_sha256", "byul_audit_lab_wheel_sha256"}:
        return value is None or (isinstance(value, str) and bool(_SHA256_HEX_RE.fullmatch(value)))
    return value is None or isinstance(value, str) and _revision(value) == value


def validate_settings(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    digest_key = "byul_engine_dependency_sha256"
    inventory_key = "byul_engine_dependency_inventory"
    if not isinstance(value, dict) or value.keys() - (set(KEYS) | {digest_key, inventory_key}):
        raise ValueError("launch_settings must contain only allowlisted keys")
    result = dict(value)
    if digest_key in value or inventory_key in value:
        approved = canonical_inventory(value.get(inventory_key))
        if value.get(digest_key) != inventory_sha256(approved):
            raise ValueError("dependency inventory SHA-256 does not match")
        result[inventory_key] = approved
    for key, item in value.items():
        if item is None or key in {digest_key, inventory_key}:
            continue
        if key in LEGACY_KEYS and key not in BOOL_KEYS:
            valid = isinstance(item, str) and len(item) <= 128
        else:
            valid = _safe_value(key, item)
        if not valid:
            raise ValueError("launch_settings value has invalid type or length")
    return result


def _revision(value: str) -> str | None:
    # Do not retain substitutions, URLs, control characters or unbounded values.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}", value):
        return None
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    return None


def _reduced_snapshot(container: dict[str, Any], engine: str | None, defaults: dict[str, Any], digest: str | None):
    reduced = container.get("launch_settings")
    candidate = reduced.get(engine) if isinstance(reduced, dict) else None
    if not isinstance(candidate, dict) or candidate.get("source") != "kubernetes_spec":
        return None
    if set(candidate) - {"explicit_keys"} not in ({"source", "settings"}, {"source", "settings", "image_digest"}):
        return None
    rows = candidate.get("settings")
    if not isinstance(rows, dict) or set(rows) not in (set(LEGACY_KEYS), set(KEYS), set(KEYS) - {"byul_audit_resource_usage"}):
        return None
    pinned = digest is not None and candidate.get("image_digest") == digest
    explicit = candidate.get("explicit_keys", [])
    if not isinstance(explicit, list) or any(not isinstance(k, str) or k not in defaults for k in explicit):
        return None
    checked = {}
    for key, row in rows.items():
        if not isinstance(row, dict) or set(row) != {"state", "value"}:
            return None
        state, value = row["state"], row["value"]
        if not pinned and key not in explicit and (key in EXTENDED_KEYS or "explicit_keys" in candidate):
            value = None
            state = "unknown" if key in defaults else "not_applicable"
        if state == "observed" and key in defaults and _safe_value(key, value, engine):
            pass
        elif state in {"unknown", "not_applicable"} and value is None:
            if state == "not_applicable" and key in defaults:
                return None
        else:
            return None
        checked[key] = {"state": state, "value": value}
    for key in EXTENDED_KEYS:
        checked.setdefault(key, {"state": "unknown" if key in EXTENDED_DEFAULTS.get(engine, {}) else "not_applicable",
                                 "value": None})
    return {"source": "kubernetes_spec", "settings": checked, **({"image_digest": digest} if pinned else {"explicit_keys": sorted(explicit)})}


def _unavailable_literal(value: Any) -> bool:
    return not isinstance(value, str) or "$" in value or len(value) > 4096 or any(not c.isprintable() for c in value)


def _extend_value(key: str, raw: str, engine: str):
    if _unavailable_literal(raw):
        return None
    if key in BOOL_KEYS:
        return bool(raw) if raw or key == "allowed_local_media_path_configured" else None
    if key == "tool_server_mode":
        return "demo" if raw == "demo" else "configured" if raw else None
    if key == "scheduling_policy":
        return raw if raw in ENUMS["scheduling_policy"] else None
    if key in INT_MIN:
        value = int(raw) if re.fullmatch(r"[0-9]{1,10}", raw) else None
        return value if _number(value, INT_MIN[key]) else None
    try:
        limits = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return limits if _media_limits(limits, engine) else None


def _apply_vllm_env(container: dict[str, Any], values: dict[str, Any], invalid: set[str]):
    env = container.get("env", [])
    if not isinstance(env, list) or any(not isinstance(row, dict) for row in env):
        invalid.update(VLLM_ENV.values())
        invalid.add("vllm_plugins_allowlist")
        return
    for name, target in VLLM_ENV.items():
        rows = [row for row in env if row.get("name") == name]
        if not rows and not container.get("envFrom"):
            continue
        if len(rows) != 1 or "valueFrom" in rows[0] or _unavailable_literal(raw := rows[0].get("value", "")):
            invalid.add(target)
            if target == "vllm_plugins_mode":
                invalid.add("vllm_plugins_allowlist")
        elif target == "vllm_plugins_mode":
            parts = [item.strip() for item in raw.split(",") if item.strip()] if raw else []
            if not parts:
                values["vllm_plugins_mode"] = "disabled"
                values["vllm_plugins_allowlist"] = []
            else:
                normalized = sorted(set(parts))
                if _plugin_allowlist(normalized):
                    values["vllm_plugins_mode"] = "allowlisted"
                    values["vllm_plugins_allowlist"] = normalized
                else:
                    invalid.add("vllm_plugins_mode")
                    invalid.add("vllm_plugins_allowlist")
        elif target == "vllm_max_n_sequences":
            parsed = _extend_value(target, raw, "vllm")
            if parsed is None:
                invalid.add(target)
            else:
                values[target] = parsed
        elif target == "vllm_media_url_allow_redirects":
            if raw in {"0", "1"}:
                values[target] = raw == "1"
            else:
                invalid.add(target)
        elif target in {"byul_audit_plugin_sha256", "byul_audit_lab_wheel_sha256"}:
            candidate = raw.strip()
            if candidate.startswith("sha256:"):
                candidate = candidate[7:]
            if _SHA256_HEX_RE.fullmatch(candidate):
                values[target] = candidate
            else:
                invalid.add(target)
        elif target == "byul_audit_lab_inject":
            # The plugin enables lab injection only for the literal 1.
            values[target] = raw.strip() == "1"
        elif target == "byul_audit_resource_usage" and raw.strip():
            values[target] = raw.strip().lower() in {"1", "true", "yes", "on"}
        elif raw.strip().lower() in {"0", "1", "false", "true"}:
            values[target] = raw.strip().lower() in {"1", "true"}
        else:
            invalid.add(target)


def _reviewed_launcher(argv: list[str], engine: str | None) -> bool:
    if not argv:
        return False
    program = argv[0].rsplit("/", 1)[-1]
    if engine == "vllm":
        return program == "vllm" and argv[1:2] == ["serve"]
    return program in {"python", "python3", "python3.12"} and argv[1:3] == ["-m", "sglang.launch_server"]


def observe(container_spec: Any, engine: str | None, *, image_digest: str | None = None) -> dict[str, Any]:
    digest = image_digest if image_digest is not None and image_digest == REVIEWED_IMAGES.get(engine) else None
    extended = EXTENDED_DEFAULTS.get(engine, {})
    defaults = {**DEFAULTS.get(engine, {}), **extended}
    if isinstance(container_spec, dict) and "launch_settings" in container_spec:
        # Host snapshot transport contains normalized allowlisted values only.
        candidate = _reduced_snapshot(container_spec, engine, defaults, digest)
        if candidate is not None:
            return candidate
        container_spec = None
    values = dict(defaults) if digest else {}
    unknown = not defaults or not isinstance(container_spec, dict)
    argv: list[str] = []
    if not unknown:
        unknown = not any(k in container_spec for k in ("command", "args"))
        for key in ("command", "args"):
            part = container_spec.get(key, [])
            if not isinstance(part, list) or not all(isinstance(v, str) for v in part):
                unknown = True
                break
            argv.extend(part)
    # Shell wrappers and external config can override or hide the declaration.
    if any(v.rsplit("/", 1)[-1] in {"sh", "bash", "dash", "zsh", "-c", "-lc"} for v in argv):
        unknown = True
    reviewed_launcher = bool(not unknown and container_spec.get("command") and _reviewed_launcher(argv, engine))
    # A custom entrypoint can reinterpret even legacy flags and defaults.
    # Explicit args-only legacy snapshots retain their existing limited meaning.
    if not unknown and container_spec.get("command") and not reviewed_launcher:
        unknown = True
    invalid: set[str] = set() if reviewed_launcher else set(extended)
    spellings = {key.replace("_", "-") for key in DEFAULTS.get(engine, {})}
    if engine == "vllm":
        spellings.update(f"no-{key.replace('_', '-')}" for key in LEGACY_KEYS if key in BOOL_KEYS and key in defaults)
    extended_values = VALUE_ARGS.get(engine, {}) if reviewed_launcher else {}
    extended_toggles = TOGGLE_ARGS.get(engine, {}) if reviewed_launcher else {}
    spellings.update(extended_values, extended_toggles, ("config",))
    extended_seen: set[str] = set()
    explicit_multimodal = False
    i = 0
    while i < len(argv) and not unknown:
        token = argv[i]
        i += 1
        if not token.startswith("--"):
            continue
        flag, sep, inline = token[2:].partition("=")
        if engine == "vllm":
            flag = flag.replace("_", "-")
        elif "_" in flag:
            continue
        if any(flag.startswith(prefix + ".") for prefix in extended_values):
            # vLLM also supports structured dotted arguments. Leave that field
            # unknown instead of treating the source as an omitted option.
            invalid.update(extended_values[prefix] for prefix in extended_values if flag.startswith(prefix + "."))
            continue
        if flag not in spellings and any(option.startswith(flag) for option in spellings):
            # argparse may accept a proper prefix, but its full option table
            # determines ambiguity and value consumption. Do not guess either
            # the abbreviated value or the meaning of subsequent argv tokens.
            unknown = True
            break
        if flag == "config":
            unknown = True
            break
        if flag in extended_values or flag in extended_toggles:
            if flag in extended_toggles:
                key, declared = extended_toggles[flag]
                parsed = None if sep else declared
            else:
                key = extended_values[flag]
                if not sep and i < len(argv) and not argv[i].startswith("-"):
                    inline = argv[i]
                    i += 1
                    sep = " "
                parsed = _extend_value(key, inline, engine) if sep else None
            if key in extended_seen or parsed is None:
                invalid.add(key)
            else:
                values[key] = parsed
            extended_seen.add(key)
            continue
        negative = flag.startswith("no-")
        key = (flag[3:] if negative else flag).replace("-", "_")
        if key not in defaults or key not in LEGACY_KEYS:
            continue
        if key in BOOL_KEYS:
            if key == "enable_multimodal":
                explicit_multimodal = True
            if negative and engine != "vllm":
                invalid.add(key)
            elif sep and (negative or inline.lower() not in {"true", "false"}):
                invalid.add(key)
            else:
                values[key] = inline.lower() == "true" if sep else not negative
        elif negative:
            invalid.add(key)
        else:
            if not sep:
                if i >= len(argv) or argv[i].startswith("-"):
                    invalid.add(key)
                    continue
                inline = argv[i]
                i += 1
            normalized = _revision(inline)
            if normalized is None:
                invalid.add(key)
            else:
                values[key] = normalized
    if reviewed_launcher and not unknown:
        if engine == "vllm":
            _apply_vllm_env(container_spec, values, invalid)
        elif engine == "sglang":
            if "enable_lora" not in extended_seen:
                if "lora_modules_configured" in invalid:
                    invalid.add("enable_lora")
                elif digest:
                    values["enable_lora"] = values["lora_modules_configured"]
    if digest and engine == "sglang" and not explicit_multimodal:
        # v0.5.23 resolves unset enable_multimodal from the model.
        invalid.add("enable_multimodal")
    applicable = set(DEFAULTS.get(engine, {})) | set(extended)
    return {
        "source": "kubernetes_spec",
        **({"image_digest": digest} if digest else {"explicit_keys": sorted(set(values) - invalid) if not unknown else []}),
        "settings": {
            key: {
                "value": None if unknown or key in invalid or key not in values else values[key],
                "state": (
                    "not_applicable"
                    if DEFAULTS.get(engine) and key not in applicable
                    else "unknown"
                    if unknown or key in invalid or key not in values
                    else "observed"
                ),
            }
            for key in KEYS
        },
    }


def comparison_rows(approved: dict[str, Any] | None, pods: Any, engine: str | None = None) -> list[dict[str, Any]]:
    """Use only fresh, unambiguous observations. Null approval is unconfirmed."""
    snapshot = pods.get("last_value") if isinstance(pods, dict) and pods.get("state") == "ok" else None
    observation = snapshot.get("launch_settings") if isinstance(snapshot, dict) else None
    settings = observation.get("settings", {}) if isinstance(observation, dict) else {}
    digest = observation.get("image_digest") if isinstance(observation, dict) else None
    verified = digest is not None and digest == REVIEWED_IMAGES.get(engine)
    defaults = {**DEFAULTS.get(engine, {}), **(EXTENDED_DEFAULTS.get(engine, {}) if verified else {})}
    rows = []
    for key in KEYS:
        current = settings.get(key, {})
        expected = (approved or {}).get(key)
        state = current.get("state", "unknown")
        if key in EXTENDED_KEYS and state == "observed" and key not in defaults and key not in observation.get("explicit_keys", []):
            state = "unknown"
        observed = current.get("value") if state == "observed" else None
        default = defaults.get(key)
        deviates = (observed != default) if key in EXTENDED_KEYS and state == "observed" and verified else (
            (observed is True) if key in BOOL_KEYS and default is False and type(observed) is bool else None
        )
        if state == "observed":
            state = (
                "unapproved"
                if key not in (approved or {})
                else "unknown"
                if expected is None
                else "match"
                if expected == observed
                else "drift"
            )
        note = None
        if state == "unknown":
            note = "승인값 확인 안 됨" if current.get("state") == "observed" else "관측 불가 (unknown)"
        elif state == "unapproved":
            note = "승인값 없음 (launch_settings 미등록)" if approved is None else "승인값 없음"
        rows.append(
            {
                "field": f"launch_settings.{key}",
                "expected": expected,
                "observed": observed,
                "source": "kubernetes_spec",
                "state": state,
                "note": note,
                "default": default,
                "deviates_from_default": deviates,
                "observed_at": (snapshot.get("collected_at") or pods.get("last_success_at"))
                if isinstance(snapshot, dict)
                else None,
                "data_origin": pods.get("data_origin") if isinstance(pods, dict) else None,
            }
        )
    return rows
