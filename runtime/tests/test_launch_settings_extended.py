"""D7 reviewed-image settings, protected snapshot transport, and remediation."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator
import pytest
from referencing import Registry, Resource

from serving_runtime.policy.revalidation import RevalidationRequests
from serving_runtime.target.launch_settings import (
    LEGACY_KEYS,
    REVIEWED_IMAGES,
    comparison_rows,
    observe,
)
from serving_runtime.target.target import summarize_pods
from test_launch_settings import pod
from tools.k8s_observation_feed import _reduce_pod


ROOT = Path(__file__).resolve().parents[2]
PRIVATE = "D7_PRIVATE_VALUE_MUST_NOT_SURVIVE"
VLLM_ARGS = [
    "--enable-lora", "--lora-modules", f"adapter=/private/{PRIVATE}",
    "--lora-target-modules", PRIVATE, "--enable-auto-tool-choice",
    "--tool-server", f"tool-{PRIVATE}.internal:9000", "--language-model-only",
    "--tool-parser-plugin", f"/private/{PRIVATE}/parser.py",
    "--trust-request-chat-template",
    "--enable-mm-embeds", "--allowed-local-media-path", f"/private/{PRIVATE}",
    "--allowed-media-domains", f"media-{PRIVATE}.internal",
    "--limit-mm-per-prompt", '{"image":0,"video":{"count":1,"num_frames":16}}',
]
VLLM_ENV = [
    {"name": "VLLM_ALLOW_RUNTIME_LORA_UPDATING", "value": "true"},
    {"name": "VLLM_PLUGINS", "value": "byul_audit"},
    {"name": "VLLM_MAX_N_SEQUENCES", "value": "4"},
    {"name": "VLLM_MEDIA_URL_ALLOW_REDIRECTS", "value": "0"},
    {"name": "SECRET_SAMPLE", "value": PRIVATE},
]
SGLANG_ARGS = [
    "--lora-paths", f"adapter=/private/{PRIVATE}", "--lora-target-modules", "q_proj",
    "--tool-call-parser", "qwen3_coder", "--tool-server", "demo",
    "--allowed-media-domains", f"media-{PRIVATE}.internal",
    "--limit-mm-data-per-request", '{"image":2}', "--media-url-max-file-size-mb", "16",
]
VLLM_OBSERVED = {
    "enable_lora": True, "lora_modules_configured": True, "lora_target_modules_configured": True,
    "enable_auto_tool_choice": True, "tool_server_mode": "configured", "language_model_only": True,
    "tool_parser_plugin_configured": True, "trust_request_chat_template": True,
    "enable_mm_embeds": True, "allowed_local_media_path_configured": True,
    "allowed_media_domains_configured": True, "limit_mm_per_prompt": {"image": 0, "video": {"count": 1, "num_frames": 16}},
    "vllm_allow_runtime_lora_updating": True, "vllm_plugins_mode": "allowlisted",
    "vllm_plugins_allowlist": ["byul_audit"],
    "vllm_max_n_sequences": 4, "vllm_media_url_allow_redirects": False,
}
SGLANG_OBSERVED = {
    "enable_lora": True, "lora_modules_configured": True, "lora_target_modules_configured": True,
    "tool_call_parser_configured": True, "tool_server_mode": "demo", "allowed_media_domains_configured": True,
    "limit_mm_per_prompt": {"image": 2}, "media_url_max_file_size_mb": 16,
}


def live_pod(engine, args=(), env=()):
    command = ["vllm", "serve"] if engine == "vllm" else ["python3", "-m", "sglang.launch_server"]
    raw = pod(list(args), command=command)
    raw["spec"]["containers"][0]["env"] = list(env)
    raw["status"]["containerStatuses"][0]["imageID"] = (
        f"docker.io/library/reviewed@{REVIEWED_IMAGES[engine]}"
    )
    return raw


def snapshot(engine, raw):
    reduced = _reduce_pod(raw, "engine")
    assert PRIVATE not in json.dumps(reduced)
    assert set(reduced["spec"]["containers"][0]) == {"name", "launch_settings"}
    direct = summarize_pods({"items": [raw]}, "engine", engine)
    transported = summarize_pods({"items": [reduced]}, "engine", engine)
    assert direct["launch_settings"] == transported["launch_settings"]
    return {"state": "ok", "last_value": transported, "data_origin": "kubernetes_api"}


def approved_contract(settings):
    schema = json.loads((ROOT / "contracts/schemas/environment.schema.json").read_bytes())
    environment = json.loads((ROOT / "contracts/examples/environment.json").read_bytes())
    environment["schema_version"] = "byul-environment/0.2"
    environment["deployment"]["launch_settings"] = settings
    common = json.loads((ROOT / "contracts/schemas/common.schema.json").read_bytes())
    registry = Registry().with_resource(common["$id"], Resource.from_contents(common))
    return list(Draft202012Validator(schema, registry=registry).iter_errors(environment))


@pytest.mark.parametrize(
    "engine,args,env,changed",
    [("vllm", VLLM_ARGS, VLLM_ENV, VLLM_OBSERVED), ("sglang", SGLANG_ARGS, [], SGLANG_OBSERVED)],
)
def test_reviewed_settings_drift_revalidates_and_clears_after_restore(tmp_path, engine, args, env, changed):
    initial = snapshot(engine, live_pod(engine))
    changed_snapshot = snapshot(engine, live_pod(engine, args, env))
    observed = changed_snapshot["last_value"]["launch_settings"]["settings"]
    assert all(observed[key] == {"state": "observed", "value": value} for key, value in changed.items())
    unapproved = {row["field"]: row for row in comparison_rows({}, changed_snapshot, engine)}
    assert all(unapproved[f"launch_settings.{field}"]["state"] == "unapproved" for field in changed)
    approved = {name: initial["last_value"]["launch_settings"]["settings"][name]["value"] for name in changed}
    assert not approved_contract(approved) and not approved_contract(changed)
    requests = RevalidationRequests(tmp_path)
    context = dict(observation_session_id="d7", target_id=engine, policy={})

    def apply(snapshot_value, expected):
        rows = comparison_rows(approved, snapshot_value, engine)
        compared = {row["field"]: row for row in rows}
        assert all(compared[f"launch_settings.{field}"]["state"] == expected for field in changed)
        requests.observe_baseline({"rows": rows}, **context)

    apply(initial, "match")
    assert requests.summary()["current_condition_count"] == 0
    apply(changed_snapshot, "drift")
    assert requests.summary()["current_condition_count"] == len(changed)
    apply(initial, "match")
    assert requests.summary()["current_condition_count"] == 0
    assert PRIVATE not in json.dumps(requests.summary())
    assert all(PRIVATE not in path.read_text() for path in tmp_path.glob("*.jsonl"))


def test_old_snapshot_retains_legacy_values_without_new_default_approval():
    raw = live_pod("vllm", ["--trust-remote-code"])
    old = observe(raw["spec"]["containers"][0], "vllm")["settings"]
    reduced = _reduce_pod(raw, "engine")
    reduced["spec"]["containers"][0]["launch_settings"]["vllm"] = {
        "source": "kubernetes_spec",
        "settings": {key: old[key] for key in LEGACY_KEYS},
    }
    result = summarize_pods({"items": [reduced]}, "engine", "vllm")["launch_settings"]["settings"]
    assert result["trust_remote_code"] == {"state": "observed", "value": True}
    assert result["vllm_plugins_mode"] == {"state": "unknown", "value": None}


def test_explicit_engine_flag_requires_supported_launcher():
    for change in ("different_image", "suffix", "wrapper", "implicit_entrypoint"):
        raw = live_pod("vllm", ["--enable-lora"])
        if change == "different_image":
            raw["status"]["containerStatuses"][0]["imageID"] = REVIEWED_IMAGES["sglang"]
        elif change == "suffix":
            raw["status"]["containerStatuses"][0]["imageID"] += "-invalid"
        elif change == "wrapper":
            raw["spec"]["containers"][0]["command"] = ["/opt/unknown/configure"]
        else:
            spec = raw["spec"]["containers"][0]
            spec["args"] = spec.pop("command") + spec["args"]
        value = snapshot("vllm", raw)
        rows = comparison_rows({"enable_lora": False}, value, "vllm")
        expected = "drift" if change in {"different_image", "suffix"} else "unknown"
        assert next(row for row in rows if row["field"] == "launch_settings.enable_lora")["state"] == expected


def test_reduced_snapshot_cannot_substitute_provenance_or_new_value():
    raw = live_pod("vllm", VLLM_ARGS, VLLM_ENV)
    reduced = _reduce_pod(raw, "engine")
    c = reduced["spec"]["containers"][0]
    candidate = c["launch_settings"]["vllm"]
    candidate["settings"]["tool_server_mode"]["value"] = PRIVATE
    view = summarize_pods({"items": [reduced]}, "engine", "vllm")["launch_settings"]["settings"]
    assert view["tool_server_mode"] == {"state": "unknown", "value": None}
    assert PRIVATE not in json.dumps(view)
    candidate["image_digest"] = REVIEWED_IMAGES["sglang"]
    candidate["settings"]["tool_server_mode"]["value"] = "configured"
    view = summarize_pods({"items": [reduced]}, "engine", "vllm")["launch_settings"]["settings"]
    assert view["tool_server_mode"] == {"state": "unknown", "value": None}


def test_new_ambiguous_or_indirect_values_are_unknown():
    raw = live_pod("vllm", ["--limit-mm-per-prompt.image=2", "--tool-server=$(MISSING)"],
                   [{"name": "VLLM_PLUGINS", "valueFrom": {"configMapKeyRef": {"name": PRIVATE, "key": "value"}}}])
    raw["spec"]["containers"][0]["envFrom"] = [{"configMapRef": {"name": PRIVATE}}]
    items = snapshot("vllm", raw)["last_value"]["launch_settings"]["settings"]
    for field in ("limit_mm_per_prompt", "tool_server_mode", "vllm_plugins_mode", "vllm_plugins_allowlist", "vllm_max_n_sequences"):
        assert items[field] == {"state": "unknown", "value": None}


@pytest.mark.parametrize("value", [{"tool_server_mode": PRIVATE}, {"vllm_max_n_sequences": True},
                                   {"limit_mm_per_prompt": {"image": {"count": 1, "path": PRIVATE}}}])
def test_new_approval_cannot_store_values_outside_allowlist(value):
    assert approved_contract(value)


def test_vllm_tool_parser_plugin_and_trust_request_chat_template_defaults_and_drift():
    default_snap = snapshot("vllm", live_pod("vllm"))
    default_settings = default_snap["last_value"]["launch_settings"]["settings"]
    assert default_settings["tool_parser_plugin_configured"] == {"state": "observed", "value": False}
    assert default_settings["trust_request_chat_template"] == {"state": "observed", "value": False}

    neg_snap = snapshot("vllm", live_pod("vllm", ["--no-trust-request-chat-template"]))
    assert neg_snap["last_value"]["launch_settings"]["settings"]["trust_request_chat_template"] == {
        "state": "observed",
        "value": False,
    }

    drifted_snap = snapshot(
        "vllm",
        live_pod("vllm", ["--tool-parser-plugin", f"/opt/{PRIVATE}.py", "--trust-request-chat-template"]),
    )
    assert PRIVATE not in json.dumps(drifted_snap)
    approved = {"tool_parser_plugin_configured": False, "trust_request_chat_template": False}
    rows = {row["field"]: row for row in comparison_rows(approved, drifted_snap, "vllm")}
    for key in ("tool_parser_plugin_configured", "trust_request_chat_template"):
        row = rows[f"launch_settings.{key}"]
        assert row["state"] == "drift"
        assert row["expected"] is False
        assert row["observed"] is True
        assert row["default"] is False
        assert row["deviates_from_default"] is True

    sglang_settings = snapshot("sglang", live_pod("sglang"))["last_value"]["launch_settings"]["settings"]
    assert sglang_settings["tool_parser_plugin_configured"] == {"state": "not_applicable", "value": None}
    assert sglang_settings["trust_request_chat_template"] == {"state": "not_applicable", "value": None}


def test_vllm_plugins_allowlist_exact_sorted_drift_and_modes():
    unset_snap = snapshot("vllm", live_pod("vllm"))
    unset = unset_snap["last_value"]["launch_settings"]["settings"]
    assert unset["vllm_plugins_mode"] == {"state": "observed", "value": "default"}
    assert unset["vllm_plugins_allowlist"] == {"state": "observed", "value": []}

    empty_snap = snapshot("vllm", live_pod("vllm", env=[{"name": "VLLM_PLUGINS", "value": ""}]))
    empty = empty_snap["last_value"]["launch_settings"]["settings"]
    assert empty["vllm_plugins_mode"] == {"state": "observed", "value": "disabled"}
    assert empty["vllm_plugins_allowlist"] == {"state": "observed", "value": []}

    single_snap = snapshot("vllm", live_pod("vllm", env=[{"name": "VLLM_PLUGINS", "value": "byul_audit"}]))
    single = single_snap["last_value"]["launch_settings"]["settings"]
    assert single["vllm_plugins_mode"] == {"state": "observed", "value": "allowlisted"}
    assert single["vllm_plugins_allowlist"] == {"state": "observed", "value": ["byul_audit"]}

    # Order-independent & deduplicated sorted list
    multi_snap = snapshot(
        "vllm",
        live_pod("vllm", env=[{"name": "VLLM_PLUGINS", "value": "other_plugin, byul_audit, other_plugin"}]),
    )
    multi = multi_snap["last_value"]["launch_settings"]["settings"]
    assert multi["vllm_plugins_mode"] == {"state": "observed", "value": "allowlisted"}
    assert multi["vllm_plugins_allowlist"] == {"state": "observed", "value": ["byul_audit", "other_plugin"]}

    approved = {"vllm_plugins_mode": "allowlisted", "vllm_plugins_allowlist": ["byul_audit"]}
    assert not approved_contract(approved)

    # Exact match
    match_rows = {row["field"]: row for row in comparison_rows(approved, single_snap, "vllm")}
    assert match_rows["launch_settings.vllm_plugins_mode"]["state"] == "match"
    assert match_rows["launch_settings.vllm_plugins_allowlist"]["state"] == "match"

    # Adding an extra plugin keeps mode=allowlisted but triggers allowlist drift
    extra_rows = {row["field"]: row for row in comparison_rows(approved, multi_snap, "vllm")}
    assert extra_rows["launch_settings.vllm_plugins_mode"]["state"] == "match"
    assert extra_rows["launch_settings.vllm_plugins_allowlist"]["state"] == "drift"
    assert extra_rows["launch_settings.vllm_plugins_allowlist"]["observed"] == ["byul_audit", "other_plugin"]

    # Replacing plugin triggers allowlist drift
    replaced_snap = snapshot("vllm", live_pod("vllm", env=[{"name": "VLLM_PLUGINS", "value": "other_plugin"}]))
    replaced_rows = {row["field"]: row for row in comparison_rows(approved, replaced_snap, "vllm")}
    assert replaced_rows["launch_settings.vllm_plugins_allowlist"]["state"] == "drift"

    # Invalid plugin token becomes unknown
    bad_snap = snapshot("vllm", live_pod("vllm", env=[{"name": "VLLM_PLUGINS", "value": "byul_audit,../evil"}]))
    bad = bad_snap["last_value"]["launch_settings"]["settings"]
    assert bad["vllm_plugins_mode"] == {"state": "unknown", "value": None}
    assert bad["vllm_plugins_allowlist"] == {"state": "unknown", "value": None}

    # SGLang marks it not_applicable
    sglang_settings = snapshot("sglang", live_pod("sglang"))["last_value"]["launch_settings"]["settings"]
    assert sglang_settings["vllm_plugins_allowlist"] == {"state": "not_applicable", "value": None}


def test_byul_audit_plugin_sha256_baseline_match_drift_and_validation():
    hash_a = "a" * 64
    hash_b = "b" * 64
    approved = {"byul_audit_plugin_sha256": hash_a}
    assert not approved_contract(approved)

    # Unset -> observed None -> drift against approved hash
    unset_snap = snapshot("vllm", live_pod("vllm"))
    unset_settings = unset_snap["last_value"]["launch_settings"]["settings"]
    assert unset_settings["byul_audit_plugin_sha256"] == {"state": "observed", "value": None}
    unset_rows = {row["field"]: row for row in comparison_rows(approved, unset_snap, "vllm")}
    assert unset_rows["launch_settings.byul_audit_plugin_sha256"]["state"] == "drift"

    # Matching hash (with or without sha256: prefix) -> match
    for raw_val in (hash_a, f"sha256:{hash_a}"):
        ok_snap = snapshot("vllm", live_pod("vllm", env=[{"name": "BYUL_AUDIT_PLUGIN_SHA256", "value": raw_val}]))
        ok_rows = {row["field"]: row for row in comparison_rows(approved, ok_snap, "vllm")}
        assert ok_rows["launch_settings.byul_audit_plugin_sha256"]["state"] == "match"
        assert ok_rows["launch_settings.byul_audit_plugin_sha256"]["observed"] == hash_a

    # Changed hash -> drift
    changed_snap = snapshot("vllm", live_pod("vllm", env=[{"name": "BYUL_AUDIT_PLUGIN_SHA256", "value": hash_b}]))
    changed_rows = {row["field"]: row for row in comparison_rows(approved, changed_snap, "vllm")}
    assert changed_rows["launch_settings.byul_audit_plugin_sha256"]["state"] == "drift"
    assert changed_rows["launch_settings.byul_audit_plugin_sha256"]["observed"] == hash_b

    # Invalid / placeholder value -> unknown
    bad_snap = snapshot("vllm", live_pod("vllm", env=[{"name": "BYUL_AUDIT_PLUGIN_SHA256", "value": "REPLACE_PLUGIN_SHA256"}]))
    assert bad_snap["last_value"]["launch_settings"]["settings"]["byul_audit_plugin_sha256"] == {
        "state": "unknown",
        "value": None,
    }

    # SGLang -> not_applicable
    sglang_settings = snapshot("sglang", live_pod("sglang"))["last_value"]["launch_settings"]["settings"]
    assert sglang_settings["byul_audit_plugin_sha256"] == {"state": "not_applicable", "value": None}


@pytest.mark.parametrize("reduce", [False, True])
def test_unregistered_image_explicit_settings_and_unknown_defaults(reduce):
    raw = live_pod("vllm", ["--limit-mm-per-prompt", '{"image":4}'], [
        {"name": "BYUL_AUDIT_LAB_INJECT", "value": "1"},
        {"name": "BYUL_AUDIT_RESOURCE_USAGE", "value": "0"},
        {"name": "BYUL_AUDIT_PLUGIN_SHA256", "value": "b" * 64},
    ])
    raw["status"]["containerStatuses"][0]["imageID"] = "sha256:" + "e" * 64
    approved = {"byul_audit_lab_inject": False, "byul_audit_resource_usage": False,
                "byul_audit_plugin_sha256": "b" * 64, "limit_mm_per_prompt": {"image": 4}}
    view = summarize_pods({"items": [_reduce_pod(raw, "engine") if reduce else raw]}, "engine", "vllm")
    rows = comparison_rows(approved, {"state": "ok", "last_value": view}, "vllm")
    states = {r["field"].split(".")[-1]: r["state"] for r in rows}
    assert states["byul_audit_lab_inject"] == "drift"
    assert all(states[k] == "match" for k in approved if k != "byul_audit_lab_inject")
    assert states["enable_lora"] == states["trust_remote_code"] == "unknown"


def test_lab_injection_uses_the_plugin_switch_semantics():
    spec = live_pod("vllm", env=[{"name": "BYUL_AUDIT_LAB_INJECT", "value": "true"}])["spec"]["containers"][0]
    settings = observe(spec, "vllm")["settings"]
    assert settings["byul_audit_lab_inject"] == {"state": "observed", "value": False}
