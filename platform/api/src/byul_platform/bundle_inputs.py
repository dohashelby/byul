"""Inputs shared by document readiness warnings and bundle export."""

from typing import Any


def bundle_server_values(environment: dict[str, Any]) -> dict[str, Any]:
    target = environment.get("target") or {}
    engine = target.get("engine") or {}
    model = target.get("model") or {}
    placement = environment.get("deployment") or {}
    server: dict[str, Any] = {
        "schema_version": "runtime-bundle-server-values/1.0",
        "gateway_schema_version": placement.get("gateway_schema_version"),
        "target": {
            "schema_version": "runtime-target/1.0",
            "target_id": target.get("target_ref"),
            "engine": {"kind": engine.get("runtime_kind"), "version": engine.get("version"),
                       "image_digest": engine.get("image_digest")},
            "model": {"id": model.get("id"), "revision": model.get("revision")},
            "kubernetes": {"context": placement.get("kubernetes_context"),
                           "namespace": placement.get("namespace"),
                           "selector": placement.get("engine_labels"),
                           "container": placement.get("engine_container")},
        },
    }
    if placement.get("gateway_cache_isolation") is not None:
        server["gateway_cache_isolation"] = placement["gateway_cache_isolation"]
    if environment.get("schema_version") == "byul-environment/0.2" and "launch_settings" in placement:
        server["target"]["launch_settings"] = placement["launch_settings"]
    return server


def missing_bundle_inputs(server: dict[str, Any], intent: Any) -> list[str]:
    required = [
        ("/target/engine/runtime_kind", server["target"]["engine"].get("kind")),
        ("/target/engine/image_digest", server["target"]["engine"].get("image_digest")),
        ("/target/model/id", server["target"]["model"].get("id")),
        ("/deployment/gateway_schema_version", server.get("gateway_schema_version")),
        ("/deployment/kubernetes_context", server["target"]["kubernetes"].get("context")),
        ("/deployment/namespace", server["target"]["kubernetes"].get("namespace")),
        ("/deployment/engine_labels", server["target"]["kubernetes"].get("selector")),
        ("/deployment/engine_container", server["target"]["kubernetes"].get("container")),
    ]
    if intent is None:
        required.append(("/deployment/enforcement_intent", None))
    return [path for path, value in required if value is None or value == {} or isinstance(value, str) and not value.strip()]


def bundle_intent(environment: dict[str, Any], policy: dict[str, Any] | None = None) -> Any:
    enforcement = ((policy or {}).get("runtime") or {}).get("enforcement")
    intent = enforcement.get("intent") if isinstance(enforcement, dict) else None
    return (environment.get("deployment") or {}).get("enforcement_intent") if intent is None else intent


def bundle_input_warnings(environment: dict[str, Any], policy: dict[str, Any] | None = None) -> list[dict[str, str]]:
    return [
        {"path": path, "message": "묶음 발급에 필요한 값입니다."}
        for path in missing_bundle_inputs(bundle_server_values(environment), bundle_intent(environment, policy))
    ]
