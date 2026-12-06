"""Private Environment S launcher for the existing Runtime GatewayApp."""

from contextlib import nullcontext
from hashlib import sha256
import importlib
import json
import math
import os
from pathlib import Path
import re
import signal
import sys
from threading import Event
import time


MOUNT = Path("/guard-req08")
DATA = Path("/srv/serving/runtime/data")
LAUNCH = "gateway-start.json"
RELEASE = "req08-gateway-release.json"


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def digest(raw):
    return sha256(raw).hexdigest()


def target_reference_receipt(installed, installation_sha256):
    return digest(canonical({
        "installation_sha256": installation_sha256,
        "process": installed["context"],
        "source_sha256": installed["runtime_sources_sha256"],
        "target_sha256": installed["expected"]["target_sha256"],
    }))


def make_observed_gateway(base_class, scopes, key, expected, source_receipt, publisher, *, package,
                          gateway_image=None, version=None, read_image_source=None):
    """Instantiate the existing opt-in app class without changing Runtime globals."""
    case_module = importlib.import_module(package + ".sglang_reuse_a_gateway_case_binding")
    permit_module = importlib.import_module(package + ".sglang_reuse_a_gateway_permits")
    app_source_sha256 = permit_module.UPSTREAM_APP_SHA256
    if gateway_image is not None:
        image_module = importlib.import_module(package + ".sglang_reuse_a_gateway_image_sources")
        app_source_sha256 = image_module.gateway_app_source_sha256(
            gateway_image=gateway_image, version=version, read=read_image_source)
    binder = case_module.SglangOwnedGatewayCaseBinding(
        scopes, key=key, gateway_image=gateway_image, version=version)

    def wrap_records(original):
        # Runtime assigns the observation session in its original constructor.
        selected = {**expected, "observation_session_id": original._observation_session_id}
        return permit_module.SglangOwnedPermitRecords(
            original, scopes=scopes, key=key, expected=selected, publish=publisher(),
            source_receipt_sha256=source_receipt, case_binding=binder,
        )

    return permit_module.make_gateway_app_class(
        base_class, wrap_records=wrap_records,
        expected_source_sha256=app_source_sha256,
        case_binding=binder, gateway_image=gateway_image, version=version,
    )


def verify_sources(sources, read):
    """Check installed Runtime bytes and the callable code already imported by it."""
    for entry in sources:
        path = entry["path"]
        module = importlib.import_module(path.removesuffix(".py").replace("/", "."))
        raw = read(Path(module.__file__), 1024 * 1024, entry["sha256"], private=False)
        if len(raw) != entry["bytes"]:
            raise ValueError("REQ08_GATEWAY_SOURCE_CHANGED")
        compiled = compile(raw, module.__file__, "exec", dont_inherit=True, optimize=sys.flags.optimize)
        for name in entry.get("reviewed_functions", ()):
            parts = name.split(".")
            value = module
            selected = compiled
            for part in parts:
                value = getattr(value, part)
                children = [c for c in selected.co_consts if getattr(c, "co_name", None) == part]
                if not children and len(parts) == 1 and part.isupper():
                    # Static policy data is controlled by the original reviewed module.
                    break
                if len(children) != 1:
                    raise ValueError("REQ08_GATEWAY_CODE_CHANGED")
                selected = children[0]
            if hasattr(value, "__code__") and value.__code__ != selected:
                raise ValueError("REQ08_GATEWAY_CODE_CHANGED")


def _strict_runtime(arguments):
    from serving_runtime.cli import build_parser
    from serving_runtime.cli import mvp
    from serving_runtime.config.config import MVPConfig
    from serving_runtime.config.node_config import apply_node_defaults
    from serving_runtime.policy.policy_bundle import verify_policy_bundle

    if not arguments or arguments[0] != "mvp":
        raise ValueError("REQ08_GATEWAY_COMMAND_CHANGED")
    parser = build_parser()
    selected = parser._command_parsers["mvp"]
    apply_node_defaults(selected, arguments[1:])
    args = parser.parse_args(arguments)
    mvp._check_conflicts(args, selected)
    if args.backend != "sglang" or not args.policy_bundle or args.data_dir != str(DATA):
        raise ValueError("REQ08_GATEWAY_PROFILE_CHANGED")
    bundle = verify_policy_bundle(args.policy_bundle)
    options = mvp._options_from_args(args)
    options["data_dir"] = args.data_dir
    return bundle, options, tuple(args.observation_feed), MVPConfig


def verify_selected_bundle(bundle, initial):
    """Fail closed if the selected release loads a different Gateway target."""
    if "bundle_sha256" not in initial:
        return
    targets = [item for item in bundle.files if item.role == "target"]
    if (len(targets) != 1 or bundle.bundle_id != initial["bundle_id"]
            or bundle.sha256 != initial["bundle_sha256"]
            or targets[0].sha256 != initial["bundle_target_sha256"]):
        raise ValueError("REQ08_GATEWAY_VERSIONED_BUNDLE_CHANGED")
    target = json.loads(targets[0].content)
    if target.get("engine", {}).get("image_digest") != initial["bundle_target_image_digest"]:
        raise ValueError("REQ08_GATEWAY_VERSIONED_TARGET_CHANGED")


def _approved_target(app, selected, *, clock=time.monotonic, pause=time.sleep, emit=os.write):
    expected = selected["expected"]
    until = clock() + 30
    last_status = None
    while clock() < until:
        status = app.status()
        last_status = status
        if status.get("status") == "ok":
            current = app._target_record_context()
            policy = status["policy"]
            if (status["environment"] != expected["environment"] or status["run_id"] != expected["run_id"]
                    or policy["sha256"] != expected["runtime_policy_sha256"]
                    or policy["profile"] != "default" or policy["approval"]["state"] != "verified"
                    or current["target_id"] != expected["target_id"]
                    or any(current.get(k) != v for k, v in selected["engine_target"].items())):
                raise ValueError("REQ08_GATEWAY_POLICY_OR_ENGINE_CHANGED")
            return current
        pause(0.2)
    # The full Runtime status includes user and policy details. Emit only fixed
    # readiness fields so the controller can retain the cause before Pod cleanup.
    if last_status is not None:
        status = last_status
        target = status.get("target") or {}
        hold = target.get("gateway_hold") or {}
        hold_code = hold.get("reason_code") if isinstance(hold, dict) else None
        if hold_code not in {"TARGET_MISMATCH", "TARGET_UNAVAILABLE", "TARGET_UNVERIFIED"}:
            hold_code = "unknown"
        try:
            comparisons = app.target_status().get("comparison") or []
        except Exception:
            comparisons = []
        unmatched = []
        for row in comparisons:
            if not isinstance(row, dict) or row.get("state") not in {"mismatch", "unknown"}:
                continue
            field = row.get("field")
            if isinstance(field, str) and re.fullmatch(r"[a-z][a-z0-9_.]{0,79}", field):
                unmatched.append({"field": field, "state": row["state"]})
            if len(unmatched) == 12:
                break
        projection = {
            "gateway_status": status.get("status") if status.get("status") in {"ok", "degraded"} else "unknown",
            "engine_healthy": (status.get("backend") or {}).get("healthy") is True,
            "policy_active": (status.get("policy") or {}).get("gateway_active") is True,
            "record_store_ok": (status.get("record_store") or {}).get("ok") is True,
            "target_hold_absent": target.get("gateway_hold") is None,
            "target_hold_code": hold_code,
            "target_unmatched_fields": unmatched,
            "target_verification": ((target.get("verification") or {}).get("state")
                                    if (target.get("verification") or {}).get("state")
                                    in {"ok", "blocked", "unavailable"} else "unknown"),
            "target_collector": ((status.get("collectors") or {}).get("target_pods")
                                 if (status.get("collectors") or {}).get("target_pods")
                                 in {"ok", "stale", "error", "not_collected"} else "unknown"),
            "auth_ok": (status.get("auth") or {}).get("state") != "error",
            "cache_ready": (status.get("cache_isolation") or {}).get("ready") is True,
        }
        emit(2, b"SGLANG_REQ08_GATEWAY_STATUS:" + canonical(projection) + b"\n")
    raise ValueError("REQ08_GATEWAY_TARGET_UNREADY")


def launch(pin, arguments, *, read, put, context, stopped):
    from serving_runtime.gateway.app import GatewayApp, load_policy
    from owned_a.sglang_reuse_a_identity_sensor import decode_key
    from owned_a.sglang_reuse_a_live_target import from_startup_confirmation
    from req08_permit_wire import GatewayPermitPublisher

    initial = json.loads(read(MOUNT / LAUNCH, 65536, pin))
    standby_timeout = initial.get("standby_timeout_s")
    if (initial.get("schema") != "guard-sglang-req08-gateway-start/1"
            or not re.fullmatch(r"[0-9a-f]{32}", initial["session"])
            or type(standby_timeout) is not int or not 60 <= standby_timeout <= 1500
            or digest(canonical(arguments)) != initial["argv_sha256"]):
        raise ValueError("REQ08_GATEWAY_START_CHANGED")
    verify_sources(initial["runtime_sources"], read)
    if "example_auth_sha256" in initial:
        if initial.get("gateway_data_subpath") != "req08-data-" + initial["session"]:
            raise ValueError("REQ08_GATEWAY_EXAMPLE_DATA_CHANGED")
        read(MOUNT / "req08-example-auth.json", 65536, initial["example_auth_sha256"])
    directory = DATA / ("req08-startup-" + initial["session"])
    standby = {"schema": "guard-sglang-req08-gateway-standby/1", "session": initial["session"],
               "version": initial["version"], "start_sha256": pin, "context": context(os.getpid())}
    put(directory / "standby.json", standby)
    deadline = time.monotonic() + standby_timeout
    release = directory / RELEASE
    while not release.exists():
        if time.monotonic() >= deadline or stopped.wait(0.2):
            raise ValueError("REQ08_GATEWAY_RELEASE_TIMEOUT")
    raw = read(release, 128 * 1024)
    chosen = json.loads(raw)
    if (chosen["schema"] != "guard-sglang-req08-gateway-release/1"
            or chosen["session"] != initial["session"] or chosen["version"] != initial["version"]
            or chosen["standby_sha256"] != digest(canonical(standby))):
        raise ValueError("REQ08_GATEWAY_RELEASE_CHANGED")
    session, key, key_sha = decode_key(read(MOUNT / "input-path-req08-key.json", 256, initial["key_sha256"]))
    if session != chosen["session"] or any(scope["identity_session_sha256"] != key_sha
                                           for scope in chosen["scopes"].values()):
        raise ValueError("REQ08_GATEWAY_RELEASE_KEY_CHANGED")
    bundle, options, feeds, config_type = _strict_runtime(arguments)
    verify_selected_bundle(bundle, initial)
    with bundle.materialized_files() as role_paths:
        update, status = bundle.mvp_options(feeds, role_paths=role_paths)
        config = config_type(**{**options, **update, "policy_bundle": status})
        target_source = ("host_snapshot" if config.target_pod_snapshot is not None
                         else "kubernetes_api" if config.target_pod_status else None)
        max_target_age = config.collector_stale_after_s
        if target_source is None or not math.isfinite(max_target_age) or max_target_age <= 0:
            raise ValueError("REQ08_GATEWAY_CONFIRMATION_CONFIG_CHANGED")
        expected = {**chosen["expected"], "target_sha256": "0" * 64}
        policy_state = load_policy(config.policy_path)
        if (policy_state.sha256 != expected["runtime_policy_sha256"] or not policy_state.ok
                or policy_state.policy.profile != "default" or policy_state.policy.target_id != expected["target_id"]):
            raise ValueError("REQ08_GATEWAY_LOADED_POLICY_CHANGED")
        source_sha = digest(canonical(initial["runtime_sources"]))
        observed = make_observed_gateway(GatewayApp, chosen["scopes"], key, expected, source_sha,
                                         lambda: GatewayPermitPublisher(session), package="owned_a",
                                         gateway_image=initial["gateway_image"], version=initial["version"],
                                         read_image_source=lambda path, pin: read(path, 65536, pin, private=False))
        with observed(config, policy_state) as app:
            record_target = _approved_target(app, chosen)
            app._records.expected["target_sha256"] = digest(canonical(record_target))
            installed = {
                "schema": "guard-sglang-req08-gateway-installed/1", "session": session,
                "version": initial["version"], "start_sha256": pin, "release_sha256": digest(raw),
                "context": context(os.getpid()), "runtime_sources_sha256": source_sha,
                "target_confirmation": {"source": target_source, "max_age_s": max_target_age,
                    "runtime_setting": "collector_stale_after_s", "configuration_sha256": digest(canonical({
                        "source": target_source, "max_age_s": max_target_age, "runtime_sources_sha256": source_sha,
                    }))},
                "target": record_target, "expected": {k: v for k, v in app._records.expected.items() if k != "model_alias"},
            }
            installation_sha256 = digest(canonical(installed))
            app._records.target_identity = from_startup_confirmation(
                canonical(record_target), target_confirmation=installed["target_confirmation"],
                installation_receipt_sha256=installation_sha256,
                reference_verification_receipt_sha256=target_reference_receipt(installed, installation_sha256),
            )
            put(directory / "installed.json", installed)
            stopped.wait()


def main(pin, argv):
    from req08_start_agent import _put, _read
    from req08_start_control import _context

    stopped = Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    launch(pin, argv, read=_read, put=_put, context=_context, stopped=stopped)
