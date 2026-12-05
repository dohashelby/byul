"""Owner-selected REQ-08 input observers and the bounded pod collection path."""

from pathlib import Path

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP
from guard.store.packs import get_pack

from .field_preparation import prepared_scope
from .native_a.sglang_reuse_a_field_review import GATEWAY_CATALOG_SHA256
from .native_a.sglang_reuse_a_field_inputs import source_release
from .native_a.sglang_reuse_a_gateway_case_binding import (
    HEADER, SglangOwnedGatewayCaseBinding, signed_gateway_case_header,
)
from .native_a.sglang_reuse_a_identity_sensor import decode_key
from .native_a.sglang_reuse_a_gateway_permits import (
    SglangOwnedPermitRecords, UPSTREAM_APP_SHA256, make_gateway_app_class,
)
from .native_a.sglang_reuse_a_input_consumer import validate_policy
from .native_a.sglang_reuse_a_input_preparation import candidate_session, prepare_reused_cohort, validate_session
from .native_a.sglang_reuse_a_reused_collection import (
    SglangReuseACohortNativeOriginal, SglangReuseAPrivateFieldRequest,
)
from .native_c.trial_scope import _scope as require_environment_s
from .native_pod_collection import _PodReaders

_CHECKS = ("REQ-08",)
_ROUTE = "/v1/chat/completions"
_SCOPE_ERROR = "SGLANG_REQ08_FIELD_SCOPE_INVALID"


def _ref(obj):
    return obj.ref().model_dump(mode="json")


def _scope(store, plan_ref, side):
    plan, policy, env = prepared_scope(store, plan_ref, side, _CHECKS, supported=_CHECKS)
    require_environment_s(env)
    return plan, policy, env, get_pack(store, plan.inputs.pack).checks["REQ-08"]


def bound_req08_observation(store, plan_ref, side, prepared):
    """Match an A-owned observer to this selected environment and policy."""
    plan, policy, env, check = _scope(store, plan_ref, side)
    provider = get_provider("sglang")
    cohort = provider.evidence_contract("sglang_owned_input_cohort_bootstrap", prepared)["scopes"]
    values = policy.values["REQ-08"]
    fields = validate_policy(check, values)
    slots = {f"{index}-{phase}" for index in range(len(fields)) for phase in ("before", "after")}
    if (prepared["slot"] != "req08" or prepared["version"] != env.engine.version
            or values["reused_token_allowed"] is not False or set(cohort) != slots):
        raise ValueError(_SCOPE_ERROR)
    for scope in cohort.values():
        if (scope["plan_ref"] != _ref(plan) or scope["policy_ref"] != _ref(policy)
                or scope["environment_ref"] != _ref(env) or scope["path"] != _ROUTE
                or scope["gateway_source_sha256"] != GATEWAY_CATALOG_SHA256):
            raise ValueError(_SCOPE_ERROR)
    return env, cohort


def prepare_req08_observation(store, plan_ref, side, *, target_sha256, binding_sha256,
                              source_manifest_sha256, context_sha256, attempt_id, window_ns,
                              staged_session=None, staged_private=None):
    """Build the source-pinned native assets and return the private key separately."""
    plan, policy, env, check = _scope(store, plan_ref, side)
    if staged_session is None and staged_private is None:
        assets, private, session = candidate_session(env.engine.version, slot="req08")
    else:
        session, private = staged_session, staged_private
        assets = validate_session(session)
        if (session["version"] != env.engine.version or session["slot"] != "req08"
                or "cohort_selection_scopes" in session or "exact_selection_scope" in session
                or type(private) is not dict or set(private) != set(session["private_files"])):
            raise ValueError(_SCOPE_ERROR)
        _key(session, next(iter(private.values())))
    key_meta, = session["private_files"].values()
    scope = {
        "schema": "guard-sglang-exact-asgi-selection-scope/1", "version": env.engine.version,
        "plan_ref": _ref(plan), "policy_ref": _ref(policy), "environment_ref": _ref(env),
        "attempt_id": attempt_id, "target_sha256": target_sha256, "binding_sha256": binding_sha256,
        "source_manifest_sha256": source_manifest_sha256, "gateway_source_sha256": GATEWAY_CATALOG_SHA256,
        "identity_session_sha256": key_meta["sha256"], "context_sha256": context_sha256,
        "path": _ROUTE, "window_ns": window_ns, "max_selections": 1,
    }
    prepared = prepare_reused_cohort(session, check, policy.values["REQ-08"], scope)
    return assets, private, prepared


def prepare_req08_worker_assets(store, plan_ref, side, prepared):
    """Build the private worker bootstrap files without copying the session key."""
    env, scopes = bound_req08_observation(store, plan_ref, side, prepared)
    assets = validate_session(prepared)
    installer = "owned_a/req08_worker_install.py"
    assets[installer] = Path(__file__).with_name("req08_worker_install.py").read_bytes()
    pins = {name: {"sha256": sha256_hex(raw), "bytes": len(raw)} for name, raw in assets.items()}
    tokenizer_sources = source_release(env.engine.version)["sources"]
    source = tokenizer_sources["sglang/srt/entrypoints/http_server.py"]
    key_file, = prepared["private_files"]
    settings = "req08-worker-bootstrap.json"
    assets[settings] = canonical_json({
        "schema": "guard-sglang-req08-worker-bootstrap/1", "version": env.engine.version,
        "session": prepared["session"], "scopes": scopes, "assets": pins,
        "key_sha256": prepared["private_files"][key_file]["sha256"],
        "http_source_sha256": source["sha256"], "http_source_bytes": source["size"],
        "tokenizer_sources": tokenizer_sources,
    })
    return assets, {
        "schema": "guard-sglang-req08-worker-installation/1",
        "installer": installer, "installer_sha256": pins[installer]["sha256"],
        "settings": settings, "settings_sha256": sha256_hex(assets[settings]),
        "private_key_file": key_file, "private_key_sha256": prepared["private_files"][key_file]["sha256"],
        "mount": "/guard-lifecycle", "field_installation": False,
    }


def prepare_req08_gateway(store, plan_ref, side, prepared, *, gateway_class, private_key_file,
                          expected, publish, source_receipt_sha256, publisher_factory=None):
    """Attach one scoped case binder to the existing opt-in Gateway constructor."""
    _, scopes = bound_req08_observation(store, plan_ref, side, prepared)
    key = _key(prepared, private_key_file)
    binding = SglangOwnedGatewayCaseBinding(scopes, key=key)

    def wrap_records(original):
        return SglangOwnedPermitRecords(
            original, scopes=scopes, key=key, expected=expected,
            publish=publisher_factory() if publisher_factory is not None else publish,
            source_receipt_sha256=source_receipt_sha256, case_binding=binding,
        )

    return make_gateway_app_class(gateway_class, wrap_records=wrap_records,
                                  expected_source_sha256=UPSTREAM_APP_SHA256, case_binding=binding)


def prepare_req08_env_s_gateway_observer(store, plan_ref, side, prepared, *, gateway_class,
                                      private_key_file, expected, source_receipt_sha256):
    """Install the publisher in the selected original Gateway constructor's process."""
    from .req08_permit_wire import GatewayPermitPublisher

    return prepare_req08_gateway(store, plan_ref, side, prepared, gateway_class=gateway_class,
                                 private_key_file=private_key_file, expected=expected,
                                 publish=None, source_receipt_sha256=source_receipt_sha256,
                                 publisher_factory=lambda: GatewayPermitPublisher(prepared["session"]))


def _key(prepared, private_key_file):
    session, key, digest = decode_key(private_key_file)
    metadata, = prepared["private_files"].values()
    if session != prepared["session"] or digest != metadata["sha256"]:
        raise ValueError(_SCOPE_ERROR)
    return key


def req08_case_sender(prepared, scopes, private_key_file, dispatch):
    """Sign the selected normal inputs before handing them to the approved transport."""
    key = _key(prepared, private_key_file)
    if not callable(dispatch):
        raise ValueError(_SCOPE_ERROR)
    challenge_cases = {name.removesuffix("-before") + "-challenge" for name in scopes if name.endswith("-before")}

    def send(spec):
        if (type(spec) is not SglangReuseAPrivateFieldRequest or spec.method != "POST" or spec.path != _ROUTE
                or spec.case_id not in scopes and spec.case_id not in challenge_cases):
            raise ValueError(_SCOPE_ERROR)
        body = canonical_json(spec.body)
        if sha256_hex(body) != spec.body_sha256:
            raise ValueError(_SCOPE_ERROR)
        headers = {}
        if spec.case_id in scopes:
            headers[HEADER] = signed_gateway_case_header(spec, encoded_body=body, scope=scopes[spec.case_id], key=key)
        return dispatch(spec, body, headers)

    return send


def collect_req08_native(store, plan_ref, side, target, prepared, normal_cases, *, duration=120, runner=None):
    """Seal the installed input recorder once and read each exact normal-case witness."""
    env, scopes = bound_req08_observation(store, plan_ref, side, prepared)
    if (type(target) is not dict or target.get("schema") != "guard-kubernetes-request-binding-target/1"
            or target.get("lab") is not True or target.get("environment_ref") != _ref(env) or type(normal_cases) is not tuple or not normal_cases
            or any(type(name) is not str or name not in scopes for name in normal_cases)
            or len(normal_cases) != len(set(normal_cases)) or type(duration) is not int or not 1 <= duration <= 120):
        raise ValueError(_SCOPE_ERROR)
    transport = KubernetesHTTP(target, env, duration=duration, runner=runner)
    digest = sha256_hex(canonical_json(transport.binding))
    if any(scope["target_sha256"] != transport.target_sha256 or scope["binding_sha256"] != digest
           for scope in scopes.values()):
        raise ValueError(_SCOPE_ERROR)
    reader = _PodReaders(transport, {"expected": {"binding_sha256": digest}})
    provider = get_provider("sglang")
    packet = _read(reader, provider.evidence_contract("sglang_owned_input_capture", prepared), 12 * 1024**2)
    witnesses = {}
    for name in normal_cases:
        recipe = provider.evidence_contract("sglang_owned_input_membership_capture", prepared, case_id=name)
        raw = _read(reader, recipe, 16384)
        try:
            recipe["project"](raw)
        except ValueError:
            continue
        witnesses[name] = raw
    return SglangReuseACohortNativeOriginal(packet, witnesses)


def _read(reader, recipe, limit):
    source = recipe["reader_source"].encode("utf-8")
    digest = sha256_hex(source)
    if digest != recipe["reader_source_sha256"]:
        raise ValueError("SGLANG_REQ08_FIELD_READER_CHANGED")
    result = reader._read_exact(source, b"", 30000, limit)
    binding = reader.recipe["expected"]["binding_sha256"]
    raw = result["stdout"]
    if (result["exit_code"] != 0 or result["stdout_complete"] is not True
            or result["cleanup_complete"] is not True or result["source_sha256"] != digest
            or result["stdin_sha256"] != sha256_hex(b"") or result["binding_before_sha256"] != binding
            or result["binding_after_sha256"] != binding or type(raw) is not bytes or not 0 < len(raw) <= limit):
        raise KubernetesBindingError()
    return raw
