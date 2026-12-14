"""Run the owned, single-principal response fixture with a supplied transport."""

import os
from pathlib import Path
import stat

from guard.models import canonical_json, sha256_hex, utcnow

from .field_preparation import prepared_scope
from .native_c.owned_fixture import OwnedNormalResponseFixture
from .native_c.owned_inputs import prepare_owned_inputs, write_owned_inputs


def _journal_root(path):
    root = Path(path).absolute()
    if not root.is_dir() or any(part.is_symlink() for part in (root, *root.parents)):
        raise ValueError("SGLANG_STORED_TRIAL_JOURNAL_REQUIRED")
    if os.name == "posix":
        info = root.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("SGLANG_STORED_TRIAL_PRIVATE_JOURNAL_REQUIRED")
    return root


def _write_record(path, value):
    payload = canonical_json(value)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    return {"path": str(path), "sha256": sha256_hex(payload)}


def run_owned_normal_trial(store, plan_ref, side, *, journal_root, send, **inputs):
    """Reserve and dispatch one normal CREATE/GET pair. The caller owns the transport."""
    plan, policy, env = prepared_scope(store, plan_ref, side, ("REQ-06",))
    return _run_owned_normal_trial(plan, policy, env, side, journal_root=journal_root, send=send, **inputs)


def _run_owned_normal_trial(plan, policy, env, side, *, journal_root, send, **inputs):
    if not callable(send):
        raise ValueError("SGLANG_STORED_TRIAL_TRANSPORT_REQUIRED")
    prepared = prepare_owned_inputs(env=env, policy=policy, side=side, **inputs)
    scope = prepared["scope"]
    binding = {key: scope[key] for key in ("session", "target_sha256", "owner_principal_sha256")}
    attempt_identity = {key: scope[key] for key in ("environment_sha256", "target_sha256", "session")}
    attempt = _journal_root(journal_root) / sha256_hex(canonical_json(attempt_identity))
    fixture = OwnedNormalResponseFixture(env=env, scope=scope, api_model=prepared["api_model"],
                                         native_observation=True)
    preflight = fixture.preflight_create()
    attempt.mkdir(mode=0o700)
    if os.name == "posix":
        descriptor = os.open(attempt.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    reservation = _write_record(attempt / "reservation.json", {
        "schema": "guard-sglang-stored-normal-reservation/1", "reserved_at": utcnow().isoformat(),
        "source_plan": plan.ref().model_dump(mode="json"), **attempt_identity, "preflight": preflight,
    })
    prepared_refs = write_owned_inputs(prepared, attempt / "inputs")

    def dispatch(request):
        method = request["method"].lower()
        receipt = attempt / f"{method}-dispatch.json"
        _write_record(attempt / f"{method}-planned.json", {
            "request_plan_sha256": sha256_hex(canonical_json(request)),
            "transport_outcome": "UNKNOWN_UNTIL_DISPATCH_RECEIPT",
        })
        try:
            response = fixture.dispatch_once(request, send)
        except BaseException as error:
            try:
                _write_record(receipt, fixture.dispatch_diagnostic())
            except OSError:
                error.add_note("SGLANG_STORED_TRIAL_DISPATCH_RECEIPT_UNAVAILABLE")
            raise
        _write_record(receipt, fixture.dispatch_diagnostic())
        return response

    raw, status = dispatch(fixture.create_request())
    fixture.accept_create(raw, status=status, **binding)
    raw, status = dispatch(fixture.get_request())
    fixture.accept_get(raw, status=status, **binding)
    engine = inputs["target"]["kubernetes"]["engine"]
    originals = fixture.save_product_capture(attempt / "http-originals", owned_pod_generation={
        "pod_uid": engine["pod_uid"], "container_id": engine["container_id"],
        "engine_image_id": engine["image_id"], "node_name": engine["node"],
    })
    return {"schema": "guard-sglang-stored-normal-trial/1", "version": env.engine.version, "side": side,
            "reservation": reservation, "prepared_inputs": prepared_refs, "originals": originals,
            "actual_principal_verified": False, "object_authorization_verified": False,
            "cleanup_verified": False, "whole_scope_complete": False}
