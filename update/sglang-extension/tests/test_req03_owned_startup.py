from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from guard.models import Side
from guard_sglang import req03_owned_startup as startup


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("reachable", [True, False])
def test_campaign_activates_and_releases_same_roles_before_original_probe(monkeypatch, tmp_path, version, reachable):
    calls = []
    target = {"lab": True}
    contexts = {"gateway": {"pid": 7}, "engine": {"pid": 4}}
    case = {"engine_arguments": ["--config", "/test"], "gateway_arguments": ["mvp"],
            "approved_auth_config_sha256": "1" * 64, "subjects": {}, "role_inputs": {},
            "capture_directory": tmp_path / "attempt", "deployment_inputs": "approved"}
    env = SimpleNamespace(engine=SimpleNamespace(version=version))
    environments = [env, env]
    check = object()
    monkeypatch.setattr(startup.Store, "read_only", lambda path: SimpleNamespace(root=path))
    monkeypatch.setattr(startup, "_selection", lambda *_: ("PLAN", None, "POL", check, environments, None))
    monkeypatch.setattr(startup, "KubernetesRoutesHTTP", lambda t, e, runner=None: SimpleNamespace(base="verified-base"))
    monkeypatch.setattr(startup, "_before_ready", lambda _: calls.append("binding"))
    monkeypatch.setattr(startup, "prepare_req03_deployment", lambda *a: ({"rendered": True}, {"approved": True}))
    monkeypatch.setattr(startup, "verify_selected_mounts", lambda *_: calls.append("mounts"))
    monkeypatch.setattr(startup, "capture_req08_engine_sources", lambda *args: calls.append("source"))
    monkeypatch.setattr(startup, "prepare_req03_native_engine",
                        lambda *args, **kw: ({"worker": b"source"}, {"preparation": "C169", "logical_id_sha256": "normal"}))
    monkeypatch.setattr(startup, "prepare_gateway", lambda **kw: ("gateway-assets", "gateway-receipt"))
    monkeypatch.setattr(startup, "prepare_runtime_launch", lambda *args: ({"gateway": b"source"}, None))

    @contextmanager
    def activate(*, side, held_programs, manifests, preparation):
        assert side == "candidate"
        assert manifests == {"rendered": True} and preparation == {"approved": True}
        for role, (ticket, program) in held_programs.items():
            assert ticket["role"] == role
            compile(program, role, "exec")
        calls.append("activate")
        try:
            yield target
        finally:
            calls.append("restore")

    def release(routes, owner, side, role, ticket, assets, entry):
        assert side == "candidate" and ticket["role"] == role and assets and entry.endswith(".py")
        calls.append(role)
        return contexts[role]

    def external(routes, preparation):
        calls.append("external-route")
        if not reachable:
            raise ValueError("EXAMPLE_UNREACHABLE")

    def opened(*args, **kwargs):
        assert kwargs["expected_contexts"] == contexts and kwargs["native_preparation"] == "C169"
        calls.append("original")
        return "original"

    def execute(store_path, plan_ref, *, attempt_id, open_target):
        with open_target(Side.candidate, plan_ref, attempt_id) as result:
            return result

    monkeypatch.setattr(startup, "_release", release)
    monkeypatch.setattr(startup, "verify_selected_external_route", external)
    monkeypatch.setattr(startup, "open_req03_current_target", opened)
    monkeypatch.setattr(startup, "execute_req03_campaign", execute)
    owner = startup.Req03OwnedStartup(activate, lambda **kw: None, lambda **kw: None, lambda **kw: None)
    options = (tmp_path, "plan")
    kwargs = {"attempt_id": "ATTEMPT-EXAMPLE", "side_inputs": {"baseline": case, "candidate": case}, "owner": owner}
    if reachable:
        assert startup.execute_req03_owned_startup(*options, **kwargs) == "original"
    else:
        with pytest.raises(ValueError, match="EXAMPLE_UNREACHABLE"):
            startup.execute_req03_owned_startup(*options, **kwargs)
    assert calls == ["activate", "binding", "mounts", "source", "engine", "gateway", "external-route"] + (
        ["original", "restore"] if reachable else ["restore"])


def test_release_stops_before_publishing_when_staging_bytes_differ(monkeypatch):
    from base64 import b64encode
    from guard.models import canonical_json

    ticket, _ = startup.held_startup("engine", ["--config", "/test"])
    raw = canonical_json({**ticket, "context": {"pid": 11}})
    control = []
    monkeypatch.setattr(startup, "_control", lambda *args: control.append(args) or {"standby": b64encode(raw).decode()})
    owner = startup.Req03OwnedStartup(lambda: None, lambda **kw: {}, lambda **kw: None, lambda **kw: None)
    transport = SimpleNamespace(binding={"engine": {"pid": 11}})
    with pytest.raises(ValueError, match="HELD_STAGE_UNVERIFIED"):
        startup._release(transport, owner, "baseline", "engine", ticket, {"approved": b"a"}, "approved")
    assert len(control) == 1
