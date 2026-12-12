"""Verify the selected strict Gateway launch with approved local role controls."""

from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
import os
import socket
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

import pytest

from guard_sglang import req03_gateway_launch
from guard_sglang.native_c.gateway_auth_launch import prepare_launch
from test_native_c_gateway_auth_launch import inputs
from test_native_c_gateway_auth_monitor import KEY, VIEW, setup
from test_req08_transport import server


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_prepared_launcher_embeds_original_assets_and_argv(tmp_path, version):
    parameters, _, _, _ = inputs(tmp_path, version)
    assets, receipt = prepare_launch(**parameters)
    built, entry = req03_gateway_launch.prepare_runtime_launch(
        assets, receipt, ["mvp", "--backend", "sglang", "--policy-bundle", "/EXAMPLE/approved"],
    )
    assert entry["version"] == version and not entry["actual_deployment_verified"]
    assert {name: built[name] for name in assets} == assets
    assert entry["command"][-1] == "/guard-lifecycle/launch-req03-gateway.py"
    compile(built["launch-req03-gateway.py"], "selected-req03-gateway", "exec")
    with pytest.raises(ValueError, match="BUNDLE_UNVERIFIED"):
        req03_gateway_launch.prepare_runtime_launch(
            {**assets, "gateway-auth-launch.json": b"{}"}, receipt, ["mvp"],
        )


@pytest.mark.skipif(os.name != "posix", reason="Runtime private journal requires Linux")
@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_original_gateway_listener_keeps_approved_read_roles(tmp_path, version):
    from serving_runtime.config.config import MVPConfig
    from serving_runtime.gateway.app import GatewayApp, load_policy
    from serving_runtime.gateway.backend import BackendConfig

    state, monitor, events, scope = setup(tmp_path, version)
    runtime = Path(__file__).resolve().parents[3] / "runtime"
    policy = load_policy(runtime / "examples/mvp/policy-v1.2-default-sampling.json")
    calls = []

    @contextmanager
    def begin():
        assert monitor.start()["state"] == "INSTALLED"
        calls.append("observer")
        try:
            yield SimpleNamespace(prepared={"scope": scope})
        finally:
            calls.append("sealed")
            monitor.stop()

    with server(status=200, loss=None) as (backend, _):
        with socket.socket() as bound:
            bound.bind(("127.0.0.1", 0))
            port = bound.getsockname()[1]
        cfg = MVPConfig(backend="sglang", host="127.0.0.1", gateway_port=port, data_dir=str(tmp_path),
                        backend_config_path=str(tmp_path / "example-backend"), auth_config_path=state.path,
                        policy_path=policy.path)
        backend_cfg = replace(BackendConfig.mock((backend.hostname, backend.port)), kind="sglang")
        app = GatewayApp(cfg, policy, backend_config=backend_cfg)

        def construct(config, policy_state):
            assert (config, policy_state) == (cfg, policy) and calls == ["observer"]
            return app

        def request(key):
            req = Request(f"http://127.0.0.1:{port}/api/status",
                          headers={"Authorization": "Bearer " + key, "X-Request-ID": uuid4().hex})
            try:
                with urlopen(req, timeout=5) as response:
                    return response.status
            except HTTPError as error:
                error.close()
                return error.code

        def verify():
            assert request(VIEW) == 200 and request(KEY) == 403
            calls.append("roles")

        req03_gateway_launch.run_selected_gateway(
            cfg, policy, begin=begin, expected_auth_sha256=state.sha256,
            stopped=SimpleNamespace(wait=verify), gateway_type=construct,
        )
    assert calls == ["observer", "roles", "sealed"]
    assert app._server is None
    decisions = [row for name, row in events if name == "GATEWAY_AUTH_DECISION" and row["phase"] == "RETURN"]
    assert any(row["approved_subject"] == "admin" for row in decisions)
    assert any(row["approved_subject"] == "general" and row["gate_status"] == 403 for row in decisions)
