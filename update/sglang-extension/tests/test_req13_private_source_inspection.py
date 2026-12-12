"""The selected REQ-13 source preflight keeps a safe failure receipt."""

from base64 import b64encode
from importlib import import_module
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP


@pytest.fixture
def target_tool(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "tools"))
    return import_module("req13_private_target")


def _capture(*, stdout=b"", stderr=b"", returncode=0, timed_out=False, truncated=False):
    return {
        "stdout_bytes": stdout, "stderr_bytes": stderr, "returncode": returncode,
        "capture": {"complete": not timed_out and not truncated, "timed_out": timed_out, "truncated": truncated},
    }


@pytest.mark.parametrize("version", ["0.5.23", "0.5.22"])
@pytest.mark.parametrize(("fault", "reason"), [
    (None, "REQ13_INSTALLED_SOURCE_VERIFIED"),
    ("binding", "REQ13_INSTALLED_SOURCE_ENGINE_BINDING_UNVERIFIED"),
    ("timeout", "REQ13_INSTALLED_SOURCE_EXEC_TIMEOUT"),
    ("denied", "REQ13_INSTALLED_SOURCE_EXEC_FORBIDDEN"),
    ("source", "REQ13_INSTALLED_PROTOCOL_SIZE_CHANGED"),
    ("mount", "REQ13_INSTALLED_ACTOR_MOUNT_PERMISSION_DENIED"),
    ("malformed", "REQ13_INSTALLED_SOURCE_EXEC_REPLY_UNVERIFIED"),
])
def test_source_inspection_preserves_failure_stage(target_tool, monkeypatch, version, fault, reason):
    env = SimpleNamespace(engine=SimpleNamespace(version=version))
    target = {"kubernetes": {"engine": {"namespace": "trial", "pod": "selected-engine", "container": "engine"}}}
    preparation = {"site": {"assets": {target_tool.SCRIPT: "launch-sha"}}, "startup_request": {"test": "pin"},
                   "launch_config_sha256": "config-sha"}
    raw, startup, actor = b"# approved protocol\n", b"stub startup original", {"pid": 7}
    diagnostic = []
    actual_exec_args = []

    # Exercise the actual common _call failure projection with controlled pipe results.
    class FakeTransport:
        _call = KubernetesHTTP._call

        def __init__(self, selected, _env, *, duration, profile, runner):
            self.binding = {**selected["kubernetes"], "context": "trial"}
            self.target_sha256 = sha256_hex(canonical_json(selected))
            self.binary, self.profile, self.runner = "kubectl", profile, runner
            self.deadline, self.clock = duration, lambda: 0

        def _verify(self):
            if fault == "binding":
                raise KubernetesBindingError()

    def runner(argv, **kwargs):
        actual_exec_args.append(argv)
        if target_tool._BOOT in argv:
            assert "-i" in argv and "input_bytes" in kwargs
            return _capture(stdout=canonical_json({
                "schema": "guard-sglang-req13-selected-mailbox/1", "context": actor,
                "raw": b64encode(startup).decode(), "sha256": sha256_hex(startup),
            }))
        assert target_tool._INSPECT_SOURCE in argv and "-i" not in argv and "input_bytes" not in kwargs
        assert argv[-3:] == ["7", sha256_hex(raw), str(len(raw))]
        if fault == "timeout":
            return _capture(returncode=-9, timed_out=True)
        if fault == "denied":
            return _capture(returncode=1, stderr=b"Error from server (Forbidden): scoped fixture-sensitive")
        if fault == "source":
            return _capture(returncode=1, stderr=b"fixture-sensitive\nValueError: REQ13_INSTALLED_PROTOCOL_SIZE_CHANGED\n")
        if fault == "mount":
            return _capture(returncode=1, stderr=b"ValueError: REQ13_INSTALLED_ACTOR_MOUNT_PERMISSION_DENIED\n")
        if fault == "malformed":
            return _capture(stdout=b"fixture-sensitive")
        return _capture(stdout=canonical_json({
            "site_packages_root": "/test/site-packages", "mount_namespace": 10,
            "protocol_base64": b64encode(raw).decode(),
        }))

    monkeypatch.setattr(target_tool, "KubernetesHTTP", FakeTransport)
    monkeypatch.setattr(target_tool, "review_startup_original", lambda value, *, request: {"context": actor})
    monkeypatch.setattr(target_tool, "release", lambda release_version: {
        "sources": {target_tool.SOURCE_FILES[0]: {"sha256": sha256_hex(raw), "size": len(raw)}},
    })
    options = {"preserve_diagnostic": diagnostic.append, "runner": runner}
    if fault is None:
        verified = target_tool.inspect_installed_source(env, target, preparation, **options)
        assert verified["raw"] == raw and verified["reader_context"] == actor
    else:
        with pytest.raises(KubernetesBindingError):
            target_tool.inspect_installed_source(env, target, preparation, **options)
    encoded, = diagnostic
    receipt = json.loads(encoded)
    assert receipt["reason"] == reason
    assert receipt["version"] == version and receipt["target_sha256"] == sha256_hex(canonical_json(target))
    assert b"fixture-sensitive" not in encoded and b"approved protocol" not in encoded
    assert len(actual_exec_args) == (0 if fault == "binding" else 2)


def test_private_gateway_stays_uncreated_when_engine_source_preflight_fails(target_tool, monkeypatch):
    owner_tool = import_module("req13_private_owner")
    trial = owner_tool.PrivateTrial.__new__(owner_tool.PrivateTrial)
    trial.active = ({}, {}, None)
    trial.store = None
    observed = []
    monkeypatch.setattr(owner_tool, "prepared_scope", lambda *args, **kwargs: (None, None, object()))
    monkeypatch.setattr(trial, "preserve", lambda **record: observed.append(record["kind"]), raising=False)
    monkeypatch.setattr(trial, "start_feed", lambda **kwargs: pytest.fail("worker feed started early"), raising=False)

    def preflight(*args, preserve_diagnostic, **kwargs):
        preserve_diagnostic(b"{}")
        raise KubernetesBindingError()

    monkeypatch.setattr(owner_tool, "inspect_installed_source", preflight)
    with pytest.raises(KubernetesBindingError):
        trial._prepare_private_target(
            side=SimpleNamespace(value="candidate"), plan_ref=None, attempt_id="ATTEMPT-fixture",
            target={"kubernetes": {"run_id": "fixture"}}, preparation={}, runner=None,
        )
    assert observed == ["req13-source-inspection"]


def test_source_receipt_cannot_be_reused_for_replaced_engine(target_tool, tmp_path):
    old = {"kubernetes": {"engine": {"pod_uid": "old"}}}
    new = {"kubernetes": {"engine": {"pod_uid": "new"}}}
    with pytest.raises(ValueError, match="REQ13_PRIVATE_INSTALLED_SOURCE_TARGET_CHANGED"):
        target_tool.build_target(None, new, {}, {}, workdir=tmp_path, preserve_source=None,
                                 source={"target_sha256": sha256_hex(canonical_json(old))})
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("use_monitor", [False, True])
def test_selected_target_binds_one_gateway_observer(target_tool, tmp_path, monkeypatch, use_monitor):
    target = {"kubernetes": {"engine": {"pod_uid": "actual"}}}
    route = {"gateway": {"pod_uid": "selected"}}
    source = {"target_sha256": sha256_hex(canonical_json(target)), "raw": b"source",
              "site_packages_root": "/tmp/packages", "reader_context": {}, "mount_namespace": 5}
    monkeypatch.setattr(target_tool, "routes_for", lambda *args: route)
    validated = []
    monkeypatch.setattr(target_tool, "KubernetesRoutesHTTP", lambda document, *args, **kwargs:
                        SimpleNamespace(_verify=lambda: validated.append(document)))

    def monitor(selection, descriptor):
        return selection, descriptor

    opener = monitor if use_monitor else None
    owned = target_tool.build_target(None, target, {}, {}, workdir=tmp_path, source=source,
                                     preserve_source=None, open_gateway=opener)
    assert validated == [route]
    assert owned.open_gateway is opener
    assert owned.observe_gateway_header is not use_monitor
