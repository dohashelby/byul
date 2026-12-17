"""Real local synthetic-file reads; kernel events and engine class are test fixtures."""
import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from lab_wheel_fixture import lab_audit_fixture
from serving_runtime.audit_plugin.plugin import AuditSpanWriter, HookSpec, WriterOptions, install_audit_hooks, request_context
from serving_runtime.audit_plugin.sys_audit import SysAuditCollector, install_sys_audit_hook, uninstall_sys_audit_hook
from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence
from test_file_request_audit import observation

pytestmark = pytest.mark.usefixtures("lab_audit_fixture")


@pytest.fixture
def case(tmp_path, monkeypatch):
    from byul_runtime_lab import customer_file
    from importlib.resources import files
    target = tmp_path / "customer-demo.json"
    target.write_bytes(files("byul_runtime_lab").joinpath("fixtures/customer-demo.json").read_bytes())
    target.chmod(0o444)
    monkeypatch.setattr(customer_file, "FILE_PATH", target)
    log = tmp_path / "engine-audit.jsonl"
    with AuditSpanWriter(log, options=WriterOptions(async_write=False, runtime_fail_closed=True)) as writer:
        collector = SysAuditCollector(writer, pod_uid="pod-uid-a")
        install_sys_audit_hook(collector)
        try:
            yield customer_file, target, log, writer
        finally:
            uninstall_sys_audit_hook()


def marked(module):
    return [{"role": "user", "content": module.MARKER}]


def test_actual_single_read_and_request_bound_file_attribution(case, monkeypatch):
    module, target, log, writer = case
    from byul_runtime_lab.injection import maybe_run_lab_17_3_injection
    calls = []
    original = os.read

    def read(fd, count):
        calls.append(count)
        return original(fd, count)

    monkeypatch.setattr(os, "read", read)
    with request_context("chatcmpl-"+"a"*32):
        result = maybe_run_lab_17_3_injection(marked(module), environ={"BYUL_AUDIT_LAB_INJECT": "1"})
    assert result["read_completed"] is True and calls == [target.stat().st_size]
    raw = log.read_text()
    assert "LAB-CUSTOMER-001" not in raw and str(target) not in raw
    rows = [json.loads(line) for line in raw.splitlines()]
    rec, = [r for r in rows if r.get("audit_event") == "byul.file.read"]
    assert rec["scope"] == "request" and rec["gateway_request_id"] == "a"*32
    # This envelope is synthetic. The file syscall above really ran.
    event, at = observation(target, rec, "TG-SECRET-01", "read")
    event["data_origin"] = "synthetic"
    candidates = [{"request_id": m*32, "upstream_request_id": "chatcmpl-"+m*32} for m in ("a","b")]
    match = build_plugin_attribution_evidence(event, candidates, rows, at, at)
    assert match["plugin_match"]["request_id"] == "a"*32
    for change in ({"container_pid": 999999}, {"path": str(target)+".other"}, {"action_mode": "enforce"}):
        assert build_plugin_attribution_evidence({**event, **change}, candidates, rows, at, at)["plugin_match"] is None
    second = deepcopy(rec)
    second.update(request_id="chatcmpl-"+"b"*32, gateway_request_id="b"*32)
    assert build_plugin_attribution_evidence(event, candidates, [rec,second], at, at)["plugin_match"] is None
    assert build_plugin_attribution_evidence(event, candidates, rows, at, at,
                                            coverage={"truncated":True})["plugin_match"] is None


def test_gate_context_and_no_request_selected_path(case, monkeypatch):
    module, target, _, _ = case
    assert module.maybe_read_customer_file(marked(module), environ={}) is None
    assert module.maybe_read_customer_file("normal", environ={"BYUL_AUDIT_LAB_INJECT":"1"}) is None
    with pytest.raises(RuntimeError):
        module.maybe_read_customer_file(marked(module), environ={"BYUL_AUDIT_LAB_INJECT":"1"})
    payload={"messages":marked(module),"path":"/etc/passwd","filename":"/etc/passwd"}
    with request_context("chatcmpl-"+"a"*32):
        assert module.maybe_read_customer_file(payload, environ={"BYUL_AUDIT_LAB_INJECT":"1"})["read_completed"]
        with pytest.raises(ValueError):
            module.maybe_read_customer_file([{"role":"user","content":module.MARKER+"[BYUL_LAB_INJECT_17_3]"}],
                                           environ={"BYUL_AUDIT_LAB_INJECT":"1"})


@pytest.mark.parametrize("damage",["missing","symlink","directory","parent_symlink","empty","oversize","permissions","hash","short"])
def test_unsafe_or_incomplete_read_never_claims_success(case, damage, monkeypatch):
    module, target, log, _ = case
    if damage=="missing": target.unlink()
    if damage=="symlink":
        target.rename(target.with_suffix(".original"))
        target.symlink_to(target.with_suffix(".original"))
    if damage=="directory":
        target.unlink();target.mkdir()
    if damage=="parent_symlink":
        link = target.parent / "linked-directory"
        link.symlink_to(target.parent, target_is_directory=True)
        monkeypatch.setattr(module, "FILE_PATH", link / target.name)
    if damage=="empty": target.chmod(0o644);target.write_bytes(b"")
    if damage=="oversize": target.chmod(0o644);target.write_bytes(b"x"*8193)
    if damage=="permissions": target.chmod(0o666)
    if damage=="hash": target.chmod(0o644);target.write_text("unapproved synthetic fixture")
    if damage=="short": monkeypatch.setattr(os,"read",lambda fd,count:b"")
    with request_context("chatcmpl-"+"a"*32), pytest.raises((OSError,ValueError)):
        module.maybe_read_customer_file(marked(module), environ={"BYUL_AUDIT_LAB_INJECT":"1"})
    assert not any(json.loads(row).get("audit_event")=="byul.file.read" for row in log.read_text().splitlines())


def test_audit_failure_is_fail_closed(case, monkeypatch):
    module, _, _, writer = case
    monkeypatch.setattr(writer,"sync",lambda: (_ for _ in ()).throw(OSError("synthetic sync failure")))
    with request_context("chatcmpl-"+"a"*32), pytest.raises(OSError):
        module.maybe_read_customer_file(marked(module), environ={"BYUL_AUDIT_LAB_INJECT":"1"})


@pytest.mark.parametrize("asynchronous,strict",[(True,True),(False,False)])
def test_requires_synchronous_strict_audit(case, monkeypatch, asynchronous, strict):
    module, _, _, writer = case
    monkeypatch.setattr(writer,"async_write",asynchronous)
    monkeypatch.setattr(writer,"runtime_fail_closed",strict)
    with request_context("chatcmpl-"+"a"*32), pytest.raises(RuntimeError):
        module.maybe_read_customer_file(marked(module), environ={"BYUL_AUDIT_LAB_INJECT":"1"})


def test_vllm_render_hook_performs_real_read_with_same_request(case, monkeypatch):
    module, _, log, writer = case
    class Renderer:
        async def render_chat_request(self, request):
            return "normal engine result"
    install_audit_hooks([HookSpec(Renderer,"render_chat_request","chat_template_render")],writer)
    monkeypatch.setenv("BYUL_AUDIT_LAB_INJECT","1")
    with request_context("chatcmpl-"+"a"*32):
        assert asyncio.run(Renderer().render_chat_request(SimpleNamespace(messages=marked(module))))=="normal engine result"
    records=[json.loads(line) for line in log.read_text().splitlines()]
    rec,=[row for row in records if row.get("audit_event")=="byul.file.read"]
    assert rec["request_id"]=="chatcmpl-"+"a"*32


def test_install_inputs_are_additive_and_exact():
    from byul_runtime_lab.customer_install import render
    root=Path(__file__).resolve().parents[1]
    document=json.loads((root/"examples/enforcement/intent-v1.1.example.json").read_text())
    original=deepcopy(document)
    inputs=render(document)
    assert document==original
    policy=inputs["customer-demo.policy.json"]
    assert policy["metadata"]["name"]=="runtime-tg-secret-01-lab-customer-09"
    assert policy["spec"]["options"]==[{"name":"policy-mode","value":"monitor"}]
    probe,=policy["spec"]["kprobes"]
    from serving_runtime.enforcement.attribution import KERNEL_DATA
    assert probe["data"] == KERNEL_DATA
    assert probe["data"] is not KERNEL_DATA
    assert policy["metadata"]["annotations"]["serving-runtime.local/kernel-identity"] == "v2"
    assert probe["call"]=="security_file_permission"
    selector,=probe["selectors"]
    assert selector["matchActions"]==[{"action":"Post"}]
    assert selector["matchArgs"][0]=={"index":0,"operator":"Equal","values":["/run/byul-lab/customer-demo.json"]}
    assert selector["matchArgs"][1]["values"]==["4"]
    container,=inputs["customer-demo.engine.patch.json"]["spec"]["template"]["spec"]["containers"]
    assert container["volumeMounts"][0]["subPath"]=="customer-demo.json"
    assert container["volumeMounts"][0]["mountPath"]=="/run/byul-lab/customer-demo.json"
    assert container["volumeMounts"][0]["readOnly"] is True
    with pytest.raises(ValueError):render({**document,"namespace":"production"})


def test_success_is_synced_once_and_sync_failure_latches_unhealthy(case, monkeypatch):
    module, target, log, writer = case
    original = os.fsync
    calls = []
    def sync(fd):
        calls.append(fd)
        original(fd)
    monkeypatch.setattr(os, "fsync", sync)
    with request_context("chatcmpl-"+"a"*32):
        assert module.maybe_read_customer_file(marked(module), environ={"BYUL_AUDIT_LAB_INJECT":"1"})["read_completed"]
    assert len(calls) == 1
    def failed(fd):
        raise OSError("synthetic durable sync failure")
    monkeypatch.setattr(os, "fsync", failed)
    with request_context("chatcmpl-"+"a"*32), pytest.raises(OSError):
        module.maybe_read_customer_file(marked(module), environ={"BYUL_AUDIT_LAB_INJECT":"1"})
    with pytest.raises(OSError):
        writer.ensure_healthy()
    monkeypatch.setattr(os, "fsync", original)


def test_lab_subscription_is_required_when_policy_is_deployed(monkeypatch):
    from byul_runtime_lab.customer_install import render
    from test_customer_collector_install import installer

    root = Path(__file__).resolve().parents[1]
    intent = json.loads((root / "examples/enforcement/intent-v1.1.example.json").read_text())
    policy = render(intent)["customer-demo.policy.json"]
    config = dict(namespace=intent["namespace"], context="test", kubeconfig="local",
                  engine_selector="byul-lab-customer-09=true", policies=[])
    response = SimpleNamespace(returncode=0, stdout=json.dumps({"items": [policy]}))
    monkeypatch.setattr(installer.subprocess, "run", lambda *args, **kwargs: response)
    with pytest.raises(ValueError, match="missing required policy subscriptions"):
        installer.verify_policies(config)
    config["policies"].append(policy["metadata"]["name"])
    installer.verify_policies(config)


def test_lab_switch_subscription_native_parser_and_restore(case, monkeypatch):
    """Local file audit, fixture API inventory and synthetic kernel event. No cluster."""
    from byul_runtime_lab.customer_install import render
    from serving_runtime.enforcement.events import parse_tetragon
    from serving_runtime.enforcement.attribution import KERNEL_DATA
    from test_customer_collector_install import CUSTOMER, installer
    from test_tetragon_attribution import sample

    module, target, log, _ = case
    root = Path(__file__).resolve().parents[1]
    document = json.loads((root / "examples/enforcement/intent-v1.1.example.json").read_text())
    policy = render(document)["customer-demo.policy.json"]
    name = policy["metadata"]["name"]
    baseline = json.loads((CUSTOMER / "collector.example.json").read_text())
    baseline["namespace"] = document["namespace"]
    inventory = [{"metadata": {"name": p}} for p in baseline["policies"]]
    monkeypatch.setattr(installer.subprocess, "run", lambda *a, **kw: SimpleNamespace(
        returncode=0, stdout=json.dumps({"items": inventory})))
    installer.verify_policies(baseline)
    before = installer.render(baseline)
    inventory.append(policy)
    with pytest.raises(ValueError, match="missing required policy subscriptions"):
        installer.verify_policies(baseline)
    lab = deepcopy(baseline)
    lab["policies"].append(name)
    installer.verify_policies(lab)
    units = installer.render(lab)
    assert "--policy " + name in units["byul-customer-stream.service"]
    assert "--require-policy " + name in units["byul-customer-tetragon-status.service"]

    with request_context("chatcmpl-" + "a"*32):
        assert module.maybe_read_customer_file(marked(module), environ={"BYUL_AUDIT_LAB_INJECT": "1"})["read_completed"]
    records = [json.loads(line) for line in log.read_text().splitlines()]
    rec, = [r for r in records if r.get("audit_event") == "byul.file.read"]
    envelope, at = observation(target, rec, "TG-SECRET-01", "read")
    raw, index = sample()
    probe, = policy["spec"]["kprobes"]
    raw["time"] = index["generated_at"] = at.isoformat()
    event = raw["process_kprobe"]
    event["args"][0]["file_arg"]["path"] = str(target)
    event["policy_name"] = name
    labels = policy["spec"]["podSelector"]["matchLabels"]
    index["records"][0].update(ns_pid=os.getpid(), pod_uid="pod-uid-a", labels=labels,
                               namespace=document["namespace"])
    index["policies"][0].update(name=name, namespace=document["namespace"], selector=labels,
                                kernel_identity=probe.get("data") == KERNEL_DATA)
    candidates = [{"request_id": m*32, "upstream_request_id": "chatcmpl-"+m*32} for m in ("a","b")]

    def check():
        parsed = parse_tetragon(raw, data_origin="synthetic", identity_index=index)
        parsed["event_key"] = envelope["event_key"]
        match = build_plugin_attribution_evidence(parsed, candidates, records, at, at)["plugin_match"]
        return parsed["identity"], match

    identity, match = check()
    assert identity["state"] == "confirmed" and match["request_id"] == "a"*32
    event["process"]["binary"] = "/usr/local/bin/unverified-launcher"
    identity, match = check()
    assert identity["reason"] == "native_binary_conflict" and match is None
    event["process"].pop("binary")
    event.pop("data")
    identity, match = check()
    assert identity["reason"] == "no_identity_match" and match is None
    inventory.pop()
    with pytest.raises(ValueError, match="absent"):
        installer.verify_policies(lab)
    installer.verify_policies(baseline)
    assert installer.render(baseline) == before
    assert module.maybe_read_customer_file(marked(module), environ={}) is None
