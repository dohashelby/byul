from hashlib import sha256

import pytest

from byul_platform.sources.checklist_pod import assess


def sample():
    spec = dict(privileged=False, host_namespace=False, escalation=False, drop_all=True, add_all=False,
                identity="non_root", mounts=[], added=[], devices=[])
    target = {"instance_id": "p1"}
    row = dict(source="target_pods", state="ok", data_origin="kubernetes_api", last_success_at="2026-12-01T00:00:00Z",
               last_value=dict(instance=target, state="ok", pod_security=spec))
    policy = dict(require_non_root=True, allowed_mounts=[], allowed_capabilities=[], allowed_devices=[],
                  allowed_exec_writable_paths=[])
    return dict(state="current", collectors=dict(collectors=[row]), target=dict(instance=dict(current=target)),
                pod_policy=policy), spec, row


@pytest.mark.parametrize("change,expected", [
    ({}, "monitoring"), (dict(privileged=True), "issue"), (dict(host_namespace=True), "issue"),
    (dict(identity="root"), "issue"), (dict(add_all=True), "issue"), (dict(identity="unknown"), "unknown"),
    (dict(drop_all=False), "unknown"), (dict(escalation=True), "unknown"), (dict(mounts=[None]), "unknown"),
    (dict(privileged=1), "unknown"),
])
def test_security(change, expected):
    snap, spec, row = sample()
    spec.update(change)
    assert assess(snap)[0] == expected


def test_policy_and_scope():
    snap, spec, row = sample()
    row["last_value"]["instance"] = {"instance_id": "other"}
    assert assess(snap)[0] == "unknown"
    snap, spec, row = sample()
    snap["pod_policy"] = None
    assert assess(snap)[0] == "unknown"
    spec["privileged"] = True
    assert assess(snap)[0] == "issue"
    row["state"] = "stale"
    assert assess(snap)[0] == "unknown"


@pytest.mark.parametrize("key,value,allow", [
    ("added", "NET_ADMIN", "allowed_capabilities"),
    ("mounts", "/model:ro", "allowed_mounts"),
    ("devices", "/dev/vol", "allowed_devices"),
])
def test_compare(key, value, allow):
    snap, spec, row = sample()
    spec[key] = [sha256(value.encode()).hexdigest()]
    assert assess(snap)[0] == "issue"
    snap["pod_policy"][allow] = [value]
    assert assess(snap)[0] == "monitoring"
