"""Configuration samples exercise status decisions only, without cluster access."""

import pytest

from byul_platform.sources.checklist_network import network

NOW = "2026-12-17T11:00:15+00:00"
AT = "2026-12-17T11:00:10+00:00"
START = "2026-12-17T10:59:30+00:00"


def sample():
    kube = dict(context="private-context", namespace="private-engine")
    policies = [
        dict(name="runtime-engine-" + direction, conditions=[], status_present=True,
             node_status=dict(total=2, enforcing=2, errors=0))
        for direction in ("ingress", "egress")
    ]
    entries = [dict(source="cilium_policy", data_origin="kubernetes_api",
                    last_value=dict(**kube, policies=policies, object_count=2, configured=True))]
    for kind in ("hubble", "tetragon"):
        writer = dict(state="running", configured=True, updated_at=AT, processes=[dict(running=True)])
        entries.append(dict(source="observation_feed_" + kind, data_origin="real",
                            last_value=dict(kind=kind, writer=writer)))
    for row in entries:
        row.update(state="ok", last_success_at=AT, stale_after_s=15)
    node = "private-node"
    monitor = dict(state="healthy", context=kube["context"], verified_at=AT, event_verified_at={node: AT},
                   policies_verified=True, events_verified=True, identities_verified=True, writer_verified=True)
    rule = dict(node=node, name="runtime-tg-secret-01", namespace=kube["namespace"], state="enabled",
                mode="monitor", spec_sha256="a"*64)
    return dict(state="current", since=START, checked_at=NOW, policy={"external_enforcement": "monitor"},
                target=dict(instance=dict(current=dict(node=node)), registration=dict(state="ok", kubernetes=kube)),
                collectors=dict(collectors=entries),
                status=dict(collectors={r["source"]: "ok" for r in entries}, policy={"external_enforcement": "monitor"}),
                tetragon=dict(state="ok", fresh=True, context=kube["context"], generated_at=AT, monitoring=monitor,
                              agents=[dict(node=node, query_state="ok")], policies=[rule]))


@pytest.mark.parametrize("check", ["REQ-01", "PLT-07", "PLT-04"])
def test_current_policy_is_monitoring_only(check):
    snapshot = sample()
    result = network(check, snapshot)
    assert result["state"] == "monitoring" and result["observed_at"] == AT
    assert "private-" not in str(result)
    snapshot["since"] = NOW
    assert network(check, snapshot)["state"] == "mismatch"


@pytest.mark.parametrize("check,index", [("REQ-01", 1), ("PLT-07", 1), ("PLT-04", 2)])
@pytest.mark.parametrize("problem", ["gap", "error", "partial", "stopped", "synthetic", "expired", "future", "missing"])
def test_sensor_errors_cannot_be_reused_as_current(check, index, problem):
    snapshot = sample()
    row = snapshot["collectors"]["collectors"][index]
    writer = row["last_value"]["writer"]
    if problem == "gap":
        writer["open_gap"] = {"private-info": 1}
    elif problem == "stopped":
        writer["processes"][0]["running"] = False
    elif problem == "expired":
        writer["updated_at"] = START
    elif problem == "future":
        row["last_success_at"] = "2026-12-18T00:00:00Z"
    elif problem == "missing":
        row.clear()
    elif problem == "synthetic":
        row["data_origin"] = "synthetic"
    else:
        row.update(state=problem, last_error="private-detail")
    result = network(check, snapshot)
    assert result["state"] not in ("monitoring", "enforced") and "private-" not in str(result)


def test_direction_and_policy_scope_are_not_interchangeable():
    snapshot = sample()
    entry = snapshot["collectors"]["collectors"][0]
    value = entry["last_value"]
    value["policies"][0]["name"] = "other"
    assert network("REQ-01", snapshot)["state"] == "disabled"
    assert network("PLT-07", snapshot)["state"] == "monitoring"
    value["namespace"] = "other"
    assert network("PLT-07", snapshot)["state"] == "mismatch"
    entry["state"] = "stale"
    assert network("PLT-07", snapshot)["state"] == "expired"


@pytest.mark.parametrize("bad", [dict(enforcing=1), dict(errors=1), dict(total=True), dict(enforcing=0, total=0)])
def test_policy_presence_alone_does_not_confirm_application(bad):
    snapshot = sample()
    entry = snapshot["collectors"]["collectors"][0]["last_value"]["policies"][0]
    entry["node_status"].update(bad)
    assert network("REQ-01", snapshot)["state"] in ("issue", "unknown")


@pytest.mark.parametrize("section,patch", [
    ("policies", dict(mode="enforce")), ("policies", dict(load_error="private-runtime-error")),
    ("policies", dict(namespace="wrong")), ("policies", dict(node="other")), ("policies", dict(state="disabled")),
    ("agents", dict(query_state="unavailable")), ("agents", dict(node="other")),
    ("monitoring", dict(events_verified=False)), ("monitoring", dict(state="recovering")),
    ("monitoring", dict(open_gap={"opened_at": AT})), ("monitoring", dict(event_verified_at={})),
    ("policy", dict(external_enforcement="unknown")),
])
def test_secret_observation_needs_same_generation_and_active_monitor(section, patch):
    snapshot = sample()
    target = snapshot["policy"] if section == "policy" else snapshot["tetragon"][section]
    (target[0] if isinstance(target, list) else target).update(patch)
    result = network("PLT-04", snapshot)
    assert result["state"] not in ("monitoring", "enforced") and "private-" not in str(result)


def test_configured_sensor_file_missing_is_not_disabled():
    snapshot = sample()
    snapshot["tetragon"] = {"state": "not_configured"}
    assert network("PLT-04", snapshot)["state"] == "disabled"
    snapshot["tetragon"] = {"state": "error", "error": "tetragon_state_missing"}
    result = network("PLT-04", snapshot)
    assert result["state"] == "issue" and "파일" in result["detail"]
