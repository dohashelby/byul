"""Every selected check gets an independent scope-failure and current-sample assertion."""
from copy import deepcopy

import pytest

from byul_platform.coverage_models import CheckOperation
from byul_platform.sources.checklist_data import CHECKS
from byul_platform.sources.checklist_operation import operation
from test_checklist_network import sample, NOW, AT, START

EXPECTED = {
    "enforced": "REQ-03 REQ-04 REQ-05 REQ-07 REQ-08 REQ-09 REQ-10 REQ-12 REQ-13 REQ-15 LIF-03 LIF-04 LIF-10 SUP-08 OBS-06 OBS-12",
    "monitoring": "REQ-01 REQ-02 REQ-11 LIF-07 LIF-08 SUP-03 SUP-04 SUP-05 SUP-07 SUP-15 PLT-04 PLT-07 OBS-01 OBS-03 OBS-09 OBS-11",
    "unknown": "LIF-09 LIF-15 SUP-14 PLT-01 OBS-02",
}
STATES = {key: state for state, keys in EXPECTED.items() for key in keys.split()}


def live():
    snapshot = sample()
    roles = {"GET /api/*": ["viewer"], "POST /v1/chat/completions": ["inference"],
             "GET /api/requests/*/evidence": ["exporter"]}
    status = snapshot["status"]
    status["policy"].update(valid=True, loaded=True, gateway_active=True, test_only=False, extra_fields=[],
                            target_id="t", sha256="a"*64, loaded_at=START, approval=dict(state="verified"),
                            allowed_model_count=2, max_context_tokens=8192, max_body_bytes=4096, output_max_tokens=128)
    limits = dict(max_age_days=7, max_bytes=2048)
    status.update(
        target=dict(instance=dict(current=dict(instance_id="i"))),
        auth=dict(state="ok", route_roles=roles, protected_routes=list(roles)),
        concurrency=dict(limit=32), retention_settings=dict(enforce=True, **limits),
        backend=dict(timeouts=dict(request_deadline_s=60, relay_timeout_s=30, stream_idle_timeout_s=15)),
        request_signals=dict(instance_id="i", stale=False, at=AT, policy_sha256="a"*64, target_id="t",
                             cache_applied=True, authenticated=True, ids_recorded=True, response_checked=True),
        cache_isolation=dict(mode="per_principal", ready=True),
        route_audit=dict(state="ok", last_recorded_at=AT),
        collection_privacy=dict(scope="gateway_request_journal", state="observed", started_at=START,
                                last_checked_at=AT, checked_records=1, filtered_records=0, sensitive_records=0,
                                scan_errors=0, sensitive_checks=["forbidden_keys"], allowed_fields=["phase"],
                                excluded_sources=["engine_logs"]),
    )
    rows = snapshot["collectors"]["collectors"]
    management = deepcopy(rows[1])
    management.update(source="observation_feed_management_listener")
    management["last_value"]["kind"] = "management_listener"
    management["last_value"]["writer"]["recording"] = dict(write_failed=False, write_failure_count=0)
    rows.append(management)
    for source in ("record_retention", "asset_integrity", "cache_integrity", "engine_health", "engine_audit_health"):
        rows.append(dict(source=source, state="ok", last_success_at=AT, stale_after_s=30,
                         last_value=dict(checked_at=AT, intact=True, total=3, mode="enforce", limits=limits,
                                         healthy=True, state="ok")))
    audit = next(r for r in rows if r["source"] == "engine_audit_health")
    audit["last_value"].update(dependency_state="match", unapproved_import_count=0, import_coverage_complete=True)
    status["collectors"] = {r["source"]: r["state"] for r in rows}
    return snapshot


@pytest.mark.parametrize("key", [c["update"]["id"] for c in CHECKS])
@pytest.mark.parametrize("scope", ["current", "missing", "expired", "restricted", "mismatch"])
def test_all_checks(key, scope):
    assert len(STATES) == len(CHECKS) == 37
    snapshot = live()
    snapshot["state"] = scope
    op = CheckOperation.model_validate(operation(key, snapshot))
    expected = {"current": STATES[key], "missing": "unknown"}.get(scope, scope)
    assert op.state == expected, op
    assert op.setting and op.detail
    if scope != "current":
        assert not op.observed_at and not op.source
    if scope == "restricted":
        assert not op.privacy and op.setting == "설정 비공개"


@pytest.mark.parametrize("name, mutation, expected", [
    ("REQ-15", {"request_signals": {}}, "unknown"),
    ("REQ-15", {"cache_isolation": {"mode": "off"}}, "disabled"),
    ("REQ-15", {"cache_isolation": {"mode": "per_principal", "ready": False}}, "issue"),
    ("REQ-15", {"request_signals": {"instance_id": "old"}}, "mismatch"),
    ("REQ-13", {"request_signals": {}}, "unknown"),
    ("OBS-03", {"collection_privacy": {"state": "observed"}}, "unknown"),
    ("REQ-04", {"auth": {"state": "error"}}, "issue"),
    ("REQ-10", {"policy": {"output_max_tokens": 10, "gateway_active": False}}, "issue"),
])
def test_fail_closed(name, mutation, expected):
    snapshot = live()
    snapshot["status"].update(mutation)
    assert operation(name, snapshot)["state"] == expected


def test_lost_writer_and_sampled_alert():
    snapshot = live()
    snapshot["collectors"]["collectors"][1]["last_value"]["writer"]["open_gap"] = {"opened_at": NOW}
    assert operation("OBS-11", snapshot)["state"] == "issue"
    snapshot["status"]["collection_privacy"].update(sensitive_records=1, filtered_records=1, state="alert")
    assert operation("OBS-03", snapshot)["state"] == "issue"


@pytest.mark.parametrize("changes, expected", [
    ({"dependency_state": "drift"}, "issue"),
    ({"unapproved_import_count": 1}, "issue"),
    ({"unapproved_import_count": False}, "unknown"),
    ({"dependency_state": "unapproved"}, "unknown"),
    ({"dependency_state": None}, "unknown"),
    ({"import_coverage_complete": False}, "unknown"),
    ({"state": "error"}, "issue"),
])
def test_module_audit_requires_current_comparison(changes, expected):
    snapshot = live()
    row = next(r for r in snapshot["collectors"]["collectors"] if r["source"] == "engine_audit_health")
    row["last_value"].update(changes)
    assert operation("SUP-04", snapshot)["state"] == expected
