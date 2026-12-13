"""update 보고서 변환, 환경·정책 판본 저장."""

from __future__ import annotations

import copy
import json
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from byul_platform.config import Settings
from byul_platform.contracts import canonical_sha256
from byul_platform.diff import json_diff
from byul_platform.inputs import MVP_PACK
from byul_platform.main import create_app
from byul_platform.sources.report_evidence import _decisions, _enrich, _finding, _import_violation
from byul_platform.sources.update import report_content_sha256, report_view, rpt_to_verification_result
from byul_platform.store import FileDocumentStore, RevisionExists
from conftest import EXAMPLES, FIXTURES, load_json

RPT = FIXTURES / "update" / "RPT-01M598RR3HPSJNHA1MENFA6P74.json"


# --- update ------------------------------------------------------------------


def test_rpt_conversion_matches_contract_example(contracts):
    converted = rpt_to_verification_result(load_json(RPT))
    assert contracts.errors("verification-result", converted) == []
    example = load_json(EXAMPLES / "verification-result.json")
    # 예시는 RPT를 점검 1개로 줄인 것이다. 나머지 필드와 첫 점검이 같아야 한다.
    for key in example:
        if key in ("checks", "summary", "limitations"):
            continue
        assert converted[key] == example[key], key
    assert converted["checks"][0] == example["checks"][0]
    assert {a: v["security"] for a, v in converted["summary"]["by_area"].items()} == {
        a: v["security"] for a, v in example["summary"]["by_area"].items()
    }
    assert set(example["limitations"]) <= set(converted["limitations"])


def test_contract_carries_every_report_field(contracts):
    """0.2 계약은 update HTML 보고서가 보여주던 RPT 필드를 모두 담는다."""
    rpt = load_json(FIXTURES / "update" / "synthetic-update-mode.rpt.json")
    vr = rpt_to_verification_result(rpt)
    assert contracts.errors("verification-result", vr) == []
    assert vr["official"] is rpt["official"] and vr["policy_status"] == rpt["policy_status"]
    assert vr["summary"]["by_purpose"] == {k: {"security": v["security"], "inventory_complete": v.get("inventory_complete")} for k, v in rpt["by_purpose"].items()}
    assert vr["manual_required"] == rpt["manual_required"] and vr["not_selected"] == rpt["not_selected"]
    assert [m["id"] for m in vr["inputs_manifest"]] == [m["id"] for m in rpt["inputs_manifest"]]
    for row, check in zip(rpt["by_check"], vr["checks"], strict=True):
        for key in ("area", "purpose", "question", "review_order", "impact", "comparison"):
            assert check[key] == row.get(key), key
        assert check["exception"] == row.get("exception")
        assert check["replaced"] == row.get("replaced")
        assert check["tested_while_undetermined"] == bool(row.get("tested_while_undetermined"))
    # RPT에 없는 기능 축 판정은 null로 둔다(UNKNOWN으로 채우지 않는다)
    rpt["by_check"][0]["candidate"]["functional"] = None
    assert rpt_to_verification_result(rpt)["checks"][0]["sides"]["candidate"]["functional"] is None


def test_rpt_verdicts_are_not_recomputed():
    rpt = load_json(RPT)
    rpt["by_area"]["REQ"]["security"] = "PASS"  # 원본 값을 바꾸면 그대로 따라가야 한다.
    rpt["by_check"][0]["single"]["security"] = "FAIL"
    converted = rpt_to_verification_result(rpt)
    assert converted["summary"]["by_area"]["REQ"]["security"] == "PASS"
    assert converted["checks"][0]["sides"]["single"]["security"] == "FAIL"


def test_security_failure_tags_preserve_sides_and_recorded_comparison(contracts):
    rpt = load_json(FIXTURES / "update" / "synthetic-update-mode.rpt.json")
    rpt["security_verdict_version"] = "binary-v1"
    source = rpt["by_check"][0]
    source["baseline"]["security"] = "FAIL"
    source["baseline"]["security_failure_tags"] = ["NOT_RUN", "INSUFFICIENT_EVIDENCE"]
    source["candidate"]["security"] = "FAIL"
    source["candidate"]["security_failure_tags"] = ["CONFIRMED_VIOLATION"]
    source["comparison"] = "UNKNOWN"

    converted = rpt_to_verification_result(rpt)
    assert contracts.errors("verification-result", converted) == []
    assert converted["security_verdict_version"] == "binary-v1"
    row = converted["checks"][0]
    assert row["sides"]["baseline"]["security_failure_tags"] == ["NOT_RUN", "INSUFFICIENT_EVIDENCE"]
    assert row["sides"]["candidate"]["security_failure_tags"] == ["CONFIRMED_VIOLATION"]

    view = report_view(converted)
    row = view["checks"][0]
    assert view["security_verdict_version"] == "binary-v1"
    assert row["baseline"]["security_failure_tags"] == ["NOT_RUN", "INSUFFICIENT_EVIDENCE"]
    assert row["candidate"]["security_failure_tags"] == ["CONFIRMED_VIOLATION"]
    assert row["baseline"]["security"] == row["candidate"]["security"] == "FAIL"
    assert row["comparison"] == "UNKNOWN"
    assert source["check_id"] not in view["focus"]["regressed"]

    for invalid in (["ABORTED", "ABORTED"], ["UNRECOGNIZED"]):
        invalid_doc = copy.deepcopy(converted)
        invalid_doc["checks"][0]["sides"]["baseline"]["security_failure_tags"] = invalid
        assert contracts.errors("verification-result", invalid_doc)


def test_historical_unknown_report_has_no_fabricated_security_failure_tags(contracts):
    rpt = load_json(RPT)
    rpt["by_check"][0]["single"]["security"] = "UNKNOWN"
    converted = rpt_to_verification_result(rpt)
    assert contracts.errors("verification-result", converted) == []
    assert "security_verdict_version" not in converted
    assert "security_failure_tags" not in converted["checks"][0]["sides"]["single"]
    view = report_view(converted)
    assert view["security_verdict_version"] is None
    assert view["checks"][0]["single"]["security"] == "UNKNOWN"
    assert view["checks"][0]["single"]["security_failure_tags"] == []


def test_reports_dir_source(tmp_path):
    reports = tmp_path / "reports"
    (reports / "nested").mkdir(parents=True)
    shutil.copy(RPT, reports / "nested" / RPT.name)
    (reports / "observed.json").write_text('{"kind": "not-a-report"}')
    broken = load_json(RPT)
    broken["id"] = "RPT-BROKEN"
    (reports / "RPT-broken.json").write_text(json.dumps(broken))
    app = create_app(Settings(update_reports_dir=reports, web_dist=tmp_path / "x"))
    with TestClient(app) as c:
        body = c.get("/api/update/results").json()
        assert body["source"]["mode"] == "live"
        assert [r["report_ref"]["id"] for r in body["items"]] == ["RPT-01M598RR3HPSJNHA1MENFA6P74"]
        assert len(body["invalid"]) == 1  # 형식이 틀린 보고서는 버리지 않고 형식 오류로 낸다
        detail = c.get("/api/update/results/RPT-01M598RR3HPSJNHA1MENFA6P74").json()
        assert detail["raw_checks"]["SUP-01"]["question"]
        assert detail["report"]["targets"] == {}
        assert detail["report"]["checks"][0]["single"]["finding"] is None
        assert len(detail["item"]["checks"]) == 77


def test_exact_report_ref_keeps_raw_rows_and_invalid_neighbors_isolated(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    original = load_json(RPT)
    latest = copy.deepcopy(original)
    latest.update(revision=2, created_at="2026-11-24T09:00:00Z", as_of="2026-11-24T08:00:00Z",
                  execution_attempt_id="RUN-exact-two")
    latest["by_check"][0]["question"] = "revision two"
    latest["by_check"][0]["single"].update(
        execution_status="ABORTED", data_origin="DECLARED",
        evidence_ref={"kind": "EVD", "id": "EVD-01M598RQXY78K2P5F8YDVJB902", "revision": 1, "sha256": "1" * 64},
    )
    latest["content_sha256"] = report_content_sha256(latest)
    (reports / "revision-1.json").write_text(json.dumps(original))
    (reports / "revision-2.json").write_text(json.dumps(latest))
    malformed = {**original, "by_check": None}
    malformed["content_sha256"] = report_content_sha256(malformed)
    (reports / "RPT-malformed.json").write_text(json.dumps(malformed))
    (reports / "RPT-tampered.json").write_text(json.dumps({**original, "mode": "update"}))
    with TestClient(create_app(Settings(update_reports_dir=reports))) as client:
        listing = client.get("/api/update/results").json()
        assert [row["report_ref"]["revision"] for row in listing["items"]] == [2, 1]
        assert {row["errors"][0] for row in listing["invalid"]} == {"RPT_STRUCTURE_INVALID", "RPT_SHA256_MISMATCH"}
        url = f"/api/update/results/{original['id']}"
        first = client.get(url, params={"revision": 1, "sha256": original["content_sha256"]}).json()
        latest_detail = client.get(url).json()
        assert first["raw_checks"]["SUP-01"]["question"] == original["by_check"][0]["question"]
        assert latest_detail["raw_checks"]["SUP-01"]["question"] == "revision two"
        assert latest_detail["report"]["execution_attempt_id"] == "RUN-exact-two"
        assert latest_detail["report"]["as_of"] == latest["as_of"]
        assert latest_detail["report"]["checks"][0]["single"]["execution_status"] == "ABORTED"
        assert client.get(url, params={"revision": 1, "sha256": latest["content_sha256"]}).status_code == 404
        assert client.get(url, params={"revision": 1}).status_code == 422


def test_report_detail_uses_raw_rows_from_selected_revision(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    older = load_json(RPT)
    newer = copy.deepcopy(older)
    newer.update(revision=2, created_at="2026-11-18T00:00:00Z")
    newer["by_check"][0]["question"] = "선택한 보고서 판본의 질문"
    newer.pop("content_sha256")
    newer["content_sha256"] = canonical_sha256(newer)
    (reports / "a-newer.json").write_text(json.dumps(newer))
    (reports / "z-older.json").write_text(json.dumps(older))
    with TestClient(create_app(Settings(update_reports_dir=reports))) as client:
        response = client.get(f"/api/update/results/{older['id']}")
        assert response.status_code == 200
        detail = response.json()
        assert detail["item"]["report_ref"]["revision"] == 2
        assert detail["raw_checks"]["SUP-01"]["question"] == detail["item"]["checks"][0]["question"] == "선택한 보고서 판본의 질문"


@pytest.mark.parametrize("issue", [None, "missing-result", "missing-evidence", "other-plan", "other-environment", "different-bound-evidence"])
def test_archived_details_require_exact_manifest_plan_and_side(tmp_path, issue):
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute("CREATE TABLE objects (id, revision, kind, content_sha256, body)")

        def save(kind, name, **fields):
            data = {"id": f"{kind}-{name}", "revision": 1, "kind": kind, **fields}
            sha = canonical_sha256(data)
            conn.execute("INSERT INTO objects VALUES (?,?,?,?,?)",
                         (data["id"], 1, kind, sha, json.dumps({**data, "content_sha256": sha})))
            return {"id": data["id"], "revision": 1, "kind": kind, "sha256": sha}

        environment = save("ENV", "fixture", engine={"name": "vllm", "version": "0.30.0"})
        other_environment = save("ENV", "other")
        plan = save("PLAN", "fixture", inputs={"environments": [environment]})
        other_plan = save("PLAN", "other", inputs={"environments": [environment]})
        evidence = save("EVD", "fixture", check_id="SUP-04", side="single", data_origin="MEASURED",
                        plan=other_plan if issue == "other-plan" else plan,
                        environment=other_environment if issue == "other-environment" else environment,
                        execution={"status": "COMPLETED"},
                        observations={"running_image_unapproved": {"collected": True, "value": True}})
        result = save("RES", "fixture", evidence=evidence, side="single", check_id="SUP-04", verdicts={"security": "FAIL"})
        report_inputs = [plan, environment]
        if issue != "missing-result":
            report_inputs.append(result)
        if issue != "missing-evidence":
            report_inputs.append(evidence)
        view = {"security": "FAIL", "functional": None}
        if issue == "different-bound-evidence":
            view["evidence_ref"] = {**evidence, "id": "EVD-bound"}
        original = view.copy()
        report = {"mode": "audit", "targets": {}, "checks": [{"check_id": "SUP-04", "single": view}]}
        verification = {"plan_ref": plan, "environment_refs": [environment], "inputs_manifest": report_inputs,
                        "checks": [{"sides": {"single": {"result_ref": result}}}]}
        _enrich(conn, report, verification, tmp_path)
        if issue is None:
            assert view["finding"] == {"code": "unapproved_running_image"}
            assert view["evidence_ref"] == evidence and view["data_origin"] == "MEASURED"
        else:
            assert view == original


@pytest.mark.parametrize(("check_id", "observation", "value", "code"), [
    ("PLT-02", "unix_ipc_violations", ["ipc"], "forbidden_ipc_connection"),
    ("PLT-07", "forbidden_egress_successes", ["egress"], "forbidden_egress_succeeded"),
    ("PLT-08", "forbidden_plaintext_successes", ["http"], "forbidden_plaintext_succeeded"),
    ("SUP-13", "forbidden_template_type_reference_verified", True, "forbidden_template_reference"),
    ("SUP-04", "running_image_unapproved", True, "unapproved_running_image"),
    ("OBS-09", "log_security_violations", ["log"], "untrusted_input_changed_log"),
])
def test_report_security_finding_requires_matching_collected_evidence(check_id, observation, value, code):
    view = {"security": "FAIL", "functional": None}
    result = {"verdicts": view}
    observed = {"collected": True, "value": value}
    evidence = {"data_origin": "MEASURED", "execution": {"status": "COMPLETED"}, "observations": {observation: observed}}
    assert _finding(check_id, view, result, evidence) == {"code": code}
    blocked = {**view, "security_failure_tags": ["INSUFFICIENT_EVIDENCE"]}
    assert _finding(check_id, blocked, result, evidence) is None
    trace = {"security": {"observations": [observation]}}
    assert _decisions(blocked, result, evidence, trace) == []
    confirmed = {**view, "security_failure_tags": ["CONFIRMED_VIOLATION", "INSUFFICIENT_EVIDENCE"]}
    assert _finding(check_id, confirmed, result, evidence) == {"code": code}
    assert _decisions(confirmed, result, evidence, trace)[0]["verdict"] == "FAIL"
    for origin in ("EXAMPLE", "DECLARED", None):
        assert _finding(check_id, view, result, {**evidence, "data_origin": origin}) is None
    assert _finding(check_id, {**view, "security": "UNKNOWN"}, result, evidence) is None
    observed["collected"] = False
    assert _finding(check_id, view, result, evidence) is None
    observed.update(collected=True, value=False if value is True else [])
    assert _finding(check_id, view, result, evidence) is None


def test_report_functional_finding_checks_planned_probe_outcomes():
    view = {"security": "UNKNOWN", "functional": "PASS"}
    result = {"verdicts": view}
    outcomes = {"first": "pass", "second": "pass"}
    evidence = {"data_origin": "MEASURED", "execution": {"status": "COMPLETED"}, "observations": {
        "functional_probes_planned": {"collected": True, "value": ["first", "second"]},
        "functional_probe_results": {"collected": True, "value": outcomes},
    }}
    assert _finding("REQ-01", view, result, evidence) == {"code": "normal_probes_passed"}
    assert _finding("REQ-01", view, result, {**evidence, "data_origin": "EXAMPLE"}) is None
    outcomes.pop("second")
    assert _finding("REQ-01", view, result, evidence) is None
    view["functional"] = "FAIL"
    outcomes["second"] = "fail"
    assert _finding("REQ-01", view, result, evidence) == {"code": "normal_probe_failed"}


def test_decision_display_requires_the_recorded_axis_and_collected_values():
    verdicts = {"security": "FAIL", "functional": "UNKNOWN", "performance": "PASS"}
    view = {**verdicts, "performance": "UNKNOWN"}
    result = {"verdicts": verdicts, "decision_trace": {
        "security": {"observations": ["violations", "missing"], "operators": {"violations": ["nonempty"]}},
        "functional": {"missing": ["normal_probes"], "observations": ["unrelated"]},
        "performance": {"observations": ["latency"]},
    }}
    evd = {"observations": {"violations": {"collected": True, "value": ["private-detail"]},
                           "missing": {"collected": False, "value": ["unconfirmed"]}}}
    failure, unknown = _decisions(view, result, evd)
    assert failure["observations"] == [{"key": "violations", "kind": "count", "value": 1, "operators": ["nonempty"]}]
    assert unknown["observations"] == [] and unknown["missing"] == ["normal_probes"]
    assert _decisions(view, {"verdicts": verdicts}, evd) == []


def test_sup08_display_requires_a_measured_module_import():
    source = RPT.parents[5] / "update/docs/evidence/gpu-a-SUP-08-20261114.json"
    baseline, candidate = load_json(source)["runs"]
    assert _import_violation(baseline["evidence"][0]) is None

    evidence = candidate["evidence"][0]
    finding = _import_violation(evidence)
    assert finding is not None
    assert finding["code"] == "forbidden_code_revision_imported"
    assert finding["field"] == "mm_processor_kwargs.code_revision"

    without_marker = copy.deepcopy(evidence)
    trial = without_marker["observations"]["code_selection_confirmed_violations"]["value"][0]
    trial["execution_markers"][finding["revision"]]["module_sha256"] = "0" * 64
    assert _import_violation(without_marker) is None

    assert _import_violation({**evidence, "data_origin": "EXAMPLE"}) is None


# --- store -------------------------------------------------------------------


def _env() -> dict:
    env = load_json(EXAMPLES / "environment.json")
    env["environment_id"] = "corp-env"
    env["data_origin"] = "DECLARED"
    return env


def _policy() -> dict:
    pol = load_json(EXAMPLES / "policy.json")
    pol["policy_id"] = "corp-policy"
    pol["verification"]["pack"] = dict(MVP_PACK)
    pol["status"] = "DRAFT"
    pol.pop("approval")
    return pol


def test_store_never_overwrites(tmp_path):
    store = FileDocumentStore(tmp_path, "environments")
    first = store.append("e1", 1, {"a": 1}, status="DRAFT", label=None)
    path = tmp_path / "environments" / "e1" / "000001.json"
    before = path.read_bytes()
    with pytest.raises(RevisionExists):
        store.append("e1", 1, {"a": 2}, status="DRAFT", label=None)
    assert path.read_bytes() == before
    assert store.next_revision("e1") == 2
    assert first.sha256 == canonical_sha256({"a": 1})


def test_saving_twice_creates_new_revisions(store_client: TestClient, tmp_path: Path):
    env = _env()
    r1 = store_client.post("/api/environments", json=env)
    assert r1.status_code == 201, r1.text
    assert r1.json()["saved"]["meta"]["revision"] == 1
    rev1 = store_client.get("/api/environments/corp-env/revisions/1").json()

    env2 = copy.deepcopy(env)
    env2["target"]["engine"]["version"] = "0.31.1"
    env2["revision"] = 1  # 클라이언트가 같은 판본을 보내도 새 판본으로 저장된다
    r2 = store_client.post("/api/environments", json=env2)
    assert r2.status_code == 201
    assert r2.json()["saved"]["meta"]["revision"] == 2
    assert r2.json()["saved"]["document"]["revision"] == 2

    assert store_client.get("/api/environments/corp-env/revisions/1").json() == rev1
    revs = store_client.get("/api/environments/corp-env/revisions").json()["items"]
    assert [r["revision"] for r in revs] == [1, 2]
    files = sorted(p.name for p in (tmp_path / "data" / "environments" / "corp-env").iterdir())
    assert files == ["000001.json", "000002.json"]

    diff = store_client.get("/api/environments/corp-env/diff", params={"from_revision": 1, "to_revision": 2}).json()
    paths = {e["path"]: e for e in diff["entries"]}
    assert paths["/target/engine/version"]["before"] == "0.31.0"
    assert paths["/target/engine/version"]["after"] == "0.31.1"
    assert "/revision" in paths


def test_environment_schema_errors_point_at_fields(store_client):
    env = _env()
    env["target"]["engine"]["image_digest"] = "not-a-digest"
    del env["target"]["model"]
    r = store_client.post("/api/environments", json=env)
    assert r.status_code == 422
    body = r.json()
    assert body["code"] == "SCHEMA_INVALID"
    paths = {e["path"] for e in body["errors"]}
    assert "/target/engine/image_digest" in paths
    assert "/target/model" in paths
    assert store_client.get("/api/environments").json()["items"] == []


def test_false_fact_without_absence_evidence_warns(store_client):
    r = store_client.post("/api/environments", json=_env())
    warnings = [warning for warning in r.json()["warnings"] if warning["path"].startswith("/facts/")]
    assert [warning["path"] for warning in warnings] == ["/facts/shared_or_remote_weights/absence_evidence"]
    assert "비사용 근거" in warnings[0]["message"]


def test_policy_saved_as_draft_only(store_client):
    env = store_client.post("/api/environments", json=_env()).json()["saved"]
    pol = _policy()
    pol["environment_ref"] = {"id": "corp-env", "revision": 1, "sha256": ""}
    r = store_client.post("/api/policies", json=pol)
    assert r.status_code == 201, r.text
    saved = r.json()["saved"]
    assert saved["document"]["status"] == "DRAFT"
    assert saved["meta"]["status"] == "DRAFT"
    assert saved["document"]["environment_ref"]["sha256"] == env["meta"]["sha256"]
    assert saved["meta"]["sha256"] == canonical_sha256(saved["document"])

    confirmed = _policy()
    confirmed["status"] = "CONFIRMED"
    r = store_client.post("/api/policies", json=confirmed)
    assert r.status_code == 422
    assert r.json()["code"] == "STATUS_NOT_ALLOWED"

    wrong = _policy()
    wrong["environment_ref"] = {"id": "corp-env", "revision": 1, "sha256": "0" * 64}
    r = store_client.post("/api/policies", json=wrong)
    assert r.status_code == 422
    assert r.json()["errors"][0]["path"] == "/environment_ref/sha256"


def test_confirm_records_approval_on_latest_draft(store_client):
    assert store_client.post("/api/environments", json=_env()).status_code == 201
    saved = store_client.post("/api/policies", json=_policy()).json()["saved"]
    doc_id, revision = saved["meta"]["doc_id"], saved["meta"]["revision"]
    body = {"revision": revision, "allow_unverified_update": True}

    assert store_client.post(f"/api/policies/{doc_id}/confirm", json={**body, "revision": revision + 1}).status_code == 409
    assert store_client.post(f"/api/policies/{doc_id}/confirm", json={**body, "approved_by": ""}).status_code == 400
    assert store_client.post("/api/policies/missing/confirm", json=body).status_code == 404

    r = store_client.post(f"/api/policies/{doc_id}/confirm", json=body)
    assert r.status_code == 201
    confirmed = r.json()["saved"]
    assert confirmed["meta"]["revision"] == revision + 1
    assert confirmed["meta"]["status"] == confirmed["document"]["status"] == "CONFIRMED"
    assert confirmed["document"]["approval"]["approved_by"] == "local-development"
    assert confirmed["document"]["approval"]["approval_ref"] == f"{doc_id}-v{revision + 1}"
    assert confirmed["document"]["policy_version"] == saved["document"]["policy_version"]

    again = store_client.post(f"/api/policies/{doc_id}/confirm", json={**body, "revision": revision + 1})
    assert again.status_code == 422
    assert again.json()["code"] == "STATUS_NOT_ALLOWED"


def test_bad_doc_ids_are_rejected(store_client):
    assert store_client.get("/api/environments/..%2F..%2Fetc/revisions").status_code == 404
    env = _env()
    env["environment_id"] = "../escape"
    assert store_client.post("/api/environments", json=env).status_code == 422


def test_json_diff():
    assert json_diff({"a": 1, "b": [1, 2]}, {"a": 1, "b": [1, 3], "c": None}) == [
        {"path": "/b/1", "change": "changed", "before": 2, "after": 3},
        {"path": "/c", "change": "added", "before": None, "after": None},
    ]
    assert json_diff({"x": 1}, {"x": True}) == [{"path": "/x", "change": "changed", "before": 1, "after": True}]
    assert json_diff({"a/b": 1}, {}) == [{"path": "/a~1b", "change": "removed", "before": 1, "after": None}]


# --- 보고서 화면 (삭제된 update HTML 보고서의 내용) ------------------------------


def contracts_errors(doc):
    from byul_platform.config import DEFAULT_CONTRACTS_DIR
    from byul_platform.contracts import Contracts

    return Contracts(DEFAULT_CONTRACTS_DIR).errors("verification-result", doc)


def test_report_view_matches_update_html_report_rules():
    """기대값은 update의 render_html(삭제 전)과 대조해 만든 것이다(합성 update 모드 77개 점검)."""
    from byul_platform.sources.update import report_view

    rpt = load_json(FIXTURES / "update" / "synthetic-update-mode.rpt.json")
    expected = load_json(FIXTURES / "update" / "synthetic-update-mode.expected.json")
    vr = rpt_to_verification_result(rpt)
    assert contracts_errors(vr) == []
    view = report_view(vr)  # 화면 자료는 계약만 읽어 만든다
    for key in ("overall", "counts", "focus", "unofficial_reasons", "incomplete_areas"):
        assert view[key] == expected[key], key
    assert {c["check_id"]: [m["kind"] for m in c["marks"]] for c in view["checks"] if c["selected"]} == expected["marks"]
    # 판정 값은 RPT 그대로다
    row = next(r for r in rpt["by_check"] if r["check_id"] == "SUP-01")
    check = next(c for c in view["checks"] if c["check_id"] == "SUP-01")
    assert check["candidate"]["security"] == row["candidate"]["security"]
    assert check["question"] == row["question"] and check["purpose"] == row["purpose"]


def test_report_view_served_with_detail(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    shutil.copy(FIXTURES / "update" / "synthetic-update-mode.rpt.json", reports / "RPT-update.json")
    app = create_app(Settings(update_reports_dir=reports, web_dist=tmp_path / "x"))
    with TestClient(app) as c:
        item = c.get("/api/update/results").json()["items"][0]
        detail = c.get(f"/api/update/results/{item['report_ref']['id']}").json()
        report = detail["report"]
        assert report["mode"] == "update"
        assert report["counts"]["regressed"] == 16 and report["counts"]["pass"] == 31
        assert len(report["by_purpose"]) > 0
        assert any(m["kind"] == "exception" and m["status"] == "APPROVED" for ch in report["checks"] for m in ch["marks"])
    # 계약 예시만 있는 예시 모드에서도 보고서 화면 자료가 나온다(0.2 계약에 필드가 다 있음)
    app = create_app(Settings(web_dist=tmp_path / "x"))
    with TestClient(app) as c:
        rid = c.get("/api/update/results").json()["items"][0]["report_ref"]["id"]
        report = c.get(f"/api/update/results/{rid}").json()["report"]
        assert report["overall"] == "UNKNOWN" and report["counts"]["manual_required"] == 76
        assert report["checks"][0]["question"]


# --- binary-v2 보고서 화면(2026-12-04 결정: 보안 PASS/FAIL만, FAIL마다 사유) --------------------


def _binary_v2_rpt() -> dict:
    """합성 update RPT를 binary-v2 모양으로 줄인다. 행 4개: 위반 확인 회귀, 미입증 FAIL(위조 REGRESSED 표기),
    미입증 비교 불가, 후보 쪽 판정 없음."""
    rpt = load_json(FIXTURES / "update" / "synthetic-update-mode.rpt.json")
    rpt["security_verdict_version"] = "binary-v1"
    rpt["verdict_version"] = "binary-v2"
    rows = copy.deepcopy(rpt["by_check"][:4])
    for row in rows:
        row["selected"] = True
        row["comparison_reasons"] = []
        for side in ("baseline", "candidate"):
            if isinstance(row.get(side), dict):
                row[side]["security"] = "PASS"
                row[side].pop("security_failure_tags", None)
                # 이전 판정 값이 남아 있어도 v2 화면은 기능·성능을 보이지 않아야 한다.
                row[side]["functional"] = "PASS"
                row[side]["performance"] = "FAIL"
        row["functional_comparison"] = "NO_CHANGE"
    confirmed, unverified, not_comparable, missing = rows
    confirmed["candidate"].update(security="FAIL", security_failure_tags=["CONFIRMED_VIOLATION"])
    confirmed["comparison"] = "REGRESSED"
    unverified["candidate"].update(security="FAIL", security_failure_tags=["NOT_RUN", "INSUFFICIENT_EVIDENCE"])
    unverified["comparison"] = "REGRESSED"  # guard v2는 내지 않지만, 화면이 미입증 FAIL을 회귀로 세지 않는지 본다
    not_comparable["candidate"].update(security="FAIL", security_failure_tags=["ABORTED", "CONDITIONS_UNMET"])
    not_comparable["comparison"] = "NOT_COMPARABLE"
    not_comparable["comparison_reasons"] = ["CANDIDATE_SECURITY_UNVERIFIED"]
    missing.pop("candidate")
    missing["comparison"] = "NOT_COMPARABLE"
    missing["comparison_reasons"] = ["EXECUTION_ATTEMPT_INCOMPLETE_OR_DIFFERENT"]
    rpt["by_check"] = rows
    rpt["content_sha256"] = report_content_sha256(rpt)
    return rpt


def test_binary_v2_report_view_splits_failures_without_unknown(contracts):
    from byul_platform.sources.update import ReportEntry

    rpt = _binary_v2_rpt()
    vr = rpt_to_verification_result(rpt)
    assert contracts.errors("verification-result", vr) == []
    # 계약 2026-12-09: 원본 RPT의 판정 판본을 계약 `verdict_version`으로 옮긴다. 보안 축 표지는 binary-v1 그대로다.
    assert vr["verdict_version"] == "binary-v2" and vr["security_verdict_version"] == "binary-v1"
    assert all("security_reason_tags" not in side for check in vr["checks"] for side in check["sides"].values())
    ids = [row["check_id"] for row in rpt["by_check"]]
    raw = {row["check_id"]: row for row in rpt["by_check"]}
    view = report_view(vr, ReportEntry(vr, raw, None, verdict_version="binary-v2"))

    assert view["verdict_version"] == "binary-v2"
    heads = {c["check_id"]: c["headline"] for c in view["checks"]}
    # 판정이 없는 쪽을 UNKNOWN으로 채우지 않는다
    assert heads == {ids[0]: "FAIL", ids[1]: "FAIL", ids[2]: "FAIL", ids[3]: None}
    assert "UNKNOWN" not in heads.values()
    assert view["counts"]["unknown"] == 0 and view["focus"]["unknown"] == []
    assert view["counts"]["fail"] == 3
    # 미입증 FAIL은 REGRESSED 표기가 있어도 회귀로 세지 않는다
    assert view["focus"]["regressed"] == [ids[0]] and view["counts"]["regressed"] == 1
    assert view["focus"]["fail"] == []
    assert view["failures"] == {
        "confirmed": [ids[0]],
        "unverified": [ids[1], ids[2]],
        # 대표 사유: 위반 확인 → 증거 부족 → 판정 기준 부재 → 조건 미충족 → 미실행 → 실행 실패 순서의 첫 태그
        "unverified_by_reason": {"INSUFFICIENT_EVIDENCE": [ids[1]], "CONDITIONS_UNMET": [ids[2]]},
        # binary-v3 전용 묶음(2026-12-09 결정). binary-v2 보고서에서는 비어 있다.
        "pass_with_reasons": {}, "violations_below_high": [],
    }
    # 기능·성능은 판정하지 않으므로 화면 자료에서 뺀다. 태그와 비교 사유는 그대로 둔다.
    for check in view["checks"]:
        assert check["functional_comparison"] is None
        for side in ("baseline", "candidate"):
            if check[side] is not None:
                assert check[side]["functional"] is None and check[side]["performance"] is None
    by_id = {c["check_id"]: c for c in view["checks"]}
    assert by_id[ids[2]]["candidate"]["security_failure_tags"] == ["ABORTED", "CONDITIONS_UNMET"]
    assert by_id[ids[2]]["comparison_reasons"] == ["CANDIDATE_SECURITY_UNVERIFIED"]
    assert by_id[ids[1]]["comparison"] == "REGRESSED"  # 원본 값은 바꾸지 않는다(계산만 따로)


def test_v1_report_view_keeps_previous_rules_with_same_rows(contracts):
    """같은 행이라도 v1 보고서(entry 없음 또는 판본 없음)는 이전 규칙 그대로 보인다."""
    from byul_platform.sources.update import ReportEntry

    rpt = _binary_v2_rpt()
    rpt.pop("verdict_version")
    rpt["content_sha256"] = report_content_sha256(rpt)
    vr = rpt_to_verification_result(rpt)
    assert contracts.errors("verification-result", vr) == []
    ids = [row["check_id"] for row in rpt["by_check"]]
    for entry in (None, ReportEntry(vr, None, None)):
        view = report_view(vr, entry)
        assert view["verdict_version"] is None
        heads = {c["check_id"]: c["headline"] for c in view["checks"]}
        assert heads[ids[3]] == "UNKNOWN"
        assert view["focus"]["regressed"] == [ids[0], ids[1]]
        assert view["focus"]["fail"] == [ids[2]]
        assert view["focus"]["unknown"] == [ids[3]]
        assert view["counts"]["unknown"] == 1 and view["counts"]["regressed"] == 2
        assert view["checks"][0]["functional_comparison"] == "NO_CHANGE"
        assert view["checks"][0]["candidate"]["functional"] == "PASS"
        # 나눔 자료는 같이 내지만(태그 규칙 동일) 화면의 v1 표시는 바꾸지 않는다
        assert view["failures"]["confirmed"] == [ids[0]]


def test_binary_v2_report_served_with_verdict_version(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    rpt = _binary_v2_rpt()
    (reports / "RPT-v2.json").write_text(json.dumps(rpt, ensure_ascii=False), encoding="utf-8")
    from byul_platform.sources.update import ReportDirUpdateSource

    [entry] = ReportDirUpdateSource(reports).reports()
    assert entry.verdict_version == "binary-v2"
    app = create_app(Settings(update_reports_dir=reports, web_dist=tmp_path / "x"))
    with TestClient(app) as c:
        item = c.get("/api/update/results").json()["items"][0]
        assert item["verdict_version"] == "binary-v2"
        report = c.get(f"/api/update/results/{item['report_ref']['id']}").json()["report"]
        assert report["verdict_version"] == "binary-v2"
        assert report["counts"]["unknown"] == 0 and report["counts"]["regressed"] == 1
        assert len(report["failures"]["unverified"]) == 2
        assert set(report["failures"]["unverified_by_reason"]) == {"INSUFFICIENT_EVIDENCE", "CONDITIONS_UNMET"}
        assert all(ch["headline"] in ("PASS", "FAIL", None) for ch in report["checks"])


def _binary_v3_rpt() -> dict:
    """binary-v3(2026-12-09 결정) 모양: 위반 확인 FAIL, 위반 미관측 PASS, HIGH 아래 위반 PASS, 후보 쪽 없음."""
    rpt = _binary_v2_rpt()
    rpt["verdict_version"] = "binary-v3"
    confirmed, unobserved, below_high, missing = rpt["by_check"]
    confirmed["candidate"]["security_reason_tags"] = ["CONFIRMED_VIOLATION"]
    unobserved["candidate"].update(security="PASS", security_reason_tags=["INSUFFICIENT_EVIDENCE", "NOT_RUN"])
    unobserved["candidate"].pop("security_failure_tags", None)
    unobserved["comparison"], unobserved["comparison_reasons"] = "NO_CHANGE", ["CANDIDATE_PASS_UNVERIFIED"]
    below_high["candidate"].update(security="PASS", security_reason_tags=["CONFIRMED_VIOLATION"])
    below_high["candidate"].pop("security_failure_tags", None)
    below_high["comparison"], below_high["comparison_reasons"] = "NO_CHANGE", ["CANDIDATE_VIOLATION_BELOW_HIGH"]
    rpt["content_sha256"] = report_content_sha256(rpt)
    return rpt


@pytest.mark.parametrize("with_raw", [True, False])
def test_binary_v3_report_view_reads_pass_reasons_from_the_contract(contracts, with_raw):
    from byul_platform.sources.update import ReportEntry

    rpt = _binary_v3_rpt()
    vr = rpt_to_verification_result(rpt)
    # 계약 2026-12-09(update/docs/dev-1/contract-proposal-binary-v3.md): 판정 판본과 PASS·FAIL 사유 태그를
    # 계약으로 옮긴다. 화면은 원본 RPT 행이 없어도(예시 모드) 계약 필드만으로 같은 binary-v3 화면을 만든다.
    assert contracts.errors("verification-result", vr) == []
    assert vr["verdict_version"] == "binary-v3"
    ids = [row["check_id"] for row in rpt["by_check"]]
    sides = {c["check_id"]: c["sides"] for c in vr["checks"]}
    assert sides[ids[0]]["candidate"]["security_reason_tags"] == ["CONFIRMED_VIOLATION"]
    assert sides[ids[0]]["candidate"]["security_failure_tags"] == ["CONFIRMED_VIOLATION"]
    assert sides[ids[1]]["candidate"]["security_reason_tags"] == ["INSUFFICIENT_EVIDENCE", "NOT_RUN"]
    assert sides[ids[2]]["candidate"]["security_reason_tags"] == ["CONFIRMED_VIOLATION"]
    # 사유 없는 쪽(기준판 PASS)은 생략한다.
    assert all("security_reason_tags" not in side for side_map in sides.values() for name, side in side_map.items()
               if name == "baseline")
    raw = {row["check_id"]: row for row in rpt["by_check"]}
    entry = ReportEntry(vr, raw, None, verdict_version="binary-v3") if with_raw else None
    view = report_view(vr, entry)
    assert view["verdict_version"] == "binary-v3"
    heads = {c["check_id"]: c["headline"] for c in view["checks"]}
    assert heads == {ids[0]: "FAIL", ids[1]: "PASS", ids[2]: "PASS", ids[3]: None}
    assert view["focus"]["regressed"] == [ids[0]] and view["focus"]["fail"] == []
    assert view["failures"]["confirmed"] == [ids[0]] and view["failures"]["unverified"] == []
    assert view["failures"]["pass_with_reasons"] == {"CONFIRMED_VIOLATION": [ids[2]], "INSUFFICIENT_EVIDENCE": [ids[1]]}
    assert view["failures"]["violations_below_high"] == [ids[2]]
    by_id = {c["check_id"]: c for c in view["checks"]}
    assert by_id[ids[1]]["candidate"]["security_reason_tags"] == ["INSUFFICIENT_EVIDENCE", "NOT_RUN"]
    assert by_id[ids[1]]["candidate"]["functional"] is None
    assert by_id[ids[0]]["functional_comparison"] is None



def test_platform_reads_sealed_binary_v3_report_from_external_producer(tmp_path):
    rpt = _binary_v3_rpt()
    raw = json.dumps(rpt, ensure_ascii=False).encode("utf-8")
    path = tmp_path / "report.json"
    path.write_bytes(raw)
    confirmed, unverified, below_high, _ = (row["check_id"] for row in rpt["by_check"])
    app = create_app(Settings(update_reports_dir=tmp_path, web_dist=tmp_path / "absent-web"))
    with TestClient(app) as client:
        listing = client.get("/api/update/results")
        assert listing.status_code == 200
        assert listing.json()["invalid"] == []
        item, = listing.json()["items"]
        assert item["report_ref"]["sha256"] == rpt["content_sha256"]
        assert item["verdict_version"] == "binary-v3"
        response = client.get(f"/api/update/results/{rpt['id']}")
        assert response.status_code == 200
        report = response.json()["report"]
        assert report["failures"]["confirmed"] == [confirmed]
        assert report["failures"]["pass_with_reasons"] == {
            "CONFIRMED_VIOLATION": [below_high], "INSUFFICIENT_EVIDENCE": [unverified],
        }
        assert report["failures"]["violations_below_high"] == [below_high]
    assert path.read_bytes() == raw
