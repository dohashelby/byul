"""실측 실행 버튼: 비용 확인 뒤에만 GitHub 워크플로를 실행하고, AWS는 직접 부르지 않는다."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from byul_platform.config import Settings
from byul_platform.main import create_app
from byul_platform.sources.measurement import estimate

WORKFLOW = Path(__file__).resolve().parents[3] / ".github/workflows/campaign-measure.yml"
CONFIGURED = dict(measure_repository="owner/repo", measure_token="workflow-dispatch-only",
                  measure_hourly_usd="0.9776", measure_expected_hours="3", measure_budget_usd="6",
                  measure_instance_type="g6.2xlarge")


class GitHub:
    def __init__(self, status=204):
        self.status, self.requests = status, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status)


def _client(tmp_path, github=None, **settings):
    app = create_app(Settings(web_dist=tmp_path / "no-dist", **settings))
    if github is not None:
        app.state.byul.measurement.transport = httpx.MockTransport(github)
    return TestClient(app)


def test_estimate_is_hourly_price_times_hours_rounded_up_to_a_cent():
    assert str(estimate("0.9776", "3")) == "2.94"
    assert estimate(None, "3") is None and estimate("-1", "3") is None and estimate("x", "3") is None


def test_unconfigured_button_is_unavailable_and_never_calls_out(tmp_path):
    github = GitHub()
    with _client(tmp_path, github) as client:
        view = client.get("/api/update/measurement").json()
        assert view["available"] is False and "BYUL_MEASURE_REPOSITORY" in view["unavailable_reason"]
        response = client.post("/api/update/measurement", json={"confirmed_estimate_usd": "2.94"})
    assert response.status_code == 409 and response.json()["detail"]["code"] == "MEASUREMENT_UNAVAILABLE"
    assert github.requests == []


def test_settings_show_the_estimate_without_the_token(tmp_path):
    with _client(tmp_path, **CONFIGURED) as client:
        view = client.get("/api/update/measurement").json()
    assert view["available"] is True and view["estimated_usd"] == "2.94" and view["budget_usd"] == "6"
    assert view["instance_type"] == "g6.2xlarge" and "workflow-dispatch-only" not in json.dumps(view)


def test_over_budget_estimate_is_unavailable(tmp_path):
    with _client(tmp_path, **{**CONFIGURED, "measure_expected_hours": "7"}) as client:
        view = client.get("/api/update/measurement").json()
    assert view["available"] is False and "예산" in view["unavailable_reason"]


def test_dispatch_needs_the_exact_confirmed_estimate(tmp_path):
    github = GitHub()
    with _client(tmp_path, github, **CONFIGURED) as client:
        refused = client.post("/api/update/measurement", json={"confirmed_estimate_usd": "1.00"})
        assert refused.status_code == 409 and github.requests == []
        accepted = client.post("/api/update/measurement", json={"confirmed_estimate_usd": "2.94"})
        assert accepted.status_code == 202
        again = client.post("/api/update/measurement", json={"confirmed_estimate_usd": "2.94"})
        assert again.json()["detail"]["code"] == "MEASUREMENT_RECENTLY_REQUESTED"
        assert client.get("/api/update/measurement").json()["last_dispatch"]["request_id"] == accepted.json()["request_id"]
    request, = github.requests
    assert str(request.url) == "https://api.github.com/repos/owner/repo/actions/workflows/campaign-measure.yml/dispatches"
    assert request.headers["authorization"] == "Bearer workflow-dispatch-only"
    body = json.loads(request.content)
    assert body == {"ref": "main", "inputs": {"confirmed_estimate_usd": "2.94",
                                              "request_id": accepted.json()["request_id"]}}


def test_cooldown_ends_and_rejected_dispatch_is_reported(tmp_path):
    github = GitHub(status=403)
    with _client(tmp_path, github, **CONFIGURED) as client:
        response = client.post("/api/update/measurement", json={"confirmed_estimate_usd": "2.94"})
        assert response.status_code == 502 and response.json()["detail"]["code"] == "MEASUREMENT_DISPATCH_REJECTED"
        service = client.app.state.byul.measurement
        github.status = 204
        assert client.post("/api/update/measurement", json={"confirmed_estimate_usd": "2.94"}).status_code == 202
        service.clock = lambda: datetime.now(UTC) + timedelta(minutes=16)
        assert client.post("/api/update/measurement", json={"confirmed_estimate_usd": "2.94"}).status_code == 202


def test_workflow_takes_the_inputs_the_platform_sends_and_always_stops():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "confirmed_estimate_usd:" in text and "request_id:" in text and "workflow_dispatch:" in text
    assert "MEASURE_ESTIMATE_NOT_CONFIRMED" in text and 'ROUND_UP' in text
    stop = text.index("- name: Stop the instance")
    assert "if: always()" in text[stop:stop + 80]
