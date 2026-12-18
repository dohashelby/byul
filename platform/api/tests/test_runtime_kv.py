from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from byul_platform.config import Settings
from byul_platform.main import create_app
from byul_platform.routes.runtime_kv import project
from byul_platform.sources.runtime import RuntimeInvalidResponse
from test_auth import login

PATH = "/api/runtime/kv-reuse"


def sample(**override):
    end = datetime.now(timezone.utc)
    row = dict(request_id="a"*32, recorded_at=end.isoformat(), principal_id="alice", group_id="alpha",
               cache_isolation_applied=False, same_principal_blocks=4, cross_principal_blocks=5,
               source_unknown_blocks=0, reason=None,
               producers=[{"group_id": "alpha", "blocks": 1}, {"group_id": "beta", "blocks": 2},
                          {"group_id": "other", "blocks": 2}])
    return dict(since=(end-timedelta(minutes=30)).isoformat(), until=end.isoformat(),
                items=[row | override], incomplete=False, truncated=False)


def test_group_mapping_and_missing_metadata(monkeypatch):
    monkeypatch.setenv("BYUL_RUNTIME_DEPARTMENTS", '{"alpha":"영업부","beta":"심사부"}')
    mapping = Settings.from_env().runtime_departments
    result = project(sample(), 30, mapping)
    assert not result.incomplete
    item = result.items[0]
    assert item.department == "영업부"
    assert [(p.department, p.blocks) for p in item.producers] == [("영업부", 1), ("심사부", 2), (None, 2)]
    assert "group_id" not in result.model_dump_json()
    unmapped = project(sample(), 30, {})
    assert unmapped.items[0].department is None and unmapped.items[0].producers[0].blocks == 5
    assert project(sample(cache_isolation_applied=None), 30, {}).incomplete
    assert project(sample(reason="producer_unverified", source_unknown_blocks=1), 30, {}).incomplete


@pytest.mark.parametrize("value", ['{"a":"A","a":"B"}', '{"key":1}', '{"key":" "}', '[]', 'invalid'])
def test_invalid_directory(monkeypatch, value):
    monkeypatch.setenv("BYUL_RUNTIME_DEPARTMENTS", value)
    with pytest.raises(ValueError, match="BYUL_RUNTIME_DEPARTMENTS"):
        Settings.from_env()


@pytest.mark.parametrize("fields", [
    {"same_principal_blocks": False}, {"recorded_at": "2000-01-01T00:00:00Z"},
    {"reason": "/private/path"}, {"same_principal_blocks": None}, {"source_unknown_blocks": 1},
    {"cross_principal_blocks": 4}, {"cross_principal_blocks": 16384},
    {"producers": [{"group_id": "bad id", "blocks": 5}]},
])
def test_invalid_evidence(fields):
    with pytest.raises(RuntimeInvalidResponse):
        project(sample(**fields), 30, {})


def test_duplicate_id():
    value = sample()
    value["items"] *= 2
    with pytest.raises(RuntimeInvalidResponse):
        project(value, 30, {})


def test_role_and_missing_credential(tmp_path, example_client):
    assert example_client.get(PATH).status_code == 403
    app = create_app(Settings(login_enabled=True, platform_data_dir=tmp_path, runtime_base_url="http://127.0.0.1:1"))
    with TestClient(app) as client:
        assert client.get(PATH).status_code == 401
        login(client)
        assert client.get(PATH).status_code == 403
        login(client, "reader", app.state.auth.accounts.create("reader", "evidence_exporter"))
        assert client.get(PATH).status_code == 503
        assert client.get(PATH+"?minutes=20").status_code == 422
        assert client.get(PATH+"?minutes=30&minutes=60").status_code == 400
