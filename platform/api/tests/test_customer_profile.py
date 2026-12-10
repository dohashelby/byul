from test_update_and_store import _env, _policy


def test_customer_platform_rejects_lab_policy_at_save(store_client):
    assert store_client.post("/api/environments", json=_env()).status_code == 201
    policy = _policy()
    policy.setdefault("runtime", {}).setdefault("gateway", {})["profile"] = "zeroday-lab"
    result = store_client.post("/api/policies", json=policy)
    assert result.status_code == 422
    assert result.json()["code"] == "PROFILE_NOT_AVAILABLE"
