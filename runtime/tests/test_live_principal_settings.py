import json
from dataclasses import replace
import pytest
from serving_runtime.gateway.auth import Principal, PrincipalRateLimit, _parse
from serving_runtime.gateway.rate_limit import PrincipalRateLimiter
from test_mvp_auth import auth_document
from test_tool_job_roles_gateway import gateway


def test_live_grants_and_output_limit(gateway):
    path = gateway.tmp_path / "auth.json"
    cfg = json.loads(path.read_text())
    user = next(u for u in cfg["principals"] if u["principal_id"] == "support")
    assert gateway.post("support", "product_lookup")[0] == 200
    user.update(allowed_tools=["consultation_lookup"], max_output_tokens=8)
    path.write_text(json.dumps(cfg))
    assert gateway.post("support", "product_lookup")[0] == 403
    assert gateway.post("support", "consultation_lookup")[0] == 200
    user.update(max_output_tokens=7)
    path.write_text(json.dumps(cfg))
    assert gateway.post("support", "consultation_lookup")[0] == 403
    user.update(allowed_tools=[], max_output_tokens=32)
    path.write_text(json.dumps(cfg))
    assert gateway.post("support", "consultation_lookup")[0] == 403
    user.update(allowed_tools=["credit_review_lookup"])
    path.write_text(json.dumps(cfg))
    assert gateway.post("support", "credit_review_lookup")[0] == 403
    assert len(gateway.received) == 2


@pytest.mark.parametrize("bad", [{"max_output_tokens": True}, {"max_output_tokens": 0},
                                  {"allowed_tools": None}, {"allowed_tools": ["x", "x"]}])
def test_reject_invalid_override(bad):
    doc = auth_document()
    doc["principals"][0].update(bad)
    with pytest.raises(ValueError):
        _parse(doc)


def test_lowering_concurrency_includes_existing_requests():
    limiter = PrincipalRateLimiter()
    old = Principal("person", ("inference",), "")
    new = replace(old, rate_limit=PrincipalRateLimit(60, 5, max_concurrent=1))
    assert limiter.admit_request(old, lambda: True).admitted
    assert not limiter.admit_request(new, lambda: True).admitted
    limiter.release(old)
    assert limiter.admit_request(new, lambda: True).admitted
    limiter.release(new)
    assert limiter.status()["in_flight"] == {}
