import pytest

from byul_platform.sources.checklist_links import link_parts
from byul_platform.sources.runtime_events import record_from_request_summary


@pytest.mark.parametrize("check,result,status,reason,rule", [
    ("LIF-07", "ERROR", 503, "TARGET_UNAVAILABLE", "target_registration"),
    ("LIF-03", "DENIED", 429, "RATE_LIMIT", "group_rate_limit"),
    ("LIF-03", "DENIED", 429, "RATE_LIMIT", "group_token_budget"),
    ("LIF-03", "DENIED", 429, "CONCURRENCY_LIMIT", "group_max_concurrent"),
    ("LIF-03", "DENIED", 429, "RATE_LIMIT", "principal_rate_limit"),
    ("LIF-03", "DENIED", 429, "RATE_LIMIT", "principal_token_budget"),
    ("LIF-03", "DENIED", 429, "CONCURRENCY_LIMIT", "principal_max_concurrent"),
    ("LIF-03", "DENIED", 429, "CONCURRENCY_LIMIT", "fair_queue_timeout"),
    ("LIF-03", "DENIED", 429, "CONCURRENCY_LIMIT", "fair_queue_full"),
    ("LIF-10", "ERROR", 499, "CLIENT_DISCONNECTED", None),
    ("LIF-10", "ERROR", 200, "ENGINE_ABORTED", None),
])
def test_qualified_events(check, result, status, reason, rule):
    stream = check == "LIF-10"
    view = dict(request_id="b"*32, result=result, http_status=status, reason_code=reason,
                rule_id=rule, stream=stream, final_outcome=reason.lower() if stream else reason,
                delivery=dict(attempted=stream, response="failed" if stream else "none",
                              error_code=reason if stream else None))

    def links(**updates):
        return link_parts(record_from_request_summary(view | updates), "gateway")[0]

    assert check in links()
    assert check not in links(result="INCOMPLETE")
    assert check not in links(reason_code="OTHER")
    assert check not in links(delivery={"attempted": not stream})
    assert check not in links(request_id="")
    assert "REQ-12" not in links()
