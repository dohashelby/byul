from serving_runtime.gateway.auth import Principal, PrincipalRateLimit
from serving_runtime.gateway.fair_queue import FairSlotPool, REFUSED_QUEUE_TIMEOUT
from serving_runtime.gateway.rate_limit import PrincipalRateLimiter, REASON_PRINCIPAL_CONCURRENCY
from serving_runtime.gateway.request_timing import RequestTiming, RequestTimings, current_request_timing


def test_gateway_timing_evicts_old_requests():
    timings = RequestTimings(capacity=2)
    traces = {request_id: RequestTiming() for request_id in ("one", "two", "three")}
    for request_id, trace in traces.items():
        timings.remember(request_id, trace)
    assert timings.lookup("one") is None
    assert timings.lookup("two") == traces["two"].document()
    assert timings.lookup("three") == traces["three"].document()


def test_fair_timeout_records_occupancy_before_abandoning_waiter():
    pool = FairSlotPool(1, wait_s=0.005)
    assert pool.acquire_fair("holding") is True
    timing = RequestTiming()
    token = current_request_timing.set(timing)
    try:
        assert pool.acquire_fair("waiting") == REFUSED_QUEUE_TIMEOUT
    finally:
        current_request_timing.reset(token)
        pool.release()

    assert timing.gateway_slot == {"in_flight_before": 1, "limit": 1, "waiting": 1, "granted": False}
    assert "gateway_slot_decided" in timing.offsets_ns
    assert "gateway_slot_released" not in timing.offsets_ns


def test_principal_refusal_records_its_count_without_claiming_a_gateway_slot():
    principal = Principal("one", ("inference",), "", rate_limit=PrincipalRateLimit(120, 2, max_concurrent=1))
    limiter = PrincipalRateLimiter()
    assert limiter.admit_request(principal, lambda: True).admitted
    timing = RequestTiming()
    token = current_request_timing.set(timing)
    try:
        admission = limiter.admit_request(principal, lambda: True)
        assert not admission.admitted
        assert admission.reason == REASON_PRINCIPAL_CONCURRENCY
    finally:
        current_request_timing.reset(token)
        limiter.release(principal)

    assert timing.principal_limit == {"in_flight_before": 1, "limit": 1}
    assert timing.gateway_slot is None
    assert "principal_slot_released" not in timing.offsets_ns
