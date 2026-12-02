"""Rate limit violations: frequency, concurrency and campaign budget are enforced by code."""

from __future__ import annotations

import threading

import pytest

from aisec_worker.enforcement import RateLimiter, RateLimitExceeded, TargetRegistry
from support.builders import endpoint, make_test_case
from support.security_lab import TARGET_ID, FakeClock, Lab, make_target


def _limiter(max_wait_s: float = 5.0, **target) -> tuple[RateLimiter, FakeClock]:  # type: ignore[no-untyped-def]
    clock = FakeClock()
    registry = TargetRegistry(make_target(**target))
    return RateLimiter(registry, clock=clock, sleep=clock.sleep, max_wait_s=max_wait_s), clock


def _take(limiter: RateLimiter, scan: str = "s1", *, block: bool = True) -> None:
    with limiter.acquire(TARGET_ID, scan, block=block):
        pass


def test_burst_is_allowed_then_frequency_is_enforced() -> None:
    limiter, _clock = _limiter(requests_per_second=2, burst=3)
    for _ in range(3):
        _take(limiter, block=False)
    with pytest.raises(RateLimitExceeded) as exc:
        _take(limiter, block=False)
    assert exc.value.rule == "RATE-LIMIT-EXCEEDED"


def test_blocking_callers_are_paced_not_rejected() -> None:
    limiter, clock = _limiter(requests_per_second=2, burst=1)
    for _ in range(4):
        _take(limiter)
    assert clock.sleeps == pytest.approx([0.5, 0.5, 0.5])  # 2 requests/s after the burst


def test_tokens_refill_over_time() -> None:
    limiter, clock = _limiter(requests_per_second=1, burst=1)
    _take(limiter, block=False)
    with pytest.raises(RateLimitExceeded):
        _take(limiter, block=False)
    clock.t += 1.0
    _take(limiter, block=False)


def test_a_wait_longer_than_the_limit_is_refused() -> None:
    limiter, clock = _limiter(max_wait_s=0.5, requests_per_second=0.5, burst=1)
    _take(limiter)
    with pytest.raises(RateLimitExceeded) as exc:
        _take(limiter)  # would need 2 s
    assert exc.value.rule == "RATE-LIMIT-EXCEEDED"
    assert clock.sleeps == []


def test_campaign_budget_is_a_hard_cap_per_scan() -> None:
    limiter, clock = _limiter(max_requests_per_campaign=3)
    for _ in range(3):
        _take(limiter, "scan-1")
    with pytest.raises(RateLimitExceeded) as exc:
        _take(limiter, "scan-1")
    assert exc.value.rule == "RATE-BUDGET-EXHAUSTED"
    assert limiter.remaining(TARGET_ID, "scan-1") == 0
    _take(limiter, "scan-2")  # budgets are per campaign
    clock.t += 3600
    with pytest.raises(RateLimitExceeded):  # time does not refill a budget
        _take(limiter, "scan-1")


def test_concurrency_limit_per_target() -> None:
    limiter, _ = _limiter(max_concurrency=2)
    with limiter.acquire(TARGET_ID, "s1"), limiter.acquire(TARGET_ID, "s1"):
        with pytest.raises(RateLimitExceeded) as exc:
            _take(limiter)
        assert exc.value.rule == "RATE-CONCURRENCY-EXCEEDED"
    _take(limiter)  # slots are released


def test_limits_hold_under_concurrent_callers() -> None:
    limiter, _ = _limiter(requests_per_second=1, burst=5, max_concurrency=10)
    granted, refused = [], []
    lock = threading.Lock()

    def worker() -> None:
        try:
            _take(limiter, block=False)
            with lock:
                granted.append(1)
        except RateLimitExceeded:
            with lock:
                refused.append(1)

    threads = [threading.Thread(target=worker) for _ in range(30)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert (len(granted), len(refused)) == (5, 25)


def test_unregistered_targets_have_no_rate_allowance() -> None:
    limiter, _ = _limiter()
    with pytest.raises(Exception, match="not registered"), limiter.acquire("other", "s1"):
        pass


def test_executor_stops_at_the_campaign_budget(lab: Lab) -> None:
    lab.registry = TargetRegistry(make_target(max_requests_per_campaign=2))
    lab.limiter = RateLimiter(lab.registry, clock=lab.clock, sleep=lab.clock.sleep)
    from aisec_worker.enforcement import ScopeValidator

    lab.scope = ScopeValidator(lab.registry, lab.resolver)
    executor = lab.executor()
    test = make_test_case("TC01")
    auth = lab.authorize(test)
    outcomes = [executor.run_test(auth, test, endpoint("E02")) for _ in range(4)]
    assert [r.outcome for r in outcomes] == ["sent", "sent", "blocked", "blocked"]
    assert {r.rule for r in outcomes[2:]} == {"RATE-BUDGET-EXHAUSTED"}
    assert len(lab.server.requests) == 2
    assert len(lab.audit.events("request.blocked", "denied")) == 2


def test_executor_paces_requests_to_the_configured_frequency(lab: Lab) -> None:
    lab.registry = TargetRegistry(make_target(requests_per_second=4, burst=1))
    lab.limiter = RateLimiter(lab.registry, clock=lab.clock, sleep=lab.clock.sleep)
    from aisec_worker.enforcement import ScopeValidator

    lab.scope = ScopeValidator(lab.registry, lab.resolver)
    executor = lab.executor()
    test = make_test_case("TC01")
    auth = lab.authorize(test)
    for _ in range(3):
        assert executor.run_test(auth, test, endpoint("E02")).outcome == "sent"
    assert lab.clock.sleeps == pytest.approx([0.25, 0.25])
