"""Per-user rate limits on sensitive actions."""

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.config import Settings
from app.main import create_app
from security_engine.rate_limit import DEFAULT_ACTION_LIMITS, ActionRateLimiter
from tests.conftest import CASE_ID, PASSWORD

REPORT = f"/api/v1/cases/{CASE_ID}/report"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# --- Engine -------------------------------------------------------------------------


def test_limiter_allows_the_budget_then_refuses_with_retry_after():
    clock = FakeClock()
    limiter = ActionRateLimiter({"report.export": (3, 60)}, clock=clock)

    assert [limiter.hit("report.export", "u1").allowed for _ in range(3)] == [True] * 3
    clock.now += 10
    refused = limiter.hit("report.export", "u1")

    assert refused.allowed is False
    assert refused.rule == "rate_limit.exceeded"
    assert refused.retry_after_seconds == 51  # oldest hit leaves the window at +60
    assert refused.first_refusal is True
    assert limiter.hit("report.export", "u1").first_refusal is False


def test_limiter_is_per_user_and_per_action():
    limiter = ActionRateLimiter({"a.x": (1, 60), "b.y": (1, 60)}, clock=FakeClock())
    assert limiter.hit("a.x", "u1").allowed
    assert not limiter.hit("a.x", "u1").allowed
    assert limiter.hit("a.x", "u2").allowed
    assert limiter.hit("b.y", "u1").allowed


def test_limiter_recovers_after_the_window_and_logs_the_next_burst_again():
    clock = FakeClock()
    limiter = ActionRateLimiter({"a.x": (1, 60)}, clock=clock)
    limiter.hit("a.x", "u1")
    assert limiter.hit("a.x", "u1").first_refusal is True
    clock.now += 61

    assert limiter.hit("a.x", "u1").allowed is True
    assert limiter.hit("a.x", "u1").first_refusal is True


def test_refused_requests_do_not_extend_the_block():
    clock = FakeClock()
    limiter = ActionRateLimiter({"a.x": (1, 60)}, clock=clock)
    limiter.hit("a.x", "u1")
    for _ in range(50):
        clock.now += 1
        limiter.hit("a.x", "u1")
    clock.now += 10  # 60 s after the only allowed hit
    assert limiter.hit("a.x", "u1").allowed is True


def test_unlimited_actions_always_pass():
    assert ActionRateLimiter({}).hit("anything", "u1").allowed is True


def test_limiter_rejects_nonsense_limits():
    with pytest.raises(ValueError):
        ActionRateLimiter({"a.x": (0, 60)})


def test_memory_stays_bounded():
    limiter = ActionRateLimiter({"a.x": (5, 60)}, clock=FakeClock(), max_tracked_keys=100)
    for user in range(1000):
        limiter.hit("a.x", f"u{user}")
    assert len(limiter._hits) <= 100


# --- Settings -----------------------------------------------------------------------


def _settings(**overrides):
    return Settings(
        _env_file=None,
        database_url="postgresql://unused",
        csrf_secret="t" * 40,
        cookie_secure=True,
        **overrides,
    )


def test_overrides_change_the_count_but_keep_the_window():
    limits = _settings(action_rate_limits={"report.export": 2}).resolved_action_limits()
    assert limits["report.export"] == (2, DEFAULT_ACTION_LIMITS["report.export"][1])
    assert limits["evidence.verify"] == DEFAULT_ACTION_LIMITS["evidence.verify"]


def test_unknown_or_zero_overrides_are_refused_at_startup():
    with pytest.raises(ValidationError):
        _settings(action_rate_limits={"report.exprot": 2})
    with pytest.raises(ValidationError):
        _settings(action_rate_limits={"report.export": 0})


def test_limits_can_be_switched_off():
    assert _settings(action_rate_limits_enabled=False).resolved_action_limits() == {}


# --- API ----------------------------------------------------------------------------


@pytest.fixture
def limited_login(repository):
    app = create_app(_settings(action_rate_limits={"report.export": 2}), repository)

    def _login(username):
        client = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
        response = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
        assert response.status_code == 200, response.text
        client.headers["X-CSRF-Token"] = response.json()["csrf_token"]
        return client

    return _login


def test_sensitive_action_returns_429_with_retry_after_and_logs_once(limited_login, repository):
    analyst = limited_login("analyst1")
    assert [analyst.get(REPORT).status_code for _ in range(2)] == [200, 200]

    first = analyst.get(REPORT)
    second = analyst.get(REPORT)

    assert first.status_code == second.status_code == 429
    body = first.json()["error"]
    assert body["code"] == "RATE_LIMITED"
    assert "Try again in" in body["message"]
    assert int(first.headers["Retry-After"]) >= 1
    logged = [e for e in repository.audit if e["action"] == "rate_limit.exceeded"]
    assert len(logged) == 1
    assert logged[0]["outcome"] == "denied"
    assert logged[0]["rule"] == "rate_limit.exceeded"
    assert logged[0]["details"]["limited_action"] == "report.export"
    assert logged[0]["target_id"] == str(CASE_ID)


def test_one_users_burst_does_not_block_another(limited_login):
    analyst = limited_login("analyst1")
    for _ in range(3):
        analyst.get(REPORT)
    assert limited_login("admin1").get(REPORT).status_code == 200


def test_denied_requests_get_403_and_do_not_spend_the_budget(limited_login):
    viewer = limited_login("viewer1")
    assert [viewer.get(REPORT).status_code for _ in range(5)] == [403] * 5


def test_every_rate_limited_action_is_wired_to_a_route():
    import pathlib
    import re

    routes = pathlib.Path(__file__).resolve().parents[1] / "app" / "api" / "routes"
    wired = set()
    for path in routes.glob("*.py"):
        wired |= set(re.findall(r'rate_limit="([a-z_.]+)"', path.read_text()))
    assert wired == set(DEFAULT_ACTION_LIMITS)
