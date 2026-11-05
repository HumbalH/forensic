from security_engine.credentials import (
    check_password_strength,
    csrf_token_for,
    hash_password,
    hash_session_token,
    new_session_token,
    verify_csrf_token,
    verify_password,
)
from security_engine.rate_limit import FailureLimiter
from security_engine.redaction import REDACTED, fingerprint, redact

SECRET = b"k" * 32


def test_password_round_trip_and_wrong_password():
    encoded = hash_password("correct horse battery")
    assert encoded.startswith("$argon2id$")
    assert "correct horse" not in encoded
    assert verify_password("correct horse battery", encoded)
    assert not verify_password("correct horse batterz", encoded)


def test_same_password_gets_a_different_hash_each_time():
    assert hash_password("same password here") != hash_password("same password here")


def test_corrupt_stored_hash_fails_closed():
    assert not verify_password("anything", "not-a-real-hash")


def test_password_length_rules():
    assert check_password_strength("a" * 12).ok
    assert check_password_strength("a" * 11).rule == "password.too_short"
    assert check_password_strength("a" * 257).rule == "password.too_long"


def test_session_tokens_are_unique_and_stored_hashed():
    token = new_session_token()
    assert token != new_session_token()
    assert len(token) >= 43
    assert token not in hash_session_token(token)
    assert hash_session_token(token) == hash_session_token(token)


def test_csrf_token_is_tied_to_session_and_secret():
    token = csrf_token_for("session-a", SECRET)
    assert verify_csrf_token(token, "session-a", SECRET)
    assert not verify_csrf_token(token, "session-b", SECRET)
    assert not verify_csrf_token(token, "session-a", b"z" * 32)


def test_missing_or_non_ascii_csrf_token_is_rejected_without_error():
    for candidate in (None, "", "tökén"):
        assert not verify_csrf_token(candidate, "session-a", SECRET)


def test_redact_hides_sensitive_keys_at_any_depth():
    cleaned = redact(
        {
            "password": "hunter2",
            "Api-Key": "abc",
            "nested": {"session_token": "abc", "rows": [{"client_secret": "abc", "kept": 1}]},
            "file": "a.png",
        }
    )
    assert cleaned == {
        "password": REDACTED,
        "Api-Key": REDACTED,
        "nested": {"session_token": REDACTED, "rows": [{"client_secret": REDACTED, "kept": 1}]},
        "file": "a.png",
    }


def test_fingerprint_is_stable_and_hides_the_value():
    assert fingerprint("alice") == fingerprint("alice")
    assert "alice" not in fingerprint("alice")


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def test_limiter_blocks_after_limit_then_recovers():
    clock = Clock()
    limiter = FailureLimiter(max_failures=3, window_seconds=60, clock=clock)
    for _ in range(3):
        assert limiter.status("k").allowed
        limiter.record_failure("k")

    blocked = limiter.status("k")
    assert not blocked.allowed and 1 <= blocked.retry_after_seconds <= 61

    clock.now += 61
    assert limiter.status("k").allowed


def test_limiter_keys_are_independent_and_reset_clears():
    limiter = FailureLimiter(max_failures=1, window_seconds=60, clock=Clock())
    limiter.record_failure("a")
    assert not limiter.status("a").allowed
    assert limiter.status("b").allowed
    limiter.reset("a")
    assert limiter.status("a").allowed


def test_limiter_memory_stays_bounded():
    clock = Clock()
    limiter = FailureLimiter(max_failures=1, window_seconds=60, clock=clock, max_tracked_keys=10)
    for number in range(1000):
        limiter.record_failure(f"key-{number}")
    assert len(limiter._failures) <= 10
