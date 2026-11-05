import pytest
from pydantic import ValidationError

from app.core.config import Settings


def _build(**overrides):
    values = {"database_url": "postgresql://x", "csrf_secret": "s" * 32, **overrides}
    return Settings(_env_file=None, **values)


def test_secure_defaults():
    settings = _build()
    assert settings.cookie_secure is True
    assert settings.debug is False


@pytest.mark.parametrize("secret", ["", "short", "CHANGE_ME"])
def test_weak_csrf_secret_stops_startup(secret):
    with pytest.raises(ValidationError):
        _build(csrf_secret=secret)


def test_missing_secrets_stop_startup(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("CSRF_SECRET", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_secrets_do_not_appear_in_repr():
    settings = _build(database_url="postgresql://user:hunter2@host/db", csrf_secret="z" * 40)
    assert "hunter2" not in repr(settings)
    assert "z" * 40 not in repr(settings)
