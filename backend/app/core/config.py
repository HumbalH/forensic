"""Settings, read from the environment or backend/.env.

The secrets have no defaults, so a missing one stops the server from starting
rather than letting it run with something guessable.
"""

from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=_ENV_FILE, extra="ignore")

    database_url: SecretStr
    csrf_secret: SecretStr

    cookie_secure: bool = True
    debug: bool = False

    session_ttl_minutes: int = Field(default=60, ge=1, le=24 * 60)
    login_max_failures: int = Field(default=5, ge=1)
    login_window_seconds: int = Field(default=300, ge=1)
    # Failures from one address across all usernames. Stops password spraying (one
    # common password tried against many accounts), which the per-account limit misses.
    login_ip_max_failures: int = Field(default=20, ge=1)
    max_json_body_bytes: int = Field(default=1024 * 1024, ge=1024)
    max_chunk_body_bytes: int = Field(default=8 * 1024 * 1024, ge=1024)

    # Per-user limits on sensitive actions (security_engine/rate_limit.py). Override a
    # budget with JSON, e.g. ACTION_RATE_LIMITS='{"evidence.verify": 5}', which keeps
    # that action's window and changes how many requests fit in it.
    action_rate_limits_enabled: bool = True
    action_rate_limits: dict[str, int] = Field(default_factory=dict)

    @field_validator("action_rate_limits")
    @classmethod
    def rate_limits_are_known(cls, value: dict[str, int]) -> dict[str, int]:
        from security_engine.rate_limit import DEFAULT_ACTION_LIMITS

        unknown = sorted(set(value) - set(DEFAULT_ACTION_LIMITS))
        if unknown:
            raise ValueError(f"unknown rate-limited actions: {', '.join(unknown)}")
        if any(count < 1 for count in value.values()):
            raise ValueError("each rate limit must allow at least 1 request")
        return value

    def resolved_action_limits(self) -> dict[str, tuple[int, int]]:
        from security_engine.rate_limit import DEFAULT_ACTION_LIMITS

        if not self.action_rate_limits_enabled:
            return {}
        return {
            action: (self.action_rate_limits.get(action, count), window)
            for action, (count, window) in DEFAULT_ACTION_LIMITS.items()
        }

    @field_validator("csrf_secret")
    @classmethod
    def csrf_secret_is_strong(cls, value: SecretStr) -> SecretStr:
        secret = value.get_secret_value()
        if len(secret) < 32 or secret == "CHANGE_ME":
            raise ValueError("CSRF_SECRET must be a random value of at least 32 characters")
        return value
