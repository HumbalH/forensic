from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.router import api_router
from app.core.config import Settings
from app.core.errors import register_error_handlers
from app.core.http import BodyLimitMiddleware, RequestContextMiddleware
from app.repositories.base import Repository
from app.repositories.postgres import PostgresRepository
from security_engine.rate_limit import ActionRateLimiter, FailureLimiter


def create_app(settings: Settings | None = None, repository: Repository | None = None) -> FastAPI:
    """Build the app. Tests pass in their own settings and repository."""
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        postgres = None
        if repository is None:
            postgres = PostgresRepository(settings.database_url.get_secret_value())
            postgres.open()
            app.state.repository = postgres
        yield
        if postgres is not None:
            postgres.close()

    app = FastAPI(
        title="ForensicVault API",
        version="0.1.0",
        lifespan=lifespan,
        # The API docs list every route, so they are off unless debugging locally.
        docs_url="/docs" if settings.debug else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.debug else None,
    )
    app.state.settings = settings
    app.state.repository = repository
    app.state.login_limiter = FailureLimiter(
        settings.login_max_failures, settings.login_window_seconds
    )
    app.state.login_ip_limiter = FailureLimiter(
        settings.login_ip_max_failures, settings.login_window_seconds
    )
    app.state.action_limiter = ActionRateLimiter(settings.resolved_action_limits())

    register_error_handlers(app)
    # The last one added runs first, so request IDs exist before the body limit runs.
    app.add_middleware(
        BodyLimitMiddleware,
        json_limit=settings.max_json_body_bytes,
        chunk_limit=settings.max_chunk_body_bytes,
    )
    app.add_middleware(RequestContextMiddleware, send_hsts=settings.cookie_secure)
    app.include_router(api_router)
    return app
