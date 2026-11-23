"""Deny by default: every route needs a session unless it is added to `public` here."""

from fastapi import APIRouter, Depends

from app.api.deps import get_principal
from app.api.routes import (
    audit,
    auth,
    cases,
    config,
    custody,
    evidence,
    health,
    notes,
    reports,
    users,
)

public = APIRouter()
public.include_router(health.router)
public.include_router(auth.public_router)

protected = APIRouter(dependencies=[Depends(get_principal)])
protected.include_router(auth.protected_router)
protected.include_router(audit.router)
protected.include_router(cases.router)
protected.include_router(evidence.router)
protected.include_router(custody.router)
protected.include_router(notes.router)
protected.include_router(reports.router)
protected.include_router(users.router)
protected.include_router(config.router)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(public)
api_router.include_router(protected)
