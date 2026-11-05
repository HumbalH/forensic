"""Deny by default: every route needs a session unless it is added to `public` here."""

from fastapi import APIRouter, Depends

from app.api.deps import get_principal
from app.api.routes import auth, health

public = APIRouter()
public.include_router(health.router)
public.include_router(auth.public_router)

protected = APIRouter(dependencies=[Depends(get_principal)])
protected.include_router(auth.protected_router)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(public)
api_router.include_router(protected)
