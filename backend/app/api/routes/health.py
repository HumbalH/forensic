from fastapi import APIRouter

from app.api.deps import RepositoryDep

router = APIRouter(prefix="/health", tags=["health"])


@router.get("")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready")
def readiness(repository: RepositoryDep) -> dict[str, str]:
    repository.ping()
    return {"status": "ready"}
