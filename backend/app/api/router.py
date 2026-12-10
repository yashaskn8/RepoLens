"""Aggregated API router for RepoLens."""

from fastapi import APIRouter
from app.api.routes import (
    adaptive,
    auth,
    change_analysis,
    deliveries,
    deepresolve,
    findings,
    github_app,
    health,
    jobs,
    operations,
    patches,
    reports,
    repository_chat,
    review_publication,
    scans,
)

api_router = APIRouter()

# Include health and auth routes under /api/v1
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(adaptive.router)
api_router.include_router(scans.router)
api_router.include_router(jobs.router)
api_router.include_router(reports.router)
api_router.include_router(findings.router)
api_router.include_router(deepresolve.router)
api_router.include_router(patches.router)
api_router.include_router(deliveries.router)
api_router.include_router(change_analysis.router)
api_router.include_router(review_publication.router)
api_router.include_router(github_app.router)
api_router.include_router(operations.router)
api_router.include_router(repository_chat.router)
