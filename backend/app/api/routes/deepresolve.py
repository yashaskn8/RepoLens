"""Explicitly opt-in, development-only DeepResolve preview API."""
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.agent_runtime.deepresolve_authority import AuthorityUnavailable
from app.artifacts.registry import ArtifactRegistryError
from app.artifacts.store import ArtifactStoreError
from app.api.dependencies import get_current_user
from app.core.config import get_settings
from app.core.database import get_db
from app.schemas.auth import CurrentUser
from app.services.authorization_service import get_owned_finding_or_404, get_owned_scan_or_404
from app.services.deepresolve_service import inspect_finding
from app.services.source_review import causal_investigation_allowed

router = APIRouter(prefix="/deepresolve", tags=["DeepResolve preview"])


@router.get("/{finding_id}")
def get_investigation(finding_id: UUID, response: Response,
                      current_user: CurrentUser = Depends(get_current_user),
                      db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    if not causal_investigation_allowed(settings):
        raise HTTPException(status_code=404, detail="DeepResolve preview is unavailable.")
    response.headers["Cache-Control"] = "private, no-store"
    finding = get_owned_finding_or_404(db, str(finding_id), current_user)
    scan = get_owned_scan_or_404(db, finding.scan_id, current_user)
    try:
        return inspect_finding(db, finding=finding, scan=scan, tenant=current_user.id)
    except (AuthorityUnavailable, ArtifactRegistryError, ArtifactStoreError, OSError,
            ValueError, TypeError, KeyError, RecursionError) as exc:
        raise HTTPException(status_code=409, detail="Canonical investigation evidence is unavailable or unsupported.") from exc
