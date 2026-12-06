"""Read-only adaptive registry status for the authenticated owner."""
from fastapi import APIRouter, Depends, Response

from app.adaptive.registry_status import registry_status
from app.api.dependencies import get_current_user
from app.core.config import get_settings
from app.schemas.auth import CurrentUser

router = APIRouter(prefix="/adaptive", tags=["Adaptive"])


@router.get("/registry")
def get_registry_status(response: Response, current_user: CurrentUser = Depends(get_current_user)):
    response.headers["Cache-Control"] = "no-store"
    settings = get_settings()
    return registry_status(directory=settings.ADAPTIVE_REGISTRY_DIRECTORY,
        checkpoint_directory=settings.ADAPTIVE_CHECKPOINT_DIRECTORY,
        require_external_checkpoint=settings.is_production,
        owner_user_id=current_user.id)
