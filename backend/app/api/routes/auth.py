"""Authentication endpoints for registration, login, session inspection, and logout."""

import logging
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.a2a.auth import extract_bearer_token
from app.api.dependencies import get_current_user, get_db, verify_csrf
from app.core.config import Settings, get_settings
from app.models.user import UserModel
from app.schemas.auth import A2ATokenResponse, CurrentUser, UserLoginRequest, UserRegisterRequest, UserResponse
from app.services.auth_service import (
    AuthCapacityError,
    AccountDisabledError,
    AuthError,
    AuthService,
    DuplicateEmailError,
    InvalidCredentialsError,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: UserRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserResponse:
    """Register a new user account with USER role.

    Always creates accounts with USER role. Request body cannot elevate privileges.
    """
    auth_service = AuthService(db, settings)
    try:
        user = auth_service.register_user(
            email=payload.email,
            password=payload.password,
            request_id=getattr(request.state, "request_id", None),
        )
    except DuplicateEmailError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "DUPLICATE_EMAIL", "message": "An account with this email already exists"},
        )
    except AuthCapacityError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error_code": "AUTH_CAPACITY_EXHAUSTED", "message": "Authentication is temporarily busy"},
            headers={"Retry-After": "1"},
        )
    except Exception as exc:
        logger.error("Registration failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error_code": "REGISTRATION_FAILED", "message": "Failed to create account"},
        )

    return UserResponse.model_validate(user)


def _authenticate_credentials_or_401(
    auth_service: AuthService,
    payload: UserLoginRequest,
    *,
    request_id: str | None,
) -> tuple[UserModel, str, str, object]:
    """Authenticate email/password and mint a durable session with uniform HTTP errors."""
    try:
        user = auth_service.authenticate_user(
            email=payload.email,
            password=payload.password,
            request_id=request_id,
        )
        raw_session_token, raw_csrf_token, session = auth_service.create_session(user, request_id=request_id)
        return user, raw_session_token, raw_csrf_token, session
    except InvalidCredentialsError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error_code": "INVALID_CREDENTIALS", "message": "Invalid email or password"},
        )
    except AccountDisabledError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error_code": "ACCOUNT_DISABLED", "message": "Account is disabled"},
        )
    except AuthCapacityError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error_code": "AUTH_CAPACITY_EXHAUSTED", "message": "Authentication is temporarily busy"},
            headers={"Retry-After": "1"},
        )
    except AuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error_code": exc.error_code, "message": exc.message},
        )


@router.post("/login", response_model=UserResponse)
def login(
    payload: UserLoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserResponse:
    """Authenticate with email and password, establishing an opaque server-side session.

    Sets HttpOnly session cookie and client-accessible CSRF cookie only after DB commit succeeds.
    """
    auth_service = AuthService(db, settings)
    request_id = getattr(request.state, "request_id", None)
    user, raw_session_token, raw_csrf_token, _session = _authenticate_credentials_or_401(
        auth_service,
        payload,
        request_id=request_id,
    )

    # Set secure HttpOnly session cookie
    response.set_cookie(
        key=settings.AUTH_COOKIE_NAME,
        value=raw_session_token,
        max_age=settings.AUTH_SESSION_TTL_SECONDS,
        httponly=True,
        secure=settings.AUTH_COOKIE_SECURE,
        samesite=settings.AUTH_COOKIE_SAMESITE,
        domain=settings.AUTH_COOKIE_DOMAIN,
        path="/",
    )

    # Set client-accessible CSRF token cookie
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=raw_csrf_token,
        max_age=settings.AUTH_SESSION_TTL_SECONDS,
        httponly=False,
        secure=settings.AUTH_COOKIE_SECURE,
        samesite=settings.AUTH_COOKIE_SAMESITE,
        domain=settings.CSRF_COOKIE_DOMAIN,
        path="/",
    )

    return UserResponse.model_validate(user)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    current_user: CurrentUser = Depends(get_current_user),
    _csrf: None = Depends(verify_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    """Revoke the current user session and clear authentication cookies."""
    raw_session_token = request.cookies.get(settings.AUTH_COOKIE_NAME)
    if raw_session_token:
        auth_service = AuthService(db, settings)
        auth_service.revoke_session(
            raw_session_token,
            request_id=getattr(request.state, "request_id", None),
        )

    response.delete_cookie(
        key=settings.AUTH_COOKIE_NAME,
        domain=settings.AUTH_COOKIE_DOMAIN,
        path="/",
    )
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        domain=settings.CSRF_COOKIE_DOMAIN,
        path="/",
    )

    return {"message": "Logged out successfully"}


@router.post("/a2a-token", response_model=A2ATokenResponse)
def issue_a2a_bearer_token(
    payload: UserLoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> A2ATokenResponse:
    """Issue a revocable opaque Bearer session token for programmatic A2A clients."""
    auth_service = AuthService(db, settings)
    request_id = getattr(request.state, "request_id", None)
    user, raw_session_token, _csrf_token, _session = _authenticate_credentials_or_401(
        auth_service,
        payload,
        request_id=request_id,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return A2ATokenResponse(
        access_token=raw_session_token,
        token_type="Bearer",
        expires_in=settings.AUTH_SESSION_TTL_SECONDS,
        user=UserResponse.model_validate(user),
    )


@router.post("/a2a-token/revoke")
def revoke_a2a_bearer_token(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    """Revoke the Bearer session token presented in the Authorization header."""
    raw_token = extract_bearer_token(request)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error_code": "AUTH_REQUIRED", "message": "Bearer token is required"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    auth_service = AuthService(db, settings)
    try:
        auth_service.validate_session(raw_token)
    except AuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error_code": exc.error_code, "message": exc.message},
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    auth_service.revoke_session(
        raw_token,
        request_id=getattr(request.state, "request_id", None),
    )
    return {"message": "A2A token revoked"}


@router.get("/me", response_model=UserResponse)
def get_me(
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserResponse:
    """Return the profile of the currently authenticated user."""
    user = db.query(UserModel).filter(UserModel.id == current_user.id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "USER_NOT_FOUND", "message": "User record not found"},
        )
    return UserResponse.model_validate(user)
