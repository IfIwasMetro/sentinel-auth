import uuid
from fastapi import APIRouter, Depends, Header, HTTPException, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_db
from app.models.auth import Role, User
from app.schemas.auth import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeyInfo,
    AuthorizeRequest,
    AuthorizeResponse,
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)
from app.services.auth_service import (
    AuthError,
    RateLimitExceededError,
    authenticate_user,
    authorize_request,
    create_user_api_key,
    list_user_api_keys,
    register_user,
    resolve_credential_subject,
    revoke_api_key,
)

router = APIRouter(prefix="/v1", tags=["auth"])


def _extract_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return authorization.strip()


async def _current_user(
    db: AsyncSession,
    authorization: str | None,
    x_api_key: str | None,
) -> User:
    ctx = await resolve_credential_subject(
        db,
        bearer_token=_extract_bearer(authorization),
        api_key_header=x_api_key,
    )
    return ctx["user"]


@router.post("/auth/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest, db: AsyncSession = Depends(get_db)):
    try:
        return await register_user(
            db,
            email=payload.email,
            password=payload.password,
            role=payload.role,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/auth/login", response_model=TokenResponse)
async def login(payload: LoginRequest, db: AsyncSession = Depends(get_db)):
    try:
        token, expires_in, user = await authenticate_user(
            db,
            email=payload.email,
            password=payload.password,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    return TokenResponse(
        access_token=token,
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@router.post("/api-keys", response_model=ApiKeyCreatedResponse, status_code=status.HTTP_201_CREATED)
async def issue_api_key(
    payload: ApiKeyCreateRequest,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
):
    try:
        user = await _current_user(db, authorization, x_api_key)
        api_key, raw_key = await create_user_api_key(
            db,
            user=user,
            name=payload.name,
            scopes=payload.scopes,
            rate_limit_requests=payload.rate_limit_requests,
            rate_limit_window_seconds=payload.rate_limit_window_seconds,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    return ApiKeyCreatedResponse.model_validate(
        {
            **{col.name: getattr(api_key, col.name) for col in api_key.__table__.columns},
            "api_key": raw_key,
        }
    )


@router.get("/api-keys", response_model=list[ApiKeyInfo])
async def get_api_keys(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
):
    try:
        user = await _current_user(db, authorization, x_api_key)
        return await list_user_api_keys(db, user_id=user.id)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)


@router.post("/api-keys/{key_id}/revoke", response_model=ApiKeyInfo)
async def revoke_key(
    key_id: uuid.UUID,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
):
    try:
        user = await _current_user(db, authorization, x_api_key)
        key = await revoke_api_key(db, key_id=key_id, actor=user)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    if key is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    return key


@router.post("/auth/authorize", response_model=AuthorizeResponse)
async def authorize(
    payload: AuthorizeRequest,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
):
    try:
        result = await authorize_request(
            db,
            bearer_token=_extract_bearer(authorization),
            api_key_header=x_api_key,
            required_role=payload.required_role,
            required_scopes=payload.required_scopes,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    except RateLimitExceededError as exc:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(exc.retry_after_seconds)},
            content={
                "detail": "Rate limit exceeded",
                "retry_after_seconds": exc.retry_after_seconds,
            },
        )

    return AuthorizeResponse(**result)
