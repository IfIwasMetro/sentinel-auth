import uuid
from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_api_key,
    hash_api_key,
    hash_password,
    verify_password,
)
from app.models.auth import ApiKey, RateLimitBucket, Role, User

ROLE_RANK: dict[str, int] = {
    Role.VIEWER.value: 1,
    Role.OPERATOR.value: 2,
    Role.ADMIN.value: 3,
}

ROLE_DEFAULT_SCOPES: dict[str, set[str]] = {
    Role.VIEWER.value: {"read"},
    Role.OPERATOR.value: {"read", "write", "execute"},
    Role.ADMIN.value: {"read", "write", "execute", "admin"},
}


class AuthError(Exception):
    def __init__(self, message: str, status_code: int = 401):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class RateLimitExceededError(Exception):
    def __init__(self, retry_after_seconds: int):
        super().__init__("Rate limit exceeded")
        self.retry_after_seconds = retry_after_seconds


async def register_user(
    db: AsyncSession,
    *,
    email: str,
    password: str,
    role: Role = Role.VIEWER,
) -> User:
    normalized_email = email.strip().lower()
    existing = (
        await db.execute(select(User).where(User.email == normalized_email))
    ).scalar_one_or_none()
    if existing is not None:
        raise AuthError("A user with this email already exists", status_code=409)

    user = User(
        email=normalized_email,
        password_hash=hash_password(password),
        role=role.value,
        is_active=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


async def authenticate_user(db: AsyncSession, *, email: str, password: str) -> tuple[str, int, User]:
    normalized_email = email.strip().lower()
    user = (
        await db.execute(select(User).where(User.email == normalized_email))
    ).scalar_one_or_none()
    if user is None or not verify_password(password, user.password_hash):
        raise AuthError("Invalid email or password", status_code=401)
    if not user.is_active:
        raise AuthError("User account is inactive", status_code=403)

    token, expires_in = create_access_token(
        user_id=str(user.id),
        email=user.email,
        role=user.role,
    )
    return token, expires_in, user


async def create_user_api_key(
    db: AsyncSession,
    *,
    user: User,
    name: str,
    scopes: list[str] | None = None,
    rate_limit_requests: int | None = None,
    rate_limit_window_seconds: int | None = None,
) -> tuple[ApiKey, str]:
    raw_key, key_prefix, key_hash = generate_api_key()
    allowed_scopes = scopes if scopes is not None else sorted(ROLE_DEFAULT_SCOPES.get(user.role, {"read"}))

    api_key = ApiKey(
        user_id=user.id,
        name=name,
        key_prefix=key_prefix,
        key_hash=key_hash,
        scopes=allowed_scopes,
        rate_limit_requests=(
            rate_limit_requests if rate_limit_requests is not None else settings.default_rate_limit_requests
        ),
        rate_limit_window_seconds=(
            rate_limit_window_seconds
            if rate_limit_window_seconds is not None
            else settings.default_rate_limit_window_seconds
        ),
        is_active=True,
    )
    db.add(api_key)
    await db.commit()
    await db.refresh(api_key)
    return api_key, raw_key


async def list_user_api_keys(db: AsyncSession, *, user_id: uuid.UUID) -> list[ApiKey]:
    stmt = select(ApiKey).where(ApiKey.user_id == user_id).order_by(ApiKey.created_at.desc())
    return list((await db.execute(stmt)).scalars().all())


async def revoke_api_key(db: AsyncSession, *, key_id: uuid.UUID, actor: User) -> ApiKey | None:
    api_key = await db.get(ApiKey, key_id)
    if api_key is None:
        return None
    if api_key.user_id != actor.id and actor.role != Role.ADMIN.value:
        raise AuthError("Not allowed to revoke another user's API key", status_code=403)

    api_key.is_active = False
    api_key.revoked_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(api_key)
    return api_key


async def _consume_rate_limit(
    db: AsyncSession,
    *,
    subject_key: str,
    limit: int,
    window_seconds: int,
) -> tuple[bool, int, int]:
    """Row-locked fixed-window rate limiter. Returns (allowed, remaining, retry_after_seconds)."""
    now = datetime.now(timezone.utc)
    epoch = int(now.timestamp())
    window_epoch = (epoch // window_seconds) * window_seconds
    window_start = datetime.fromtimestamp(window_epoch, tz=timezone.utc)
    retry_after = max(1, (window_epoch + window_seconds) - epoch)

    stmt = (
        select(RateLimitBucket)
        .where(
            RateLimitBucket.subject_key == subject_key,
            RateLimitBucket.window_start == window_start,
            RateLimitBucket.window_seconds == window_seconds,
        )
        .with_for_update()
    )
    bucket = (await db.execute(stmt)).scalar_one_or_none()

    if bucket is None:
        bucket = RateLimitBucket(
            subject_key=subject_key,
            window_start=window_start,
            window_seconds=window_seconds,
            request_count=1,
        )
        db.add(bucket)
        await db.commit()
        return True, max(0, limit - 1), retry_after

    if bucket.request_count >= limit:
        await db.commit()
        return False, 0, retry_after

    bucket.request_count += 1
    remaining = max(0, limit - bucket.request_count)
    await db.commit()
    return True, remaining, retry_after


async def resolve_credential_subject(
    db: AsyncSession,
    *,
    bearer_token: str | None,
    api_key_header: str | None,
) -> dict:
    raw_api_key = api_key_header or (
        bearer_token if (bearer_token and bearer_token.startswith("sk_live_")) else None
    )

    if raw_api_key:
        digest = hash_api_key(raw_api_key)
        stmt = select(ApiKey).where(ApiKey.key_hash == digest)
        api_key = (await db.execute(stmt)).scalar_one_or_none()
        if api_key is None:
            raise AuthError("Invalid API key", status_code=401)
        if not api_key.is_active or api_key.revoked_at is not None:
            raise AuthError("API key has been revoked", status_code=401)

        user = await db.get(User, api_key.user_id)
        if user is None or not user.is_active:
            raise AuthError("Associated user is inactive", status_code=403)

        return {
            "auth_type": "api_key",
            "subject_key": f"api_key:{api_key.id}",
            "user": user,
            "api_key": api_key,
            "role": user.role,
            "scopes": set(api_key.scopes),
            "rate_limit_requests": api_key.rate_limit_requests,
            "rate_limit_window_seconds": api_key.rate_limit_window_seconds,
        }

    if bearer_token:
        claims = decode_access_token(bearer_token)
        if claims is None:
            raise AuthError("Invalid or expired access token", status_code=401)

        try:
            user_uuid = uuid.UUID(claims["sub"])
        except Exception:
            raise AuthError("Malformed token subject", status_code=401)

        user = await db.get(User, user_uuid)
        if user is None or not user.is_active:
            raise AuthError("User not found or inactive", status_code=401)

        return {
            "auth_type": "bearer",
            "subject_key": f"user:{user.id}",
            "user": user,
            "api_key": None,
            "role": user.role,
            "scopes": ROLE_DEFAULT_SCOPES.get(user.role, {"read"}),
            "rate_limit_requests": settings.default_rate_limit_requests,
            "rate_limit_window_seconds": settings.default_rate_limit_window_seconds,
        }

    raise AuthError("Missing bearer token or API key", status_code=401)


async def authorize_request(
    db: AsyncSession,
    *,
    bearer_token: str | None,
    api_key_header: str | None,
    required_role: Role = Role.VIEWER,
    required_scopes: list[str] | None = None,
) -> dict:
    ctx = await resolve_credential_subject(
        db,
        bearer_token=bearer_token,
        api_key_header=api_key_header,
    )

    allowed, remaining, retry_after = await _consume_rate_limit(
        db,
        subject_key=ctx["subject_key"],
        limit=ctx["rate_limit_requests"],
        window_seconds=ctx["rate_limit_window_seconds"],
    )
    if not allowed:
        raise RateLimitExceededError(retry_after_seconds=retry_after)

    actual_rank = ROLE_RANK.get(ctx["role"], 0)
    needed_rank = ROLE_RANK.get(required_role.value, 0)
    if actual_rank < needed_rank:
        return {
            "allowed": False,
            "reason": f"Role '{ctx['role']}' does not satisfy required role '{required_role.value}'",
            "user_id": ctx["user"].id,
            "email": ctx["user"].email,
            "role": ctx["role"],
            "auth_type": ctx["auth_type"],
            "scopes": sorted(ctx["scopes"]),
            "rate_limit_remaining": remaining,
        }

    needed_scopes = set(required_scopes or [])
    if needed_scopes and not needed_scopes.issubset(ctx["scopes"]):
        missing = sorted(needed_scopes - ctx["scopes"])
        return {
            "allowed": False,
            "reason": f"Missing required scopes: {', '.join(missing)}",
            "user_id": ctx["user"].id,
            "email": ctx["user"].email,
            "role": ctx["role"],
            "auth_type": ctx["auth_type"],
            "scopes": sorted(ctx["scopes"]),
            "rate_limit_remaining": remaining,
        }

    return {
        "allowed": True,
        "reason": None,
        "user_id": ctx["user"].id,
        "email": ctx["user"].email,
        "role": ctx["role"],
        "auth_type": ctx["auth_type"],
        "scopes": sorted(ctx["scopes"]),
        "rate_limit_remaining": remaining,
    }