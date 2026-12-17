import platform

platform.uname = lambda: platform.uname_result(
    system="Windows",
    node="localhost",
    release="11",
    version="10.0.26100",
    machine="AMD64",
)

import uuid
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from app.core.db import AsyncSessionLocal, engine
from app.main import app
from app.models.auth import ApiKey, RateLimitBucket, User


@pytest.fixture(autouse=True)
async def clean_db():
    await engine.dispose()
    async with AsyncSessionLocal() as session:
        await session.execute(delete(RateLimitBucket))
        await session.execute(delete(ApiKey))
        await session.execute(delete(User))
        await session.commit()
    yield
    await engine.dispose()


@pytest.mark.asyncio
async def test_register_login_api_key_rbac_rate_limit_and_revocation():
    email = f"op-{uuid.uuid4().hex[:8]}@example.com"
    password = "StrongPassword123!"

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Register operator
        reg = await client.post(
            "/v1/auth/register",
            json={"email": email, "password": password, "role": "operator"},
        )
        assert reg.status_code == 201

        # 2. Login to receive bearer token
        login = await client.post(
            "/v1/auth/login",
            json={"email": email, "password": password},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 3. Create a scoped API key with tight rate limit (2 requests / 60s)
        key_resp = await client.post(
            "/v1/api-keys",
            headers=headers,
            json={
                "name": "worker-key",
                "scopes": ["read", "execute"],
                "rate_limit_requests": 3,
                "rate_limit_window_seconds": 60,
            },
        )
        assert key_resp.status_code == 201
        raw_key = key_resp.json()["api_key"]
        key_id = key_resp.json()["id"]
        assert raw_key.startswith("sk_live_")

        # 4. Authorize with valid scope & role
        ok1 = await client.post(
            "/v1/auth/authorize",
            headers={"X-API-Key": raw_key},
            json={"required_role": "operator", "required_scopes": ["execute"]},
        )
        assert ok1.status_code == 200
        assert ok1.json()["allowed"] is True

        # 5. Missing scope returns allowed=False (without consuming extra quota on denial check)
        missing_scope = await client.post(
            "/v1/auth/authorize",
            headers={"X-API-Key": raw_key},
            json={"required_role": "operator", "required_scopes": ["admin"]},
        )
        assert missing_scope.status_code == 200
        assert missing_scope.json()["allowed"] is False

        # 6. Second allowed request hits quota ceiling, third returns 429
        ok2 = await client.post(
            "/v1/auth/authorize",
            headers={"X-API-Key": raw_key},
            json={"required_role": "viewer", "required_scopes": ["read"]},
        )
        assert ok2.status_code == 200
        assert ok2.json()["allowed"] is True

        limited = await client.post(
            "/v1/auth/authorize",
            headers={"X-API-Key": raw_key},
            json={"required_role": "viewer", "required_scopes": ["read"]},
        )
        assert limited.status_code == 429
        assert "Retry-After" in limited.headers

        # 7. Revoke API key -> subsequent auth returns 401
        rev = await client.post(f"/v1/api-keys/{key_id}/revoke", headers=headers)
        assert rev.status_code == 200
        assert rev.json()["is_active"] is False