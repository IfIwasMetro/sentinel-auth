# Sentinel Auth

An authentication, role-based access control (RBAC), scoped API-key, and rate-limit gateway service built with **FastAPI**, **SQLAlchemy (async)**, **Alembic**, and **PostgreSQL**.

## Key Engineering Decisions

* **Salted Password Hashing & Signed Bearer Tokens**: Passwords use per-user random salts with `hashlib.scrypt`, and access tokens are signed with HMAC-SHA256 and validated for signature integrity and expiration.
* **Hashed API Keys & Scope Enforcement**: API keys are generated with high-entropy tokens, stored only as SHA-256 digests (`key_hash`) alongside a non-secret `key_prefix`, and support explicit scopes and revocation (`is_active` / `revoked_at`).
* **Hierarchical RBAC (`viewer` < `operator` < `admin`)**: Authorization checks enforce both role rank and required scopes cleanly.
* **Row-Locked Rate Limiting (`429` + `Retry-After`)**: Per-subject rate limit buckets are tracked in PostgreSQL with `SELECT ... FOR UPDATE` and return HTTP `429` with a `Retry-After` header when exceeded.

## Setup & Running Locally

1. Create `sentinel_db` in PostgreSQL (`CREATE DATABASE sentinel_db;`).
2. Configure `.env` with `DATABASE_URL`, `SYNC_DATABASE_URL`, and `TOKEN_SECRET_KEY`.
3. Install dependencies and run migrations:
   ```powershell
   uv sync
   .\.venv\Scripts\alembic.exe upgrade head