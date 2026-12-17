from fastapi import FastAPI
from sqlalchemy import text

from app.api.routes.auth import router as auth_router
from app.core.config import settings
from app.core.db import engine

app = FastAPI(title=settings.app_name, version="0.1.0")
app.include_router(auth_router)


@app.get("/health")
async def health_check():
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))
    return {"status": "ok", "service": settings.app_name}