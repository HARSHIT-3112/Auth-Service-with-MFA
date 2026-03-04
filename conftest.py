import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from unittest.mock import AsyncMock, patch
from app.main import app
from app.database import Base, get_db
from app.config import settings

@pytest_asyncio.fixture(scope="function")
async def client():
    # fresh engine per test
    engine = create_async_engine(settings.DATABASE_URL, echo=False)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

    async def override_get_db():
        async with session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db

    # mock rate limiter so it never blocks tests
    # mock Redis blacklist so it always returns False
    with patch("app.routers.auth.set_rate_limit", new_callable=AsyncMock, return_value=True), \
         patch("app.routers.token.is_token_blacklisted", new_callable=AsyncMock, return_value=False), \
         patch("app.routers.token.blacklist_token", new_callable=AsyncMock, return_value=None), \
         patch("app.dependencies.is_token_blacklisted", new_callable=AsyncMock, return_value=False):

        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test"
        ) as ac:
            yield ac

    app.dependency_overrides.clear()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()