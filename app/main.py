from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from app.config import settings
from app.database import engine, Base
from app.routers import auth, token, mfa

@asynccontextmanager
async def lifespan(app: FastAPI):
    # runs on startup — creates tables
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    # runs on shutdown
    await engine.dispose()

app = FastAPI(
    title=settings.APP_NAME,
    version="1.0.0",
    docs_url="/docs",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=True,
)

# routers
app.include_router(auth.router, prefix="/api/v1/auth", tags=["Auth"])
app.include_router(token.router, prefix="/api/v1/token", tags=["Token"])
app.include_router(mfa.router, prefix="/api/v1/mfa", tags=["MFA"])

@app.get("/health")
async def health():
    return {"status": "ok", "app": settings.APP_NAME}