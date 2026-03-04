from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.schemas.auth import RegisterRequest, LoginRequest, UserResponse, TokenResponse
from app.services.auth_service import register_user, login_user
from app.redis_client import set_rate_limit
from fastapi import HTTPException, status

router = APIRouter()

async def check_rate_limit(request: Request, action: str, limit: int = 5, window: int = 60):
    ip = request.client.host
    key = f"rate:{action}:{ip}"
    allowed = await set_rate_limit(key, limit, window)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many requests. Try again in {window} seconds."
        )

@router.post("/register", response_model=UserResponse, status_code=201)
async def register(
    data: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    await check_rate_limit(request, "register", limit=5, window=60)
    user = await register_user(data, db)
    return user

@router.post("/login")
async def login(
    data: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    await check_rate_limit(request, "login", limit=10, window=60)
    result = await login_user(data, db)
    return result


from app.dependencies import get_current_user
from app.models.user import User

@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user