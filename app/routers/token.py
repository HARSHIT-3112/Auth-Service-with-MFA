from fastapi import APIRouter, HTTPException, status
from app.schemas.auth import RefreshRequest, TokenResponse
from app.services.token_service import verify_token, create_access_token, create_refresh_token
from app.redis_client import is_token_blacklisted, blacklist_token
from app.config import settings

router = APIRouter()

@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(data: RefreshRequest):
    if await is_token_blacklisted(data.refresh_token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token revoked")

    payload = verify_token(data.refresh_token, "refresh")
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    # blacklist old refresh token (rotation)
    await blacklist_token(
        data.refresh_token,
        expire_seconds=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    )

    # issue new tokens
    new_access = create_access_token({"sub": payload["sub"]})
    new_refresh = create_refresh_token({"sub": payload["sub"]})  # ← fixed

    return {
        "access_token": new_access,
        "refresh_token": new_refresh,
        "token_type": "bearer"
    }

@router.post("/logout")
async def logout(data: RefreshRequest):
    if await is_token_blacklisted(data.refresh_token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Already logged out")

    payload = verify_token(data.refresh_token, "refresh")
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    await blacklist_token(
        data.refresh_token,
        expire_seconds=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    )
    return {"message": "Logged out successfully"}