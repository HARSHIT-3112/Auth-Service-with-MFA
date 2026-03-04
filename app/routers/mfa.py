from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.schemas.auth import MFAVerifyRequest
from app.services.mfa_service import setup_mfa, verify_and_enable_mfa, verify_mfa_login
from app.services.token_service import verify_token

router = APIRouter()

async def get_current_user_id(authorization: str = Header(...)) -> dict:
    """Extract user from Bearer token"""
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization header")
    token = authorization.split(" ")[1]
    payload = verify_token(token, "access")
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return payload

@router.post("/setup")
async def mfa_setup(
    payload: dict = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db)
):
    """Step 1 — generates secret + QR code to scan in Google Authenticator"""
    return await setup_mfa(payload["sub"], db)

@router.post("/enable")
async def mfa_enable(
    data: MFAVerifyRequest,
    payload: dict = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db)
):
    """Step 2 — verify first code from authenticator app to confirm setup"""
    return await verify_and_enable_mfa(payload["sub"], data.code, db)

@router.post("/verify")
async def mfa_verify(
    data: MFAVerifyRequest,
    authorization: str = Header(...)
):
    """Step 3 — used after login when mfa_required: true"""
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid header")
    temp_token = authorization.split(" ")[1]
    payload = verify_token(temp_token, "access")
    if not payload or not payload.get("mfa_required"):
        raise HTTPException(status_code=401, detail="Invalid temp token")
    from app.database import AsyncSessionLocal
    async with AsyncSessionLocal() as db:
        return await verify_mfa_login(payload, data.code, db)
