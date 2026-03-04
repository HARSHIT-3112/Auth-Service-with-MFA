import pyotp
import qrcode
import qrcode.image.svg
from io import BytesIO
import base64
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from app.models.user import User
from app.services.token_service import create_access_token, create_refresh_token

def generate_mfa_secret() -> str:
    return pyotp.random_base32()

def get_qr_code_url(secret: str, email: str, app_name: str = "AuthService") -> str:
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=email, issuer_name=app_name)

def verify_totp(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)  # allows 30s clock drift

def generate_qr_base64(uri: str) -> str:
    """Generate QR code as base64 image"""
    img = qrcode.make(uri)
    buffer = BytesIO()
    img.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode()

async def setup_mfa(user_id: str, db: AsyncSession):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA already enabled")

    secret = generate_mfa_secret()
    user.mfa_secret = secret
    await db.flush()

    qr_uri = get_qr_code_url(secret, user.email)
    qr_base64 = generate_qr_base64(qr_uri)

    return {
        "secret": secret,
        "qr_code": f"data:image/png;base64,{qr_base64}"
    }

async def verify_and_enable_mfa(user_id: str, code: str, db: AsyncSession):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if not user or not user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA setup not initiated")

    if not verify_totp(user.mfa_secret, code):
        raise HTTPException(status_code=400, detail="Invalid MFA code")

    user.mfa_enabled = True
    await db.flush()
    return {"message": "MFA enabled successfully"}

async def verify_mfa_login(temp_token_payload: dict, code: str, db: AsyncSession):
    user_id = temp_token_payload.get("sub")
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if not user or not user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA not configured")

    if not verify_totp(user.mfa_secret, code):
        raise HTTPException(status_code=401, detail="Invalid MFA code")

    access_token = create_access_token({"sub": user.id})
    refresh_token = create_refresh_token({"sub": user.id})

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer"
    }