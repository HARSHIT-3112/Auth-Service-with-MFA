import redis.asyncio as aioredis
from app.config import settings

redis_client = aioredis.from_url(
    settings.REDIS_URL,
    decode_responses=True
)

async def blacklist_token(token: str, expire_seconds: int):
    await redis_client.setex(f"blacklist:{token}", expire_seconds, "1")

async def is_token_blacklisted(token: str) -> bool:
    result = await redis_client.get(f"blacklist:{token}")
    return result is not None

async def set_rate_limit(key: str, limit: int, window: int) -> bool:
    """Returns True if request is allowed, False if rate limited"""
    current = await redis_client.incr(key)
    if current == 1:
        await redis_client.expire(key, window)
    return current <= limit