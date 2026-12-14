import asyncio
import jwt
import httpx
from datetime import datetime, timedelta, timezone

SECRET_KEY = "ycrypt_super_secret_key_for_poc!"
ALGORITHM = "HS256"

# create token for admin user
to_encode = {"sub": "yashraj.rocxx@gmail.com", "is_admin": True, "exp": datetime.now(timezone.utc) + timedelta(minutes=60)}
token = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

async def main():
    async with httpx.AsyncClient() as client:
        resp = await client.get("http://127.0.0.1:8000/api/admin/active_devices", headers={"Authorization": f"Bearer {token}"})
        print(resp.status_code, resp.text)

asyncio.run(main())
