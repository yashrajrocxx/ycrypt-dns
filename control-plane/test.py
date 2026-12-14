import asyncio
from database import SessionLocal
from models import User
from sqlalchemy.future import select
from auth import create_access_token
import httpx

async def main():
    async with SessionLocal() as db:
        res = await db.execute(select(User).where(User.email == "yashraj.rocxx@gmail.com"))
        user = res.scalars().first()
        token = create_access_token({"sub": user.id, "is_admin": True})
        
        async with httpx.AsyncClient() as client:
            resp = await client.get("http://127.0.0.1:8000/api/admin/active_devices", headers={"Authorization": f"Bearer {token}"})
            print(resp.status_code)
            print(resp.text)
            
            resp_full = await client.get("http://127.0.0.1:8000/api/admin/full_state", headers={"Authorization": f"Bearer {token}"})
            print(resp_full.status_code)

asyncio.run(main())
