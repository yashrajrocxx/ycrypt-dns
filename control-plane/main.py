import os
from fastapi import FastAPI, Depends, HTTPException, Header, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from contextlib import asynccontextmanager
import uuid
import aiohttp

import schemas, auth
from database import engine, Base, init_db, get_db
from models import Profile, CustomOverride, User, Device
from compiler import start_background_sync

PIPE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "storage", "ycrypt_sync.fifo")

@asynccontextmanager
async def lifespan(app: FastAPI):
    global http_client
    http_client = aiohttp.ClientSession()
    # Initialize the database
    await init_db()
    
    # Seed admin user
    from database import SessionLocal
    from auth import get_password_hash
    async with SessionLocal() as db:
        result = await db.execute(select(User).where(User.email == "yashraj.rocxx@gmail.com"))
        admin_user = result.scalars().first()
        if not admin_user:
            admin_id = str(uuid.uuid4())
            new_admin = User(
                id=admin_id,
                email="yashraj.rocxx@gmail.com",
                hashed_password=get_password_hash("DEXY.y@11"),
                is_admin=True
            )
            db.add(new_admin)
            
            # Create the default profile with ID explicitly set to the email
            admin_profile = Profile(
                id="yashraj.rocxx@gmail.com",
                user_id=admin_id,
                name="Admin Default Profile",
                category_bitmask=127 # Enable all filters by default for admin
            )
            db.add(admin_profile)
            await db.commit()
            
    # Ensure named pipe exists
    os.makedirs(os.path.dirname(PIPE_PATH), exist_ok=True)
    if not os.path.exists(PIPE_PATH):
        os.mkfifo(PIPE_PATH)
        
    # Start the blocklist download/sync asynchronously
    start_background_sync()
    
    yield
    
    await http_client.close()

app = FastAPI(title="ycrypt Control Plane", lifespan=lifespan)

# Mount templates (formerly frontend)
templates_dir = os.path.join(os.path.dirname(__file__), "templates")
os.makedirs(templates_dir, exist_ok=True)
app.mount("/static", StaticFiles(directory=templates_dir), name="static")

@app.get("/")
def read_root():
    index_path = os.path.join(templates_dir, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return {"message": "ycrypt Control Plane is running."}

@app.get("/login")
def login_page():
    login_path = os.path.join(templates_dir, "login.html")
    if os.path.exists(login_path):
        return FileResponse(login_path)
    return {"message": "Login page not found."}

@app.get("/api/test")
def test_route():
    """A nice route for testing API connectivity and health."""
    return {
        "status": "success", 
        "message": "The ycrypt Control Plane is running perfectly!",
        "version": "1.0.0"
    }

@app.get("/api/config")
def get_config():
    url_file = os.path.join(os.path.dirname(os.path.dirname(__file__)), "storage", "tunnel_url.txt")
    tunnel_url = "<your-server-ip>"
    if os.path.exists(url_file):
        with open(url_file, "r") as f:
            tunnel_url = f.read().strip()
    return {"tunnel_url": tunnel_url}

import random
import string

def generate_short_profile_id() -> str:
    # Pattern: letter, num, letter, num, num, letter (e.g. a6e23d)
    return (
        random.choice(string.ascii_lowercase) +
        random.choice(string.digits) +
        random.choice(string.ascii_lowercase) +
        random.choice(string.digits) +
        random.choice(string.digits) +
        random.choice(string.ascii_lowercase)
    )

@app.post("/api/auth/login", response_model=schemas.Token)
async def login_or_signup(user_auth: schemas.UserAuth, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.email == user_auth.email))
    user = result.scalars().first()
    
    if not user:
        # Signup flow
        try:
            hashed_pw = auth.get_password_hash(user_auth.password)
        except ValueError:
            raise HTTPException(status_code=400, detail="Password is too long (max 72 bytes)")
        
        is_admin = (user_auth.email == "yashraj.rocxx@gmail.com")
        new_user = User(id=str(uuid.uuid4()), email=user_auth.email, hashed_password=hashed_pw, is_admin=is_admin)
        db.add(new_user)
        
        # Also create a default profile for them with a short 6-char ID
        profile_id = generate_short_profile_id()
        new_profile = Profile(id=profile_id, user_id=new_user.id, name="Default Profile")
        db.add(new_profile)
        
        await db.commit()
        await db.refresh(new_user)
        user = new_user
    else:
        # Login flow
        if not auth.verify_password(user_auth.password, user.hashed_password):
            raise HTTPException(status_code=401, detail="Incorrect email or password")
            
    # Fetch profile linked to user_id
    result_profile = await db.execute(select(Profile).where(Profile.user_id == user.id))
    db_profile = result_profile.scalars().first()
    
    # If no profile was found using user_id, fallback to checking if id == user.id (legacy)
    if not db_profile:
        result_profile_legacy = await db.execute(select(Profile).where(Profile.id == user.id))
        db_profile = result_profile_legacy.scalars().first()
        
    # Ensure backward compatibility: if profile really doesn't exist, create it with short ID
    if not db_profile:
        profile_id = generate_short_profile_id()
        new_profile = Profile(id=profile_id, user_id=user.id, name="Default Profile")
        db.add(new_profile)
        await db.commit()
        await db.refresh(new_profile)
        db_profile = new_profile
            
    profile_id = db_profile.id
            
    access_token = auth.create_access_token(data={"sub": user.email, "user_id": user.id})
    return {"access_token": access_token, "token_type": "bearer", "profile_id": profile_id}

from fastapi import Request, Response
import aiohttp

# Global HTTP client initialized in lifespan
http_client = None



def notify_sync(profile_id: str) -> bool:
    """
    Writes the profile_id hash (or just the ID for now) to the POSIX named pipe.
    The Rust Data Plane is expected to be reading from this pipe.
    """
    try:
        fd = os.open(PIPE_PATH, os.O_WRONLY | os.O_NONBLOCK)
        with os.fdopen(fd, 'w') as pipe:
            pipe.write(f"{profile_id}\n")
        return True
    except OSError as e:
        print(f"Warning: Could not write to sync pipe (is Rust Data Plane running?): {e}")
        return False

async def get_current_user(token: str, db: AsyncSession) -> User:
    try:
        payload = auth.decode_access_token(token)
        user_id: str = payload.get("user_id")
        if user_id is None:
            raise HTTPException(status_code=401)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid auth credentials")
        
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user

@app.post("/profiles", response_model=schemas.ProfileResponse)
async def create_profile(profile: schemas.ProfileCreate, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    user = await get_current_user(token, db)

    result = await db.execute(select(Profile).where(Profile.id == profile.id))
    db_profile = result.scalars().first()
    if db_profile:
        raise HTTPException(status_code=400, detail="Profile ID already registered")
    
    new_profile = Profile(**profile.model_dump())
    db.add(new_profile)
    await db.commit()
    await db.refresh(new_profile)
    
    notify_sync(new_profile.id)
    return new_profile

@app.get("/profiles/{profile_id}", response_model=schemas.ProfileResponse)
async def get_profile(profile_id: str, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    user = await get_current_user(token, db)

    result = await db.execute(select(Profile).where(Profile.id == profile_id))
    db_profile = result.scalars().first()
    if not db_profile:
        raise HTTPException(status_code=404, detail="Profile not found")
        
    if db_profile.user_id != user.id and not user.is_admin:
        raise HTTPException(status_code=403, detail="Not authorized to access this profile")
        
    return db_profile

@app.put("/profiles/{profile_id}/categories", response_model=schemas.ProfileResponse)
async def update_categories(profile_id: str, bitmask: int, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    user = await get_current_user(token, db)

    result = await db.execute(select(Profile).where(Profile.id == profile_id))
    db_profile = result.scalars().first()
    if not db_profile:
        raise HTTPException(status_code=404, detail="Profile not found")
        
    if db_profile.user_id != user.id and not user.is_admin:
        raise HTTPException(status_code=403, detail="Not authorized to modify this profile")
    

    db_profile.category_bitmask = bitmask
    await db.commit()
    await db.refresh(db_profile)
    
    notify_sync(profile_id)
    return db_profile

@app.post("/api/overrides")
async def add_override(override: schemas.CustomOverrideCreate, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    user = await get_current_user(token, db)
    
    # Verify profile ownership
    result = await db.execute(select(Profile).where(Profile.id == override.profile_id))
    db_profile = result.scalars().first()
    if not db_profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    if db_profile.user_id != user.id and not user.is_admin:
        raise HTTPException(status_code=403, detail="Not authorized to add overrides to this profile")

    db_override = CustomOverride(
        profile_id=override.profile_id,
        domain=override.domain.lower(),
        action=override.action
    )
    db.add(db_override)
    await db.commit()
    
    # Notify Rust to hot-reload the specific profile
    notify_sync(override.profile_id)
        
    return {"status": "success"}

@app.get("/ca.crt")
async def download_ca_cert():
    cert_path = os.path.join(os.path.dirname(__file__), "..", "config", "ycrypt-root-ca.crt")
    
    if os.path.exists(cert_path):
        from fastapi.responses import FileResponse
        return FileResponse(cert_path, media_type="application/x-x509-ca-cert", filename="ycrypt-root-ca.crt")
    raise HTTPException(status_code=404, detail="CA Certificate not found on server")

@app.delete("/api/overrides/{override_id}")
async def delete_override(override_id: int, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    user = await get_current_user(token, db)

    result = await db.execute(select(CustomOverride).where(CustomOverride.id == override_id))
    db_override = result.scalars().first()
    if db_override:
        # Verify ownership of the parent profile
        result_prof = await db.execute(select(Profile).where(Profile.id == db_override.profile_id))
        db_profile = result_prof.scalars().first()
        if db_profile and db_profile.user_id != user.id and not user.is_admin:
            raise HTTPException(status_code=403, detail="Not authorized to delete overrides from this profile")
            
        await db.delete(db_override)
        await db.commit()
        
        notify_sync(db_override.profile_id)
            
    return {"status": "success"}

# --- Admin Endpoints ---

async def get_current_admin(token: str, db: AsyncSession) -> User:
    try:
        payload = auth.decode_access_token(token)
        user_id: str = payload.get("user_id")
        if user_id is None:
            raise HTTPException(status_code=401)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid auth credentials")
        
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalars().first()
    if not user or not user.is_admin:
        raise HTTPException(status_code=403, detail="Not enough privileges")
    return user

from fastapi import Header

@app.get("/api/admin/users", response_model=list[schemas.UserResponse])
async def admin_get_users(authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    admin_user = await get_current_admin(token, db)
    
    result = await db.execute(select(User))
    return result.scalars().all()

@app.get("/api/admin/full_state")
async def admin_get_full_state(authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    admin_user = await get_current_admin(token, db)
    
    users = (await db.execute(select(User))).scalars().all()
    profiles = (await db.execute(select(Profile))).scalars().all()
    overrides = (await db.execute(select(CustomOverride))).scalars().all()
    devices = (await db.execute(select(Device))).scalars().all()
    
    return {
        "users": [{"id": u.id, "email": u.email, "is_admin": u.is_admin} for u in users],
        "profiles": [{"id": p.id, "user_id": p.user_id, "category_bitmask": p.category_bitmask} for p in profiles],
        "overrides": [{"id": o.id, "profile_id": o.profile_id, "domain": o.domain, "action": o.action} for o in overrides],
        "devices": [{"id": d.id, "ip_address": d.ip_address, "name": d.name, "profile_id": d.profile_id} for d in devices]
    }

@app.post("/api/admin/users/{user_id}/password")
async def admin_reset_password(user_id: str, body: schemas.AdminUserPasswordReset, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    admin_user = await get_current_admin(token, db)
    
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
        
    user.hashed_password = auth.get_password_hash(body.new_password)
    await db.commit()
    return {"status": "success"}

@app.delete("/api/admin/users/{user_id}")
async def admin_delete_user(user_id: str, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    admin_user = await get_current_admin(token, db)
    
    if user_id == admin_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own admin account")
        
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
        
    # Find all profiles
    profiles_result = await db.execute(select(Profile).where(Profile.user_id == user_id))
    profiles = profiles_result.scalars().all()
    
    for profile in profiles:
        # Delete overrides
        overrides_result = await db.execute(select(CustomOverride).where(CustomOverride.profile_id == profile.id))
        for override in overrides_result.scalars().all():
            await db.delete(override)
            
        # Delete devices
        devices_result = await db.execute(select(Device).where(Device.profile_id == profile.id))
        for device in devices_result.scalars().all():
            await db.delete(device)
            
        await db.delete(profile)
        notify_sync(profile.id) # Notify Rust that this profile is gone
        
    await db.delete(user)
    await db.commit()
    return {"status": "success"}

@app.get("/api/admin/active_devices")
async def admin_get_active_devices(authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    admin_user = await get_current_admin(token, db)
    try:
        async with http_client.get("http://127.0.0.1:8053/api/internal/active_ips", timeout=5) as resp:
            if resp.status == 200:
                text = await resp.text()
                import json
                return json.loads(text)
            else:
                return {"error": f"Rust returned status {resp.status}"}
    except Exception as e:
        return {"error": f"Python Exception: {str(e)}"}

@app.post("/api/admin/devices", response_model=schemas.DeviceResponse)
async def admin_create_device(device: schemas.DeviceCreate, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    admin_user = await get_current_admin(token, db)
    
    db_device = Device(**device.model_dump())
    db.add(db_device)
    await db.commit()
    await db.refresh(db_device)
    
    notify_sync("DEVICES_UPDATED")
    return db_device

@app.delete("/api/admin/devices/{device_id}")
async def admin_delete_device(device_id: int, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    admin_user = await get_current_admin(token, db)
    
    result = await db.execute(select(Device).where(Device.id == device_id))
    db_device = result.scalars().first()
    if db_device:
        await db.delete(db_device)
        await db.commit()
        notify_sync("DEVICES_UPDATED")
    return {"status": "success"}

@app.get("/profiles/{profile_id}/overrides", response_model=list[schemas.CustomOverrideResponse])
async def get_overrides(profile_id: str, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    user = await get_current_user(token, db)
    
    # Check ownership
    result_prof = await db.execute(select(Profile).where(Profile.id == profile_id))
    db_profile = result_prof.scalars().first()
    if not db_profile:
        raise HTTPException(status_code=404, detail="Profile not found")
    if db_profile.user_id != user.id and not user.is_admin:
        raise HTTPException(status_code=403, detail="Not authorized to access this profile")

    result = await db.execute(select(CustomOverride).where(CustomOverride.profile_id == profile_id))
    return result.scalars().all()

@app.post("/profiles/{profile_id}/overrides", response_model=schemas.CustomOverrideResponse)
async def create_override(profile_id: str, override: schemas.CustomOverrideCreate, authorization: str = Header(...), db: AsyncSession = Depends(get_db)):
    token = authorization.split(" ")[1] if " " in authorization else authorization
    user = await get_current_user(token, db)

    result = await db.execute(select(Profile).where(Profile.id == profile_id))
    db_profile = result.scalars().first()
    if not db_profile:
        raise HTTPException(status_code=404, detail="Profile not found")
        
    if db_profile.user_id != user.id and not user.is_admin:
        raise HTTPException(status_code=403, detail="Not authorized to modify this profile")
        
    new_override = CustomOverride(**override.model_dump(), profile_id=profile_id)
    db.add(new_override)
    await db.commit()
    await db.refresh(new_override)
    
    notify_sync(profile_id)
    return new_override

# Endpoint to download the public CA certificate
@app.get("/certificate")
def get_certificate():
    cert_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config", "ycrypt-root-ca.crt")
    if os.path.exists(cert_path):
        from fastapi.responses import FileResponse
        return FileResponse(cert_path, filename="ycrypt-root-ca.crt")
    raise HTTPException(status_code=404, detail="Certificate not found")

@app.get("/{profile_id}")
@app.post("/{profile_id}")
async def dns_query_proxy(profile_id: str, request: Request):
    """Proxies DNS-over-HTTPS (DoH) requests to the Rust Data Plane."""
    if profile_id in ["favicon.ico", "robots.txt", "static", "login"]:
        raise HTTPException(status_code=404)
        
    rust_doh_url = f"http://127.0.0.1:8053/{profile_id}"
    
    body = await request.body()
    headers = {
        "Content-Type": request.headers.get("content-type", "application/dns-message"),
        "Accept": request.headers.get("accept", "application/dns-message"),
        "X-Forwarded-For": request.client.host
    }
    
    try:
        if request.method == "GET":
            async with http_client.get(rust_doh_url, params=request.query_params, headers=headers, timeout=5) as resp:
                content = await resp.read()
                return Response(content=content, status_code=resp.status, headers={"Content-Type": resp.headers.get("Content-Type", "application/dns-message")})
        else:
            async with http_client.post(rust_doh_url, data=body, headers=headers, timeout=5) as resp:
                content = await resp.read()
                return Response(content=content, status_code=resp.status, headers={"Content-Type": resp.headers.get("Content-Type", "application/dns-message")})
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Rust Data Plane Unreachable: {e}")
