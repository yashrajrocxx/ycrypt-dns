from pydantic import BaseModel, EmailStr, Field
from typing import List, Optional

class UserAuth(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1)

class Token(BaseModel):
    access_token: str
    token_type: str
    profile_id: str

class UserResponse(BaseModel):
    id: str
    email: str
    is_admin: bool

    class Config:
        from_attributes = True

class AdminUserPasswordReset(BaseModel):
    new_password: str

class MasterListUpdate(BaseModel):
    content: str

class ProfileBase(BaseModel):
    name: str
    block_page_enabled: bool = True
    category_bitmask: int = 0

class ProfileCreate(ProfileBase):
    id: str

class ProfileResponse(ProfileBase):
    id: str

    class Config:
        from_attributes = True

class CustomOverrideBase(BaseModel):
    domain: str
    action: str

class CustomOverrideCreate(CustomOverrideBase):
    pass

class CustomOverrideResponse(CustomOverrideBase):
    id: int
    profile_id: str

    class Config:
        from_attributes = True

class DeviceCreate(BaseModel):
    ip_address: str
    name: str
    profile_id: str

class DeviceResponse(DeviceCreate):
    id: int

    class Config:
        from_attributes = True
