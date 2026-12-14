from sqlalchemy import Column, Integer, String, Boolean, ForeignKey
from sqlalchemy.orm import relationship
from database import Base

class User(Base):
    __tablename__ = "users"
    
    id = Column(String, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    is_admin = Column(Boolean, default=False)

class Profile(Base):
    __tablename__ = "profiles"

    id = Column(String, primary_key=True, index=True) # e.g. "user1"
    user_id = Column(String, ForeignKey("users.id"), nullable=True) # Link to owner
    name = Column(String, nullable=False)
    block_page_enabled = Column(Boolean, default=True)
    category_bitmask = Column(Integer, default=5) # Default 5 (Ads=1 + Malware=4)

class CustomOverride(Base):
    __tablename__ = "custom_overrides"

    id = Column(Integer, primary_key=True, index=True)
    profile_id = Column(String, ForeignKey("profiles.id"), nullable=False)
    domain = Column(String, nullable=False, index=True)
    action = Column(String, nullable=False) # 'allow' or 'block'

class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String, unique=True, index=True, nullable=False)
    name = Column(String, nullable=False)
    profile_id = Column(String, ForeignKey("profiles.id"), nullable=False)
