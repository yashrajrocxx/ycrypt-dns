import os
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy import Column, Integer, String, Boolean, ForeignKey
from sqlalchemy.sql import text

# Database URL
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "storage", "ycrypt.db")
DATABASE_URL = f"sqlite+aiosqlite:///{DB_PATH}"

# Create async engine with WAL mode enabled in SQLite
engine = create_async_engine(
    DATABASE_URL, 
    echo=False,
    connect_args={
        "check_same_thread": False,
        "isolation_level": None,  # For WAL mode and auto-commit behaviors if needed
    }
)

SessionLocal = sessionmaker(
    autocommit=False, 
    autoflush=False, 
    bind=engine, 
    class_=AsyncSession
)

Base = declarative_base()

async def init_db():
    # Enable WAL mode via a raw connection before creating tables
    async with engine.begin() as conn:
        await conn.execute(text("PRAGMA journal_mode=WAL;"))
        await conn.execute(text("PRAGMA synchronous=NORMAL;"))
        # Import models here to ensure they are registered with Base.metadata before create_all
        import models
        await conn.run_sync(Base.metadata.create_all)

async def get_db():
    async with SessionLocal() as session:
        yield session
