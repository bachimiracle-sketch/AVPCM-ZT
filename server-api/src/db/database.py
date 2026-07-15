import os
from pathlib import Path
from dotenv import load_dotenv
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import QueuePool, NullPool

# Load .env from the server-api folder explicitly
ENV_PATH = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(dotenv_path=ENV_PATH)

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError(f"DATABASE_URL not found. Expected it in: {ENV_PATH}")

# Fix relative SQLite path — always resolve to server-api/avpcm_zt.db
if DATABASE_URL.startswith("sqlite:///./"):
    db_filename = DATABASE_URL.replace("sqlite:///./", "")
    db_path = Path(__file__).resolve().parents[2] / db_filename
    DATABASE_URL = f"sqlite:///{db_path}"

# ── Database Engine Configuration ─────────────────────────────────────────────
# Supports both SQLite (dev) and PostgreSQL (prod)

is_postgresql = DATABASE_URL.startswith("postgresql://") or DATABASE_URL.startswith("postgresql+psycopg2://")

# Try to create a PostgreSQL engine when requested, but if the DB driver
# (psycopg2) or other environment requirements are missing, fall back to a
# local SQLite file for development so the app can still import and run.
engine = None
if is_postgresql:
    try:
        engine = create_engine(
            DATABASE_URL,
            poolclass=QueuePool,
            pool_size=10,  # Number of connections to maintain
            max_overflow=20,  # Connections to allow above pool_size
            pool_pre_ping=True,  # Verify connections before use
            pool_recycle=3600,  # Recycle connections every hour
            echo=os.getenv("SQL_ECHO", "false").lower() == "true",
        )
    except Exception as e:
        print(f"[db] Warning: Failed to create PostgreSQL engine ({e}) - falling back to SQLite for local dev")
        is_postgresql = False

if not is_postgresql:
    # SQLite for development
    # Ensure a consistent DB file path inside server-api
    db_filename = "avpcm_zt.db"
    db_path = Path(__file__).resolve().parents[2] / db_filename
    DATABASE_URL = f"sqlite:///{db_path}"
    engine = create_engine(
        DATABASE_URL,
        connect_args={"check_same_thread": False},
        pool_pre_ping=True,
        echo=os.getenv("SQL_ECHO", "false").lower() == "true",
    )

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def get_db_url() -> str:
    """Get the current database URL."""
    return DATABASE_URL


def init_tenant_context(db, tenant_id: str) -> None:
    """Initialize tenant context for RLS.
    
    Called at the start of each request to set the tenant context.
    This enables PostgreSQL Row-Level Security (RLS) to filter data by tenant.
    
    Args:
        db: Database session
        tenant_id: Tenant ID to set as context
    """
    if is_postgresql:
        try:
            db.execute(f"SET app.tenant_id = '{tenant_id}'")
        except Exception as e:
            print(f"[db] Warning: Failed to set tenant context: {str(e)}")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()