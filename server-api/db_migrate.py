"""
Database migration utilities for SQLite ↔ PostgreSQL

Usage:
    python migrate.py --db postgresql --host localhost --port 5432
    python migrate.py --db sqlite  (default)
"""

import os
import sys
import argparse
from pathlib import Path
from dotenv import load_dotenv, set_key
from sqlalchemy import create_engine, text
import subprocess

# Load environment
ENV_PATH = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=ENV_PATH)

def build_postgres_url(username: str, password: str, host: str, port: int, database: str) -> str:
    """Build PostgreSQL connection URL."""
    return f"postgresql+psycopg2://{username}:{password}@{host}:{port}/{database}"


def build_sqlite_url() -> str:
    """Build SQLite connection URL."""
    return "sqlite:///./avpcm_zt.db"


def test_connection(database_url: str) -> bool:
    """Test database connection."""
    try:
        engine = create_engine(database_url)
        with engine.connect() as conn:
            if "postgresql" in database_url:
                conn.execute(text("SELECT 1"))
            else:
                conn.execute(text("SELECT 1"))
        print(f"✓ Connection successful: {database_url[:50]}...")
        return True
    except Exception as e:
        print(f"✗ Connection failed: {str(e)}")
        return False


def create_postgres_database(username: str, password: str, host: str, port: int, dbname: str) -> bool:
    """Create PostgreSQL database if it doesn't exist."""
    admin_url = f"postgresql+psycopg2://{username}:{password}@{host}:{port}/postgres"
    try:
        engine = create_engine(admin_url)
        with engine.connect() as conn:
            # Check if database exists
            result = conn.execute(
                text(f"SELECT 1 FROM pg_database WHERE datname = '{dbname}'")
            ).fetchone()
            
            if not result:
                # Create database
                conn.execute(text(f"CREATE DATABASE {dbname}"))
                conn.commit()
                print(f"✓ Created PostgreSQL database: {dbname}")
            else:
                print(f"✓ PostgreSQL database already exists: {dbname}")
        return True
    except Exception as e:
        print(f"✗ Failed to create database: {str(e)}")
        return False


def migrate_to_postgres():
    """Migrate from SQLite to PostgreSQL."""
    print("\n[Migration] SQLite → PostgreSQL\n")
    
    # Get PostgreSQL connection details
    pg_username = os.getenv("PG_USERNAME", "avpcm")
    pg_password = os.getenv("PG_PASSWORD", "")
    pg_host = os.getenv("PG_HOST", "localhost")
    pg_port = int(os.getenv("PG_PORT", 5432))
    pg_database = os.getenv("PG_DATABASE", "avpcm_zt")
    
    if not pg_password:
        pg_password = input("Enter PostgreSQL password: ")
    
    # Create PostgreSQL database
    if not create_postgres_database(pg_username, pg_password, pg_host, pg_port, pg_database):
        return False
    
    # Build connection URLs
    pg_url = build_postgres_url(pg_username, pg_password, pg_host, pg_port, pg_database)
    
    # Update .env
    set_key(ENV_PATH, "DATABASE_URL", pg_url)
    print(f"✓ Updated .env with PostgreSQL URL")
    
    # Test connection
    if not test_connection(pg_url):
        return False
    
    # Run Alembic migrations
    print("\n[Migration] Running Alembic migrations...")
    try:
        result = subprocess.run(
            ["alembic", "upgrade", "head"],
            cwd=Path(__file__).resolve().parent,
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            print(result.stdout)
            print("✓ Alembic migrations completed successfully")
        else:
            print(result.stderr)
            print("✗ Alembic migration failed")
            return False
    except Exception as e:
        print(f"✗ Failed to run alembic: {str(e)}")
        return False
    
    print("\n[Migration] ✓ PostgreSQL migration complete!")
    print(f"[Migration] Database URL: {pg_url[:50]}...")
    print(f"[Migration] Restart server to apply changes")
    
    return True


def migrate_to_sqlite():
    """Revert to SQLite (for development)."""
    print("\n[Migration] Reverting to SQLite\n")
    
    sqlite_url = build_sqlite_url()
    
    # Update .env
    set_key(ENV_PATH, "DATABASE_URL", sqlite_url)
    print(f"✓ Updated .env with SQLite URL")
    
    # Test connection
    if test_connection(sqlite_url):
        print("✓ SQLite migration ready")
        print("✓ Run restart.ps1 to reinitialize SQLite database")
        return True
    return False


def main():
    parser = argparse.ArgumentParser(description="Database migration tool")
    parser.add_argument(
        "--db",
        choices=["postgresql", "sqlite"],
        default="sqlite",
        help="Target database (default: sqlite)"
    )
    parser.add_argument("--host", default="localhost", help="PostgreSQL host")
    parser.add_argument("--port", type=int, default=5432, help="PostgreSQL port")
    parser.add_argument("--user", default="avpcm", help="PostgreSQL username")
    parser.add_argument("--database", default="avpcm_zt", help="PostgreSQL database name")
    
    args = parser.parse_args()
    
    if args.db == "postgresql":
        os.environ["PG_USERNAME"] = args.user
        os.environ["PG_HOST"] = args.host
        os.environ["PG_PORT"] = str(args.port)
        os.environ["PG_DATABASE"] = args.database
        
        success = migrate_to_postgres()
    else:
        success = migrate_to_sqlite()
    
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
