"""
reset_db.py — Wipe and recreate the database.

SQLite  : deletes avpcm_zt.db and runs schema.sql via sqlite3
Postgres: drops all tables and runs schema.sql via psql

PRODUCTION GUARD: set ALLOW_RESET=yes in environment to proceed.
Never runs silently in production.

Usage:
    python reset_db.py                    # interactive prompt
    ALLOW_RESET=yes python reset_db.py    # CI / scripted
"""

import os
import sys
from pathlib import Path
from dotenv import load_dotenv

ENV_PATH = Path(__file__).parent / ".env"
load_dotenv(dotenv_path=ENV_PATH)

DATABASE_URL = os.getenv("DATABASE_URL", "")
SCHEMA_PATH  = Path(__file__).parent / "schema.sql"

# ── Production guard ──────────────────────────────────────────────────────────
if os.getenv("ALLOW_RESET", "").lower() != "yes":
    print("=" * 60)
    print("  WARNING: This will DELETE ALL DATA in your database.")
    print("=" * 60)
    confirm = input("  Type 'yes' to continue: ").strip().lower()
    if confirm != "yes":
        print("Aborted.")
        sys.exit(0)

if not SCHEMA_PATH.exists():
    print(f"[ERROR] schema.sql not found at {SCHEMA_PATH}")
    sys.exit(1)

schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")

# ── SQLite path ───────────────────────────────────────────────────────────────
if "sqlite" in DATABASE_URL:
    import sqlite3

    db_filename = DATABASE_URL.replace("sqlite:///./", "").replace("sqlite:///", "")
    db_path = Path(__file__).parent / db_filename

    if db_path.exists():
        os.remove(db_path)
        print(f"Deleted: {db_path}")

    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA foreign_keys = OFF")

    for stmt in [s.strip() for s in schema_sql.split(";")
                 if s.strip() and not s.strip().startswith("--")]:
        stmt = stmt.replace("DEFAULT NOW()", "DEFAULT CURRENT_TIMESTAMP")
        try:
            conn.execute(stmt)
        except Exception as e:
            print(f"  SKIP: {e} | {stmt[:60]}")

    conn.commit()
    conn.close()
    print("SQLite database created.")

# ── PostgreSQL path ───────────────────────────────────────────────────────────
elif "postgresql" in DATABASE_URL or "postgres" in DATABASE_URL:
    try:
        import psycopg2
    except ImportError:
        print("[ERROR] psycopg2 not installed. Run: pip install psycopg2-binary")
        sys.exit(1)

    conn = psycopg2.connect(DATABASE_URL)
    conn.autocommit = True
    cur = conn.cursor()

    print("Dropping all existing tables...")
    cur.execute("""
        SELECT tablename FROM pg_tables
        WHERE schemaname = 'public'
        ORDER BY tablename
    """)
    tables = [r[0] for r in cur.fetchall()]
    if tables:
        cur.execute(f"DROP TABLE IF EXISTS {', '.join(tables)} CASCADE")
        print(f"  Dropped: {', '.join(tables)}")

    print("Creating schema...")
    cur.execute(schema_sql)
    print("PostgreSQL database created.")

    cur.close()
    conn.close()

else:
    print(f"[ERROR] Unrecognised DATABASE_URL: {DATABASE_URL}")
    sys.exit(1)

print("\nDatabase ready. You can now start the server.")