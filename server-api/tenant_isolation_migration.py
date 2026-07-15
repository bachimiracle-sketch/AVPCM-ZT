"""
tenant_isolation_migration.py
==============================
Idempotent migration — safe to run multiple times.
Supports both SQLite (dev) and PostgreSQL (production).

Usage (from server-api/ directory):
    python tenant_isolation_migration.py
"""

import os
import sys
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parent / ".env")
DATABASE_URL = os.getenv("DATABASE_URL", "")


# ── Statements (PostgreSQL syntax) ────────────────────────────────────────────
STATEMENTS = [
    ("CREATE device_groups", """CREATE TABLE IF NOT EXISTS device_groups (
        group_id        TEXT PRIMARY KEY,
        name            TEXT NOT NULL,
        description     TEXT,
        parent_group_id TEXT REFERENCES device_groups(group_id),
        created_by      TEXT,
        created_at      TIMESTAMP DEFAULT NOW()
    )"""),
    ("INDEX groups_parent",   "CREATE INDEX IF NOT EXISTS idx_groups_parent ON device_groups(parent_group_id)"),
    ("CREATE enrollment_keys", """CREATE TABLE IF NOT EXISTS enrollment_keys (
        key_id              TEXT PRIMARY KEY,
        enrollment_key      TEXT NOT NULL UNIQUE,
        status              TEXT NOT NULL DEFAULT 'UNUSED',
        group_id            TEXT REFERENCES device_groups(group_id),
        created_at          TIMESTAMP DEFAULT NOW(),
        expires_at          TIMESTAMP,
        used_at             TIMESTAMP,
        used_by_device_id   TEXT REFERENCES devices(device_id),
        created_by_user_id  TEXT
    )"""),
    ("INDEX enroll_status",   "CREATE INDEX IF NOT EXISTS idx_enroll_keys_status ON enrollment_keys(status)"),
    ("INDEX enroll_group",    "CREATE INDEX IF NOT EXISTS idx_enroll_keys_group  ON enrollment_keys(group_id)"),
    ("CREATE device_tokens",  """CREATE TABLE IF NOT EXISTS device_tokens (
        token_id    TEXT PRIMARY KEY,
        device_id   TEXT NOT NULL REFERENCES devices(device_id),
        token_hash  TEXT NOT NULL,
        created_at  TIMESTAMP DEFAULT NOW(),
        expires_at  TIMESTAMP,
        revoked     INTEGER NOT NULL DEFAULT 0
    )"""),
    ("INDEX tokens_device",   "CREATE INDEX IF NOT EXISTS idx_device_tokens_device ON device_tokens(device_id)"),
    ("INDEX tokens_hash",     "CREATE INDEX IF NOT EXISTS idx_device_tokens_hash   ON device_tokens(token_hash)"),
    ("ALTER devices group_id","ALTER TABLE devices  ADD COLUMN group_id TEXT REFERENCES device_groups(group_id)"),
    ("ALTER users role",      "ALTER TABLE users    ADD COLUMN role     TEXT DEFAULT 'SUPER_ADMIN'"),
    ("ALTER users group_id",  "ALTER TABLE users    ADD COLUMN group_id TEXT REFERENCES device_groups(group_id)"),
    ("ALTER policies group",  "ALTER TABLE policies ADD COLUMN group_id TEXT REFERENCES device_groups(group_id)"),
    ("ALTER policies scope",  "ALTER TABLE policies ADD COLUMN policy_scope TEXT DEFAULT 'group'"),
    ("INDEX devices_group",   "CREATE INDEX IF NOT EXISTS idx_devices_group  ON devices(group_id)"),
    ("INDEX users_group",     "CREATE INDEX IF NOT EXISTS idx_users_group    ON users(group_id)"),
    ("INDEX policies_group",  "CREATE INDEX IF NOT EXISTS idx_policies_group ON policies(group_id)"),
    ("CREATE audit_logs",     """CREATE TABLE IF NOT EXISTS audit_logs (
        log_id      TEXT PRIMARY KEY,
        user_id     TEXT NOT NULL,
        username    TEXT,
        action      TEXT NOT NULL,
        target_type TEXT,
        target_id   TEXT,
        target_name TEXT,
        detail      TEXT,
        ip_address  TEXT,
        created_at  TIMESTAMP DEFAULT NOW()
    )"""),
    ("INDEX audit_user",      "CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id)"),
    ("INDEX audit_time",      "CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(created_at)"),
]


def run_sqlite():
    import sqlite3
    db_filename = DATABASE_URL.replace("sqlite:///./", "").replace("sqlite:///", "")
    db_path = Path(__file__).parent / db_filename

    if not db_path.exists():
        print(f"[ERROR] Database not found at {db_path}")
        print("        Run reset_db.py first.")
        return

    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute("PRAGMA journal_mode = WAL")
    ok = skipped = errors = 0

    for label, stmt in STATEMENTS:
        sqlite_stmt = stmt.replace("DEFAULT NOW()", "DEFAULT CURRENT_TIMESTAMP")
        try:
            conn.execute(sqlite_stmt)
            print(f"  OK      {label}")
            ok += 1
        except Exception as e:
            msg = str(e)
            if any(x in msg for x in ["already exists", "duplicate column", "no such table"]):
                print(f"  SKIP    {label}  ({msg})")
                skipped += 1
            else:
                print(f"  ERROR   {label}  ({msg})")
                errors += 1

    conn.commit()
    conn.close()
    return ok, skipped, errors


def run_postgres():
    try:
        import psycopg2
    except ImportError:
        print("[ERROR] psycopg2 not installed. Run: pip install psycopg2-binary")
        sys.exit(1)

    conn = psycopg2.connect(DATABASE_URL)
    conn.autocommit = False
    cur = conn.cursor()
    ok = skipped = errors = 0

    for label, stmt in STATEMENTS:
        try:
            cur.execute(stmt)
            conn.commit()
            print(f"  OK      {label}")
            ok += 1
        except Exception as e:
            conn.rollback()
            msg = str(e).strip()
            if any(x in msg for x in ["already exists", "duplicate_column",
                                       "column", "does not exist"]):
                print(f"  SKIP    {label}  ({msg[:60]})")
                skipped += 1
            else:
                print(f"  ERROR   {label}  ({msg[:80]})")
                errors += 1

    cur.close()
    conn.close()
    return ok, skipped, errors


def run():
    print(f"Database: {DATABASE_URL[:50]}...")
    if "sqlite" in DATABASE_URL:
        result = run_sqlite()
    elif "postgresql" in DATABASE_URL or "postgres" in DATABASE_URL:
        result = run_postgres()
    else:
        print(f"[ERROR] Unrecognised DATABASE_URL: {DATABASE_URL}")
        sys.exit(1)

    if result:
        ok, skipped, errors = result
        print()
        print(f"Done — {ok} applied, {skipped} skipped, {errors} errors")
        if errors == 0:
            print("Tenant isolation tables are ready.")
        else:
            print("Fix the errors above before starting the server.")


if __name__ == "__main__":
    run()