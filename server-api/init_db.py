"""
Run once to create all tables.
Usage (from anywhere inside the project):
    cd server-api
    python init_db.py
"""
import sqlite3
from pathlib import Path

# Always resolve relative to this file's location
THIS_DIR = Path(__file__).resolve().parent           # server-api/
PROJECT  = THIS_DIR.parent                           # avpcm-zt/

DB_PATH  = THIS_DIR / "avpcm_zt.db"
SQL_PATH = PROJECT / "infra" / "db" / "init_sqlite.sql"

# Fallback: try sibling infra folder if project structure differs
if not SQL_PATH.exists():
    SQL_PATH = THIS_DIR / "infra" / "db" / "init_sqlite.sql"

if not SQL_PATH.exists():
    raise FileNotFoundError(
        f"Schema not found. Tried:\n"
        f"  {PROJECT / 'infra' / 'db' / 'init_sqlite.sql'}\n"
        f"  {THIS_DIR / 'infra' / 'db' / 'init_sqlite.sql'}\n"
        f"Make sure init_sqlite.sql is at avpcm-zt/infra/db/init_sqlite.sql"
    )

print(f"DB   : {DB_PATH}")
print(f"SQL  : {SQL_PATH}")

conn = sqlite3.connect(str(DB_PATH))
conn.execute("PRAGMA foreign_keys = ON")
conn.execute("PRAGMA journal_mode = WAL")

sql   = SQL_PATH.read_text()
stmts = [s.strip() for s in sql.split(";") if s.strip() and not s.strip().startswith("--")]

ok = errors = 0
for stmt in stmts:
    try:
        conn.execute(stmt)
        ok += 1
    except sqlite3.OperationalError as e:
        if "already exists" in str(e):
            ok += 1
        else:
            print(f"  ERROR : {e}")
            print(f"  SQL   : {stmt[:100]}")
            errors += 1

conn.commit()
conn.close()
print(f"\nDone — {ok} OK, {errors} errors")
print(f"Ready : {DB_PATH}")