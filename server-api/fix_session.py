import sqlite3
conn = sqlite3.connect('avpcm_zt.db')
for col, definition in [
    ("token_hash", "TEXT"),
    ("meta", "TEXT DEFAULT '{}'"),
]:
    try:
        conn.execute(f"ALTER TABLE admin_sessions ADD COLUMN {col} {definition}")
        conn.commit()
        print(f"Added: {col}")
    except Exception as e:
        print(f"Skip {col}: {e}")
conn.close()
print("Done.")