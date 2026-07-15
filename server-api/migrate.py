import sqlite3

conn = sqlite3.connect('avpcm_zt.db')
conn.execute('PRAGMA foreign_keys = OFF')

statements = [
    """CREATE TABLE IF NOT EXISTS device_groups (
        group_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        parent_group_id TEXT REFERENCES device_groups(group_id),
        created_by TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""",
    "ALTER TABLE devices ADD COLUMN group_id TEXT REFERENCES device_groups(group_id)",
    "ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'SUPER_ADMIN'",
    "ALTER TABLE users ADD COLUMN group_id TEXT REFERENCES device_groups(group_id)",
    "ALTER TABLE enrollment_keys ADD COLUMN group_id TEXT REFERENCES device_groups(group_id)",
    "ALTER TABLE policies ADD COLUMN group_id TEXT REFERENCES device_groups(group_id)",
    "ALTER TABLE policies ADD COLUMN policy_scope TEXT DEFAULT 'group'",
    "ALTER TABLE admin_sessions ADD COLUMN meta TEXT DEFAULT '{}'",
    "CREATE INDEX IF NOT EXISTS idx_devices_group ON devices(group_id)",
    "CREATE INDEX IF NOT EXISTS idx_users_group ON users(group_id)",
    "CREATE INDEX IF NOT EXISTS idx_policies_group ON policies(group_id)",
    "CREATE INDEX IF NOT EXISTS idx_groups_parent ON device_groups(parent_group_id)",
]

for stmt in statements:
    try:
        conn.execute(stmt)
        print("OK:", stmt[:60].strip())
    except Exception as e:
        print("SKIP:", e)

conn.commit()
conn.close()
print("\nMigration complete!")