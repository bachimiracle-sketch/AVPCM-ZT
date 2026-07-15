# PostgreSQL Setup Guide for AVCPM-ZT Phase 2 Migration

## Overview
This guide walks through setting up PostgreSQL locally and migrating from SQLite.

## Prerequisites
- Windows 10/11 or WSL2
- PostgreSQL 13+ (recommended: 15 or 16)
- Python 3.10+ with pip
- Existing AVCPM-ZT codebase with Phase 1 complete

## Installation Steps

### Option 1: Windows Native (Recommended)

#### 1. Install PostgreSQL
- Download from: https://www.postgresql.org/download/windows/
- Run installer (postgresql-16.x-x64-setup.exe)
- During installation:
  - Accept defaults for installation path
  - **IMPORTANT**: Set a secure password for the `postgres` superuser (remember this!)
  - Port: 5432 (default)
  - Locale: [Your region]
  - Additional Components: Include pgAdmin 4 (optional but useful)
  - Register as service: Yes

#### 2. Verify Installation
Open PowerShell and run:
```powershell
psql -U postgres -c "SELECT version();"
```
Should display PostgreSQL version info.

#### 3. Create AVCPM-ZT User and Database
```powershell
# Connect as superuser
psql -U postgres

# Then in psql prompt, run these commands:
CREATE USER avpcm WITH PASSWORD 'your_secure_password_here';
CREATE DATABASE avpcm_zt OWNER avpcm;

# Grant privileges
GRANT ALL PRIVILEGES ON DATABASE avpcm_zt TO avpcm;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO avpcm;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO avpcm;

# Verify
\l
# Should show avpcm_zt database with avpcm owner

\q
# Exit psql
```

#### 4. Test Connection
```powershell
psql -U avpcm -d avpcm_zt -h localhost -W
# Enter password when prompted
# If successful, you'll see: avpcm_zt=>
\q  # Exit
```

### Option 2: Docker (Alternative)

#### 1. Start PostgreSQL Container
```powershell
docker run --name avpcm-postgres `
  -e POSTGRES_DB=avpcm_zt `
  -e POSTGRES_USER=avpcm `
  -e POSTGRES_PASSWORD=YourSecurePassword123 `
  -p 5432:5432 `
  -d postgres:16-alpine
```

#### 2. Verify Container
```powershell
docker ps | grep avpcm-postgres
```

### Option 3: WSL2 (Advanced)

```bash
# Install PostgreSQL in WSL2
sudo apt update
sudo apt install postgresql postgresql-contrib

# Start service
sudo systemctl start postgresql

# Create user and database (same commands as Option 1, step 3)
sudo -u postgres psql
# ... run same CREATE USER/DATABASE commands
```

---

## Configuration

### 1. Create `.env` File Updates
Update `.env` in the `server-api/` directory:

```env
# Database Configuration
DATABASE_URL=postgresql://avpcm:YourSecurePassword123@localhost:5432/avpcm_zt

# PostgreSQL Specific (optional)
PG_HOST=localhost
PG_PORT=5432
PG_USERNAME=avpcm
PG_PASSWORD=YourSecurePassword123
PG_DATABASE=avpcm_zt
```

### 2. Verify Connection String
From PowerShell in the project root:
```powershell
cd server-api
python -c "from src.db.database import get_db_url; print(get_db_url())"
```
Should print: `postgresql://avpcm:***@localhost:5432/avpcm_zt`

---

## Data Migration

### Step 1: Backup SQLite (Safety First!)
```powershell
cd server-api
copy avpcm_zt.db "avpcm_zt.db.backup"
```

### Step 2: Run Migration
From `server-api/` directory:

**Option A: Interactive (Recommended)**
```powershell
python db_migrate.py --db postgresql
# Script will:
# 1. Prompt for password (if not in .env)
# 2. Create database if needed
# 3. Run Alembic migrations
# 4. Update .env
```

**Option B: With Arguments**
```powershell
python db_migrate.py --db postgresql `
  --host localhost `
  --port 5432 `
  --user avpcm `
  --database avpcm_zt
```

### Step 3: Verify Migration
```powershell
# Check PostgreSQL tables
psql -U avpcm -d avpcm_zt -c "\dt"

# Should show tables:
# - device_groups
# - users
# - admin_sessions
# - revoked_tokens
# - devices
# - device_tokens
# - enrollment_keys
# - jobs
# - scans
# - findings
# - audit_logs
```

---

## Testing

### 1. Start Server
From `server-api/`:
```powershell
uvicorn src.app:app --reload
```

### 2. Test Login
```powershell
# In another PowerShell:
$response = Invoke-WebRequest -Uri "http://localhost:8000/auth/login" `
  -Method POST `
  -ContentType "application/json" `
  -Body '{"username":"admin","password":"Admin@123"}' `
  -ErrorAction Continue

$response.Content | ConvertFrom-Json
```

Should return:
```json
{
  "access_token": "eyJ0eXAi...",
  "refresh_token": "eyJ0eXAi...",
  "token_type": "bearer",
  "role": "ADMIN",
  "group_id": "root",
  "user_id": "admin-001"
}
```

### 3. Test Dashboard
Navigate to: `http://localhost:8000/`
Login with credentials:
- Username: `admin`
- Password: `Admin@123`

---

## Troubleshooting

### Error: "could not translate host name 'localhost' to address"
- PostgreSQL service not running
- Windows: Check Services (Services.msc) → PostgreSQL service
- Docker: Check `docker ps`
- WSL2: `sudo systemctl start postgresql`

### Error: "password authentication failed for user 'avpcm'"
- Verify password matches in .env
- Check user was created: `psql -U postgres -c "SELECT * FROM pg_user WHERE usename='avpcm';"`
- Reset password: `psql -U postgres -c "ALTER USER avpcm WITH PASSWORD 'newpassword';"`

### Error: "database 'avpcm_zt' does not exist"
- Verify database was created: `psql -U postgres -c "\l"`
- Recreate if needed: `psql -U postgres -c "CREATE DATABASE avpcm_zt OWNER avpcm;"`

### Error: "Alembic migrations failed"
- Check PostgreSQL is running and accessible
- Verify connection string in DATABASE_URL
- Run manually: `alembic upgrade head` (from server-api/)
- Check migration logs: `alembic history`

### Error: "permission denied for schema public"
- Fix privileges:
```sql
psql -U postgres -d avpcm_zt
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO avpcm;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO avpcm;
\q
```

### Reverting to SQLite
If you need to go back to SQLite for any reason:
```powershell
python db_migrate.py --db sqlite
# Then restart server
.\restart.ps1
```

---

## Rollback Procedure

If migration fails and you need to revert:

### 1. Restore from Backup
```powershell
cd server-api
remove-item avpcm_zt.db
copy avpcm_zt.db.backup avpcm_zt.db
```

### 2. Revert to SQLite
```powershell
python db_migrate.py --db sqlite
```

### 3. Restart Server
```powershell
.\restart.ps1
```

---

## Performance Tuning (Optional)

### PostgreSQL Connection Pool
Configured in `src/db/database.py`:
- Pool size: 10
- Max overflow: 20
- Pool recycle: 3600 seconds
- Pre-ping: Enabled (health checks)

To adjust for your workload:
1. Edit `src/db/database.py`
2. Modify `QueuePool` parameters
3. Restart server

### PostgreSQL Configuration (postgresql.conf)
Location: `C:\Program Files\PostgreSQL\16\data\postgresql.conf`

Recommended settings for development:
```
shared_buffers = 256MB          # 25% of system RAM
effective_cache_size = 1GB      # 50% of system RAM
work_mem = 16MB
maintenance_work_mem = 64MB
```

For production, consult PostgreSQL tuning documentation.

---

## Next Steps

- [ ] Install PostgreSQL (Option 1, 2, or 3)
- [ ] Create user and database
- [ ] Update `.env` with connection string
- [ ] Run `python db_migrate.py --db postgresql`
- [ ] Verify tables created in PostgreSQL
- [ ] Start server and test login
- [ ] Archive old SQLite backup

---

## Additional Resources

- PostgreSQL Documentation: https://www.postgresql.org/docs/
- Alembic Documentation: https://alembic.sqlalchemy.org/
- Connection Pooling: https://docs.sqlalchemy.org/en/20/core/pooling.html
- psycopg2 Documentation: https://www.psycopg.org/
