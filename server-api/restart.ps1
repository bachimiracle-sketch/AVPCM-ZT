# AVPCM-ZT Full Clean Restart
# Run from server-api/ directory: .\restart.ps1

Write-Host "`n[1/5] Deleting old database..." -ForegroundColor Yellow
Remove-Item -Force avpcm_zt.db -ErrorAction SilentlyContinue

Write-Host "[2/5] Recreating base tables..." -ForegroundColor Yellow
python reset_db.py

Write-Host "[3/5] Running tenant isolation migration..." -ForegroundColor Yellow
python tenant_isolation_migration.py

Write-Host "[4/5] Fixing audit_logs user_id column..." -ForegroundColor Yellow
python -c "
import sqlite3
conn = sqlite3.connect('avpcm_zt.db')
try:
    conn.execute('ALTER TABLE audit_logs ADD COLUMN user_id TEXT')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id)')
    conn.commit()
except: pass
conn.close()
print('DB ready.')
"

Write-Host "[5/5] Starting server..." -ForegroundColor Green
Write-Host "Open: http://127.0.0.1:8000/register`n" -ForegroundColor Cyan
python -m uvicorn src.app:app --reload