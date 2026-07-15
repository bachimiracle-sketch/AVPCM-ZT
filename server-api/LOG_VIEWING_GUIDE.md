# Log Viewing & Management Guide

## 📍 Log Location & Files

All logs are stored in: **`logs/`** directory (created automatically)

```
logs/
├── app.log           # All application logs (10 MB rotating)
├── app.log.1         # Previous rotation
├── errors.log        # Errors only
├── requests.log      # HTTP request/response log
├── tenant.log        # Tenant operations
├── database.log      # Database queries
└── (auto-rotates to .1, .2, .3, etc when size > 10 MB)
```

---

## 🔍 How to View Logs

### Method 1: Live Terminal View (Right Now)
```bash
# Terminal where Uvicorn is running shows live logs
# Example output:
{"timestamp": "2026-05-29T17:01:21.332915", "level": "INFO", "message": "HTTP Request", "request_id": "d2a15178...", ...}
```
**Pros**: Real-time, instant feedback  
**Cons**: Lost when terminal closes, hard to search history

---

### Method 2: File Viewing (Persistent)

#### PowerShell - View latest 50 lines (like `tail`)
```powershell
# Follow all logs (live updates)
Get-Content .\logs\app.log -Tail 50 -Wait

# View errors only (last 20)
Get-Content .\logs\errors.log -Tail 20

# View requests only
Get-Content .\logs\requests.log -Tail 100
```

#### PowerShell - Search logs by request ID
```powershell
# Find all entries for a specific request
Select-String "d2a15178-6204-44ec-935a-4c94770390c3" .\logs\app.log

# Find all errors in last 24 hours
Select-String "ERROR" .\logs\errors.log | Measure-Object
```

#### PowerShell - Search by tenant
```powershell
# All operations for tenant "acme-corp"
Select-String '"tenant_id": "acme-corp"' .\logs\tenant.log
```

#### Command Line - View in real-time
```bash
# Windows: Use tail-like behavior
Get-Content .\logs\app.log -Wait -Tail 0

# Count lines in log file
(Get-Content .\logs\app.log | Measure-Object -Line).Lines
```

---

### Method 3: Browser - Using Request ID

**1. Make a request and note the request ID:**
```bash
# Open browser: http://localhost:8000/login
# Note: X-Request-ID header in Network tab
```

**2. View in DevTools (Chrome/Firefox):**
- Open: `F12` → Network tab
- Make any request (e.g., click login button)
- Click the request
- Look for: Response Headers → `X-Request-ID: d2a15178-...`

**3. Search logs with that ID:**
```powershell
# Trace entire request flow
Select-String "d2a15178-6204-44ec-935a-4c94770390c3" .\logs\app.log

# Output shows:
# [17:01:21] GET /login (200) 42ms
# [17:01:21] GET /dashboard (200) 5ms
# [17:01:22] GET /api/groups (200) 29ms
```

---

### Method 4: Parse JSON Logs (Analysis)

#### PowerShell - Parse JSON and filter
```powershell
$logs = Get-Content .\logs\app.log | ConvertFrom-Json

# Get all slow requests (> 100ms)
$logs | Where-Object { $_.duration_ms -gt 100 } | Select-Object path, duration_ms, status_code

# Get all failed requests (5xx)
$logs | Where-Object { $_.status_code -ge 500 } | Select-Object path, status_code, timestamp

# Get requests by tenant
$logs | Where-Object { $_.tenant_id -eq "default" } | Measure-Object | Select-Object Count
```

#### PowerShell - Create summary report
```powershell
$logs = Get-Content .\logs\app.log | ConvertFrom-Json

# Average response time per endpoint
$logs | Group-Object path | ForEach-Object {
    $avg = ($_.Group | Measure-Object -Property duration_ms -Average).Average
    [PSCustomObject]@{
        Endpoint = $_.Name
        AverageMs = [math]::Round($avg, 2)
        Requests = $_.Count
    }
}
```

---

### Method 5: Log Analysis with grep/Select-String

#### Find slow requests
```powershell
# Requests slower than 500ms
Select-String '"duration_ms": [5-9][0-9]{2}|[0-9]{4}' .\logs\app.log

# Example: Find POST requests that took > 1 second
Get-Content .\logs\requests.log | 
  ConvertFrom-Json | 
  Where-Object { $_.method -eq "POST" -and $_.duration_ms -gt 1000 }
```

#### Monitor for errors in real-time
```powershell
# Watch errors.log for new entries
Get-Content .\logs\errors.log -Wait -Tail 0
```

---

## 📊 Log Structure (JSON Format)

Each log line is valid JSON:

```json
{
  "timestamp": "2026-05-29T17:01:21.332915",
  "level": "INFO",
  "logger": "middleware",
  "message": "HTTP Request",
  "request_id": "d2a15178-6204-44ec-935a-4c94770390c3",
  "method": "POST",
  "path": "/auth/login",
  "status_code": 200,
  "duration_ms": 174.63,
  "tenant_id": "default",
  "ip": "127.0.0.1"
}
```

### Fields
- **timestamp**: When request was processed (ISO 8601)
- **level**: INFO, WARNING, ERROR, DEBUG
- **logger**: Which module logged it (middleware, tenant, database, etc)
- **request_id**: Unique ID to trace entire request flow
- **method**: HTTP method (GET, POST, PUT, DELETE, PATCH)
- **path**: API endpoint
- **status_code**: HTTP response (200, 401, 500, etc)
- **duration_ms**: How long request took
- **tenant_id**: Which tenant made the request
- **ip**: Client IP address

---

## 🔧 Common Log Queries

### Request Timeline
```powershell
# Show all requests for a user session (by IP)
$ip = "127.0.0.1"
Get-Content .\logs\app.log | 
  ConvertFrom-Json | 
  Where-Object { $_.ip -eq $ip } |
  Select-Object timestamp, method, path, status_code, duration_ms |
  Format-Table
```

### Performance Analysis
```powershell
# Get slowest endpoints
Get-Content .\logs\app.log | 
  ConvertFrom-Json | 
  Sort-Object duration_ms -Descending | 
  Select-Object -First 10 path, duration_ms, status_code |
  Format-Table
```

### Error Tracking
```powershell
# All errors from last hour
$oneHourAgo = (Get-Date).AddHours(-1)
Get-Content .\logs\errors.log | 
  ConvertFrom-Json | 
  Where-Object { [datetime]$_.timestamp -gt $oneHourAgo } |
  Select-Object timestamp, message, detail |
  Format-Table
```

### Tenant Usage
```powershell
# Count requests per tenant
Get-Content .\logs\app.log | 
  ConvertFrom-Json | 
  Group-Object tenant_id | 
  ForEach-Object {
    [PSCustomObject]@{
        Tenant = $_.Name
        Requests = $_.Count
    }
  }
```

---

## 🚀 Advanced: Export Logs

### Export to CSV
```powershell
Get-Content .\logs\app.log | 
  ConvertFrom-Json | 
  Export-Csv -Path logs_export.csv -NoTypeInformation
```

### Export to Excel (requires module)
```powershell
Get-Content .\logs\app.log | 
  ConvertFrom-Json | 
  Export-Excel -Path logs_export.xlsx -AutoSize
```

### Generate daily report
```powershell
$today = (Get-Date).Date
$todayLogs = Get-Content .\logs\app.log | 
  ConvertFrom-Json | 
  Where-Object { [datetime]$_.timestamp -ge $today }

$report = [PSCustomObject]@{
    Date = $today.ToString("yyyy-MM-dd")
    TotalRequests = $todayLogs.Count
    Errors = ($todayLogs | Where-Object { $_.level -eq "ERROR" }).Count
    AverageResponseTime = ($todayLogs | Measure-Object -Property duration_ms -Average).Average
}

$report | Export-Csv -Path "reports/daily_$(Get-Date -Format 'yyyy-MM-dd').csv" -NoTypeInformation
```

---

## 📈 Monitoring Dashboard Setup (Optional)

### For ELK Stack Integration
Logs are already in JSON format — ready for:
- **Elasticsearch** → Store & index logs
- **Kibana** → Visualize dashboards
- **Logstash** → Process & forward

### For CloudWatch (AWS)
```bash
# Pipe logs to CloudWatch
Get-Content .\logs\app.log | aws logs put-log-events \
  --log-group-name /avpcm/app \
  --log-stream-name requests
```

### For Splunk
Logs are JSON — Splunk auto-parses them. Just point to:
```
logs/app.log
```

---

## 🧹 Log Rotation & Cleanup

Logs auto-rotate when they exceed 10 MB:
```
app.log    → app.log.1 (old)
new app.log → app.log   (current)
```

Keeps last 10 files. Old files are automatically removed.

To manually clean:
```powershell
# Remove all log files
Remove-Item .\logs\* -Force

# Remove only old rotations (keep current)
Get-ChildItem .\logs\*.log.* | Remove-Item -Force
```

---

## ✅ Quick Start Commands

```powershell
# View all logs (last 50 lines)
Get-Content .\logs\app.log -Tail 50

# Watch logs live (like "tail -f")
Get-Content .\logs\app.log -Wait -Tail 0

# Find errors
Select-String '"level": "ERROR"' .\logs\app.log

# Count requests per endpoint
Get-Content .\logs\app.log | ConvertFrom-Json | Group-Object path | Select-Object Name, Count

# Get slowest request
Get-Content .\logs\app.log | ConvertFrom-Json | Sort-Object duration_ms -Descending | Select-Object -First 1
```

---

## 📝 Summary

| Method | Speed | Persistence | Search | Use Case |
|--------|-------|-------------|--------|----------|
| **Terminal** | Instant | Until restart | No | Development/debugging |
| **File Viewing** | Fast | Permanent | Yes | Investigation |
| **Request ID** | Medium | Yes | Yes | Tracing workflows |
| **JSON Parse** | Slow | Yes | Advanced | Analytics |
| **ELK/Kibana** | Fast | Yes | Powerful | Production monitoring |
