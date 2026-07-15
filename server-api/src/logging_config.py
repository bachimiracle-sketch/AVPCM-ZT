"""
Logging Configuration for Phase 4A

Enables structured JSON logging to both console and rotating log files.
Logs are stored in /logs/ directory with automatic rotation.
"""

import logging
import json
from logging.handlers import RotatingFileHandler
from pathlib import Path
from datetime import datetime


def setup_logging(log_dir: str = "logs", max_bytes: int = 10485760, backup_count: int = 10):
    """
    Configure logging for the application.
    
    Args:
        log_dir: Directory to store log files (default: "logs")
        max_bytes: Max size per log file before rotation (default: 10MB)
        backup_count: Number of backup files to keep (default: 10)
    """
    
    # Create logs directory if it doesn't exist
    log_path = Path(log_dir)
    log_path.mkdir(exist_ok=True)
    
    # Root logger configuration
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    
    # Remove default handler if exists
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)
    
    # JSON formatter
    class JSONFormatter(logging.Formatter):
        def format(self, record):
            log_data = {
                "timestamp": datetime.utcnow().isoformat(),
                "level": record.levelname,
                "logger": record.name,
                "message": record.getMessage(),
            }
            
            # Add extra fields if present
            if hasattr(record, "request_id"):
                log_data["request_id"] = record.request_id
            if hasattr(record, "duration_ms"):
                log_data["duration_ms"] = record.duration_ms
            if hasattr(record, "tenant_id"):
                log_data["tenant_id"] = record.tenant_id
            if hasattr(record, "method"):
                log_data["method"] = record.method
            if hasattr(record, "path"):
                log_data["path"] = record.path
            if hasattr(record, "status_code"):
                log_data["status_code"] = record.status_code
            
            return json.dumps(log_data, default=str)
    
    json_formatter = JSONFormatter()
    
    # Console handler (stdout - what you see in terminal)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(json_formatter)
    root_logger.addHandler(console_handler)
    
    # File handlers with rotation
    
    # 1. All logs (info and above)
    all_logs_file = log_path / "app.log"
    all_handler = RotatingFileHandler(
        all_logs_file,
        maxBytes=max_bytes,
        backupCount=backup_count
    )
    all_handler.setLevel(logging.INFO)
    all_handler.setFormatter(json_formatter)
    root_logger.addHandler(all_handler)
    
    # 2. Errors only
    error_logs_file = log_path / "errors.log"
    error_handler = RotatingFileHandler(
        error_logs_file,
        maxBytes=max_bytes,
        backupCount=backup_count
    )
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(json_formatter)
    root_logger.addHandler(error_handler)
    
    # 3. Requests only (HTTP traffic)
    requests_logs_file = log_path / "requests.log"
    requests_handler = RotatingFileHandler(
        requests_logs_file,
        maxBytes=max_bytes,
        backupCount=backup_count
    )
    requests_handler.setLevel(logging.INFO)
    requests_handler.setFormatter(json_formatter)
    requests_logger = logging.getLogger("middleware")
    requests_logger.addHandler(requests_handler)
    
    # 4. Tenant operations only
    tenant_logs_file = log_path / "tenant.log"
    tenant_handler = RotatingFileHandler(
        tenant_logs_file,
        maxBytes=max_bytes,
        backupCount=backup_count
    )
    tenant_handler.setLevel(logging.INFO)
    tenant_handler.setFormatter(json_formatter)
    tenant_logger = logging.getLogger("tenant")
    tenant_logger.addHandler(tenant_handler)
    
    # 5. Database operations only
    db_logs_file = log_path / "database.log"
    db_handler = RotatingFileHandler(
        db_logs_file,
        maxBytes=max_bytes,
        backupCount=backup_count
    )
    db_handler.setLevel(logging.INFO)
    db_handler.setFormatter(json_formatter)
    db_logger = logging.getLogger("sqlalchemy")
    db_logger.addHandler(db_handler)
    
    return {
        "all_logs": str(all_logs_file),
        "errors": str(error_logs_file),
        "requests": str(requests_logs_file),
        "tenant": str(tenant_logs_file),
        "database": str(db_logs_file),
    }
