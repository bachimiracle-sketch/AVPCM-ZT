from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import List
from sqlalchemy.orm import Session

from src.db.database import get_db
from src.services.agent_service import save_scan_report

router = APIRouter(prefix="/scans", tags=["scans"])


@router.get("/ping")
def scans_ping():
    return {"ok": True, "message": "scans route working"}

class FindingItem(BaseModel):
    cve: str | None = None
    severity: str
    cvss: float | None = None
    title: str
    affected_component: str | None = None
    evidence: str | None = None
    fix_available: bool = False
    recommended_fix: str | None = None


class ScanReportRequest(BaseModel):
    job_id: str
    device_id: str
    scan_type: str
    status: str = "COMPLETED"
    scan_data: dict | list | None = None
    findings: List[FindingItem] = []

@router.post("/report")
def report_scan(req: ScanReportRequest, db: Session = Depends(get_db)):
    findings_data = [finding.model_dump() for finding in req.findings]

    try:
        result, status_code = save_scan_report(
            db=db,
            job_id=req.job_id,
            device_id=req.device_id,
            scan_type=req.scan_type,
            status=req.status,
            findings=findings_data,
            scan_data=req.scan_data,
        )
    except Exception as e:
        print("SCAN REPORT ERROR:", e)
        raise

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result