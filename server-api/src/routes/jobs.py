import uuid
import json
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session
from typing import Optional

from src.db.database import get_db
from src.services.agent_service import generate_remediation_job, handle_verify_result

router = APIRouter(prefix="/jobs", tags=["jobs"])


@router.get("/ping")
def jobs_ping():
    return {"ok": True, "message": "jobs route working"}


class CreateJobRequest(BaseModel):
    device_id: str
    type: str
    payload: dict


@router.post("/create")
def create_job(req: CreateJobRequest, db: Session = Depends(get_db)):
    job_id = str(uuid.uuid4())
    db.execute(
        text("""
            INSERT INTO jobs (job_id, device_id, type, status, payload)
            VALUES (:job_id, :device_id, :type, 'PENDING', :payload)
        """),
        {
            "job_id": job_id,
            "device_id": req.device_id,
            "type": req.type,
            "payload": json.dumps(req.payload)
        }
    )
    db.commit()
    return {"ok": True, "job_id": job_id, "message": "Job created successfully"}


class GenerateRemediationRequest(BaseModel):
    finding_id: str


@router.post("/generate-remediation")
def generate_remediation(req: GenerateRemediationRequest, db: Session = Depends(get_db)):
    result, status_code = generate_remediation_job(db, req.finding_id)
    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])
    return result


class VerifyResultRequest(BaseModel):
    finding_id: str
    verified: bool
    message: str


@router.post("/verify-result")
def verify_result(req: VerifyResultRequest, db: Session = Depends(get_db)):
    result, status_code = handle_verify_result(
        db=db,
        finding_id=req.finding_id,
        verified=req.verified,
        message=req.message,
    )
    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])
    return result


# ── Grouped jobs API ──────────────────────────────────────────────────────────
# Returns parent jobs with sub-job counts and summary — used by the jobs page

@router.get("/grouped")
def get_grouped_jobs(
    device_id: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 50,
    db: Session = Depends(get_db)
):
    """
    Returns top-level (parent) jobs only.
    Each job includes counts of sub-jobs (PATCH, VERIFY) and their statuses.
    """
    conditions = ["j.parent_job_id IS NULL"]
    params = {"limit": limit}

    if device_id:
        conditions.append("j.device_id = :device_id")
        params["device_id"] = device_id
    if status:
        conditions.append("j.status = :status")
        params["status"] = status.upper()

    where = "WHERE " + " AND ".join(conditions)

    rows = db.execute(text(f"""
        SELECT j.job_id, j.device_id, d.hostname, j.type, j.status,
               j.created_at, j.completed_at, j.last_message, j.payload
        FROM jobs j
        JOIN devices d ON j.device_id = d.device_id
        {where}
        ORDER BY j.created_at DESC
        LIMIT :limit
    """), params).fetchall()

    result = []
    for r in rows:
        # Count sub-jobs
        sub_counts = db.execute(text("""
            SELECT status, COUNT(*) as cnt
            FROM jobs WHERE parent_job_id = :pid
            GROUP BY status
        """), {"pid": r[0]}).fetchall()

        sub_total    = sum(s[1] for s in sub_counts)
        sub_success  = sum(s[1] for s in sub_counts if s[0] == "SUCCESS")
        sub_failed   = sum(s[1] for s in sub_counts if s[0] == "FAILED")
        sub_pending  = sum(s[1] for s in sub_counts if s[0] in ("PENDING","CLAIMED","RUNNING"))

        result.append({
            "job_id": str(r[0]),
            "device_id": r[1],
            "hostname": r[2] or r[1],
            "type": r[3],
            "status": r[4],
            "created_at": str(r[5]),
            "completed_at": str(r[6]) if r[6] else None,
            "last_message": r[7],
            "payload": r[8],
            "sub_total": sub_total,
            "sub_success": sub_success,
            "sub_failed": sub_failed,
            "sub_pending": sub_pending,
        })

    return {"jobs": result}


@router.get("/{job_id}/sub-jobs")
def get_sub_jobs(job_id: str, db: Session = Depends(get_db)):
    """Returns all sub-jobs (PATCH + VERIFY) for a parent job."""
    rows = db.execute(text("""
        SELECT j.job_id, j.type, j.status, j.created_at, j.completed_at,
               j.last_message, j.payload,
               f.cve, f.severity, f.title, f.affected_component, f.state as finding_state
        FROM jobs j
        LEFT JOIN (
            SELECT finding_id, cve, severity, title, affected_component, state,
                   json_extract(payload_data, '$.finding_id') as fid
            FROM (
                SELECT finding_id, cve, severity, title, affected_component, state,
                       finding_id as payload_data
                FROM findings
            )
        ) f ON json_extract(j.payload, '$.finding_id') = f.finding_id
        WHERE j.parent_job_id = :pid
        ORDER BY j.type, j.created_at ASC
    """), {"pid": job_id}).fetchall()

    # Simpler query - just get sub-jobs with finding info via separate lookup
    rows = db.execute(text("""
        SELECT job_id, type, status, created_at, completed_at, last_message, payload
        FROM jobs WHERE parent_job_id = :pid
        ORDER BY type, created_at ASC
    """), {"pid": job_id}).fetchall()

    sub_jobs = []
    for r in rows:
        payload = {}
        try:
            payload = json.loads(r[6]) if r[6] else {}
        except Exception:
            pass

        finding_info = None
        finding_id = payload.get("finding_id")
        if finding_id:
            f = db.execute(text("""
                SELECT cve, severity, title, affected_component, state
                FROM findings WHERE finding_id = :fid
            """), {"fid": finding_id}).fetchone()
            if f:
                finding_info = {
                    "cve": f[0], "severity": f[1],
                    "title": f[2], "component": f[3], "state": f[4]
                }

        sub_jobs.append({
            "job_id": str(r[0]),
            "type": r[1],
            "status": r[2],
            "created_at": str(r[3]),
            "completed_at": str(r[4]) if r[4] else None,
            "last_message": r[5],
            "software_name": payload.get("software_name"),
            "finding_id": finding_id,
            "finding": finding_info,
        })

    return {"sub_jobs": sub_jobs, "total": len(sub_jobs)}