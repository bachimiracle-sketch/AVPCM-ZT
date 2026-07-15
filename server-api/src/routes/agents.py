from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session
import inspect
import src.services.agent_service as agent_service_module
from src.db.database import get_db
from src.services.agent_service import (
    enroll_agent,
    heartbeat,
    get_pending_job,
    claim_job,
    update_job_status,
    get_device_scan_state,
    report_remediation_result as report_remediation_result_service,
)
router = APIRouter(prefix="/agents", tags=["agents"])


@router.get("/ping")
def agents_ping():
    return {"ok": True, "message": "agents route working"}


class EnrollRequest(BaseModel):
    enrollment_key: str
    hostname: str
    os_version: str | None = None
    agent_version: str | None = None
    # Tenant isolation fields — extracted from the provisioning code
    tenant_id: str | None = None   # group_id the agent believes it belongs to
    sig:       str | None = None   # HMAC sig from provisioning code (server verifies)


@router.post("/enroll")
def enroll(req: EnrollRequest, db: Session = Depends(get_db)):
    """
    Register a device. Returns a device-scoped bearer token and the canonical
    tenant_id so the agent can confirm it enrolled in the correct organisation.
    """
    result = enroll_agent(
        db=db,
        enrollment_key=req.enrollment_key,
        hostname=req.hostname,
        os_version=req.os_version,
        agent_version=req.agent_version,
        tenant_id=req.tenant_id,
        sig=req.sig,
    )

    if not result["ok"]:
        return {"ok": False, "error": result["error"]}

    return {
        "ok":        True,
        "device_id": result["device_id"],
        "token":     result.get("token"),
        "tenant_id": result.get("tenant_id"),
    }


@router.get("/validate-tenant")
def validate_tenant(tenant_id: str = Query(...), db: Session = Depends(get_db)):
    """
    Called by agents on every startup to confirm they are connected to the
    correct server / organisation.

    Returns ok=True only if tenant_id maps to a known group in THIS server
    instance.  An agent receiving ok=False must abort — it is not talking to
    its assigned server.
    """
    row = db.execute(
        text("SELECT group_id, name FROM device_groups WHERE group_id = :gid"),
        {"gid": tenant_id},
    ).mappings().first()

    if not row:
        return {"ok": False, "error": "UNKNOWN_TENANT"}

    return {
        "ok":          True,
        "tenant_id":   row["group_id"],
        "tenant_name": row["name"],
    }


class HeartbeatRequest(BaseModel):
    device_id: str



class ClaimJobRequest(BaseModel):
    job_id: str
    device_id: str

class UpdateJobRequest(BaseModel):
    job_id: str
    device_id: str
    status: str
    progress: int | None = None
    message: str | None = None

class RemediationReportRequest(BaseModel):
    job_id: str
    device_id: str
    status: str
    message: str | None = None

@router.post("/heartbeat")
def agent_heartbeat(req: HeartbeatRequest, db: Session = Depends(get_db)):
    result = heartbeat(db=db, device_id=req.device_id)

    if not result["ok"]:
        return {"ok": False, "error": result["error"]}

    return {"ok": True}


@router.get("/jobs/pending")
def fetch_pending_job(device_id: str = Query(...), db: Session = Depends(get_db)):
    result, status_code = get_pending_job(db, device_id)

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result

@router.post("/jobs/claim")
def claim_pending_job(req: ClaimJobRequest, db: Session = Depends(get_db)):
    result, status_code = claim_job(db, req.job_id, req.device_id)

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result


@router.post("/jobs/update")
def update_job(req: UpdateJobRequest, db: Session = Depends(get_db)):
    print("LOADED_AGENT_SERVICE_FILE:", agent_service_module.__file__)
    print("RUNTIME_UPDATE_JOB_STATUS_SIGNATURE:", inspect.signature(agent_service_module.update_job_status))
    result, status_code = update_job_status(
        db=db,
        job_id=req.job_id,
        device_id=req.device_id,
        status=req.status,
        progress=req.progress,
        message=req.message,
    )

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result

@router.post("/remediation/report")
def remediation_report(req: RemediationReportRequest, db: Session = Depends(get_db)):
    result, status_code = report_remediation_result_service(
        db=db,
        job_id=req.job_id,
        device_id=req.device_id,
        status=req.status,
        message=req.message,
    )

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result

@router.get("/scan-state")
def fetch_scan_state(device_id: str = Query(...), db: Session = Depends(get_db)):
    result, status_code = get_device_scan_state(db, device_id)

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result