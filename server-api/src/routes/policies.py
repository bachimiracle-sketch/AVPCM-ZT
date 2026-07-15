from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import List, Optional
from sqlalchemy.orm import Session

from src.db.database import get_db
from src.services.policy_service import (
    create_policy,
    get_policy,
    list_policies,
    assign_policy,
    get_device_policy,
    save_compliance_report,
)

router = APIRouter(prefix="/policies", tags=["policies"])


@router.get("/ping")
def policies_ping():
    return {"ok": True, "message": "policies route working"}


class PolicyRuleRequest(BaseModel):
    check_type: str
    mode: str
    action: Optional[str] = None
    parameters: Optional[dict] = {}


class CreatePolicyRequest(BaseModel):
    name: str
    description: Optional[str] = None
    rules: List[PolicyRuleRequest] = []


class AssignPolicyRequest(BaseModel):
    policy_id: str
    device_id: str


class ComplianceResultItem(BaseModel):
    rule_id: str
    check_type: str
    mode: str
    status: str
    detail: Optional[str] = None


class ComplianceReportRequest(BaseModel):
    device_id: str
    policy_id: str
    overall_status: str
    results: List[ComplianceResultItem] = []


@router.post("/create")
def create_new_policy(req: CreatePolicyRequest, db: Session = Depends(get_db)):
    result, status_code = create_policy(
        db=db,
        name=req.name,
        description=req.description or "",
        rules=[r.model_dump() for r in req.rules],
    )

    if status_code not in (200, 201):
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result


@router.get("/list")
def list_all_policies(db: Session = Depends(get_db)):
    result, status_code = list_policies(db=db)

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result


@router.post("/assign")
def assign_policy_to_device(req: AssignPolicyRequest, db: Session = Depends(get_db)):
    result, status_code = assign_policy(
        db=db,
        policy_id=req.policy_id,
        device_id=req.device_id,
    )

    if status_code not in (200, 201):
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result


@router.get("/device/{device_id}")
def get_policy_for_device(device_id: str, db: Session = Depends(get_db)):
    result, status_code = get_device_policy(db, device_id)

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result


@router.get("/{policy_id}")
def get_single_policy(policy_id: str, db: Session = Depends(get_db)):
    result, status_code = get_policy(db=db, policy_id=policy_id)

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result

@router.post("/compliance/report")
def submit_compliance_report(req: ComplianceReportRequest, db: Session = Depends(get_db)):
    result, status_code = save_compliance_report(
        db=db,
        device_id=req.device_id,
        policy_id=req.policy_id,
        overall_status=req.overall_status,
        results=[r.model_dump() for r in req.results],
    )

    if status_code != 200:
        raise HTTPException(status_code=status_code, detail=result["error"])

    return result