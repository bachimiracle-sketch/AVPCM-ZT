import json


def _normalise_payload(job: dict) -> dict:
    """Ensure job payload is a dict — SQLite stores it as a JSON string."""
    payload = job.get("payload", {})
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except Exception:
            payload = {}
    job["payload"] = payload
    return job


def dispatch_job(job: dict):
    job = _normalise_payload(job)
    job_type = job.get("type")

    if job_type == "SCAN":
        from executors.scan_executor import execute_scan_job
        return execute_scan_job(job)

    elif job_type == "PATCH":
        from executors.patch_executor import execute_patch_job
        # Always go through execute_patch_job — it handles all tiers internally
        if not job["payload"].get("action"):
            job["payload"]["action"] = "update"
        return execute_patch_job(job)

    elif job_type == "VERIFY":
        from executors.verify_executor import execute_verify_job
        return execute_verify_job(job)

    elif job_type == "INVENTORY":
        # Run a basic + software inventory scan
        from executors.scan_executor import run_basic_inventory_scan, run_software_inventory_scan
        return {
            "status": "SUCCESS",
            "inventory": run_basic_inventory_scan(),
            "software": run_software_inventory_scan(),
        }

    elif job_type == "COMPLIANCE_CHECK":
        # Trigger compliance cycle and return result
        import sys, os
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from compliance.compliance_executor import run_compliance_checks
        policy = job.get("payload", {}).get("policy") or {}
        if not policy:
            return {"status": "SUCCESS", "message": "No policy in payload — compliance cycle will run on next scheduled check"}
        result = run_compliance_checks(policy)
        return {
            "status": "SUCCESS",
            "overall_status": result.get("overall_status"),
            "message": f"Compliance check complete: {result.get('overall_status')}",
        }

    raise ValueError(f"Unsupported job type: {job_type}")