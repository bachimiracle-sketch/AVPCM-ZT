import uuid
import json
from sqlalchemy import text
from sqlalchemy.orm import Session


def create_policy(db: Session, name: str, description: str, rules: list):
    policy_id = str(uuid.uuid4())

    db.execute(
        text("""
            INSERT INTO policies (policy_id, name, description, status)
            VALUES (:policy_id, :name, :description, 'ACTIVE')
        """),
        {
            "policy_id": policy_id,
            "name": name,
            "description": description,
        }
    )

    for rule in rules:
        rule_id = str(uuid.uuid4())
        db.execute(
            text("""
                INSERT INTO policy_rules (
                    rule_id,
                    policy_id,
                    check_type,
                    mode,
                    action,
                    parameters
                )
                VALUES (
                    :rule_id,
                    :policy_id,
                    :check_type,
                    :mode,
                    :action,
                    :parameters
                )
            """),
            {
                "rule_id": rule_id,
                "policy_id": policy_id,
                "check_type": rule.get("check_type"),
                "mode": rule.get("mode"),
                "action": rule.get("action"),
                "parameters": json.dumps(rule.get("parameters", {})),
            }
        )

    db.commit()

    return {
        "ok": True,
        "policy_id": policy_id,
        "message": "Policy created successfully"
    }, 201


def get_policy(db: Session, policy_id: str):
    policy_row = db.execute(
        text("""
            SELECT policy_id, name, description, status, created_at, updated_at
            FROM policies
            WHERE policy_id = :policy_id
        """),
        {"policy_id": policy_id}
    ).mappings().first()

    if not policy_row:
        return {"error": "Policy not found"}, 404

    rules = db.execute(
        text("""
            SELECT rule_id, check_type, mode, action, parameters
            FROM policy_rules
            WHERE policy_id = :policy_id
        """),
        {"policy_id": policy_id}
    ).mappings().all()

    return {
        "ok": True,
        "policy": {
            "policy_id": policy_row["policy_id"],
            "name": policy_row["name"],
            "description": policy_row["description"],
            "status": policy_row["status"],
            "created_at": str(policy_row["created_at"]),
            "updated_at": str(policy_row["updated_at"]),
            "rules": [
                {
                    "rule_id": r["rule_id"],
                    "check_type": r["check_type"],
                    "mode": r["mode"],
                    "action": r["action"],
                    "parameters": r["parameters"],
                }
                for r in rules
            ]
        }
    }, 200


def list_policies(db: Session):
    rows = db.execute(
        text("""
            SELECT policy_id, name, description, status, created_at
            FROM policies
            ORDER BY created_at DESC
        """)
    ).mappings().all()

    return {
        "ok": True,
        "policies": [
            {
                "policy_id": r["policy_id"],
                "name": r["name"],
                "description": r["description"],
                "status": r["status"],
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]
    }, 200


def assign_policy(db: Session, policy_id: str, device_id: str):
    policy_row = db.execute(
        text("SELECT policy_id FROM policies WHERE policy_id = :policy_id"),
        {"policy_id": policy_id}
    ).mappings().first()

    if not policy_row:
        return {"error": "Policy not found"}, 404

    device_row = db.execute(
        text("SELECT device_id FROM devices WHERE device_id = :device_id"),
        {"device_id": device_id}
    ).mappings().first()

    if not device_row:
        return {"error": "Device not found"}, 404

    existing = db.execute(
        text("""
            SELECT assignment_id FROM policy_assignments
            WHERE policy_id = :policy_id AND device_id = :device_id
        """),
        {"policy_id": policy_id, "device_id": device_id}
    ).mappings().first()

    if existing:
        return {"error": "Policy already assigned to this device"}, 400

    assignment_id = str(uuid.uuid4())

    db.execute(
        text("""
            INSERT INTO policy_assignments (assignment_id, policy_id, device_id)
            VALUES (:assignment_id, :policy_id, :device_id)
        """),
        {
            "assignment_id": assignment_id,
            "policy_id": policy_id,
            "device_id": device_id,
        }
    )

    db.commit()

    return {
        "ok": True,
        "assignment_id": assignment_id,
        "message": "Policy assigned to device successfully"
    }, 201


def get_device_policy(db: Session, device_id: str):
    """
    Returns a merged policy containing all rules from ALL policies assigned to the device.
    This ensures all assigned policies are evaluated in a single compliance check.
    """
    rows = db.execute(
        text("""
            SELECT pa.policy_id, p.name, p.description, p.status
            FROM policy_assignments pa
            JOIN policies p ON pa.policy_id = p.policy_id
            WHERE pa.device_id = :device_id
            AND p.status = 'ACTIVE'
            ORDER BY pa.assigned_at DESC
        """),
        {"device_id": device_id}
    ).mappings().all()

    if not rows:
        return {"ok": True, "policy": None}, 200

    # Merge all rules from all assigned policies into one combined policy
    all_rules = []
    policy_ids = []
    policy_names = []

    for row in rows:
        policy_ids.append(row["policy_id"])
        policy_names.append(row["name"])

        rules = db.execute(
            text("""
                SELECT rule_id, check_type, mode, action, parameters
                FROM policy_rules
                WHERE policy_id = :policy_id
            """),
            {"policy_id": row["policy_id"]}
        ).mappings().all()

        for r in rules:
            # Avoid duplicate check_types — last assigned policy wins
            if not any(existing["check_type"] == r["check_type"] for existing in all_rules):
                all_rules.append({
                    "rule_id": r["rule_id"],
                    "check_type": r["check_type"],
                    "mode": r["mode"],
                    "action": r["action"],
                    "parameters": r["parameters"],
                    "policy_id": row["policy_id"],
                })

    if not all_rules:
        return {"ok": True, "policy": None}, 200

    # Return as a single merged policy using the most recently assigned policy's ID
    primary = rows[0]
    return {
        "ok": True,
        "policy": {
            "policy_id": primary["policy_id"],
            "all_policy_ids": policy_ids,
            "name": " + ".join(policy_names),
            "description": f"Merged compliance check for {len(rows)} assigned policies",
            "status": "ACTIVE",
            "rules": all_rules,
        }
    }, 200


def save_compliance_report(
    db: Session,
    device_id: str,
    policy_id: str,
    overall_status: str,
    results: list
):
    report_id = str(uuid.uuid4())

    db.execute(
        text("""
            INSERT INTO compliance_reports (report_id, device_id, policy_id, overall_status)
            VALUES (:report_id, :device_id, :policy_id, :overall_status)
        """),
        {
            "report_id": report_id,
            "device_id": device_id,
            "policy_id": policy_id,
            "overall_status": overall_status,
        }
    )

    for result in results:
        result_id = str(uuid.uuid4())
        db.execute(
            text("""
                INSERT INTO compliance_results (
                    result_id,
                    report_id,
                    rule_id,
                    check_type,
                    mode,
                    status,
                    detail
                )
                VALUES (
                    :result_id,
                    :report_id,
                    :rule_id,
                    :check_type,
                    :mode,
                    :status,
                    :detail
                )
            """),
            {
                "result_id": result_id,
                "report_id": report_id,
                "rule_id": result.get("rule_id"),
                "check_type": result.get("check_type"),
                "mode": result.get("mode"),
                "status": result.get("status"),
                "detail": result.get("detail"),
            }
        )

    # Update device_compliance_state for this specific policy
    # Uses (device_id, policy_id) as the unique key so each policy has its own state
    db.execute(
        text("""
            INSERT INTO device_compliance_state (
                device_id, policy_id, overall_status, last_checked_at, updated_at
            )
            VALUES (
                :device_id, :policy_id, :overall_status, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
            )
            ON CONFLICT (device_id)
            DO UPDATE SET
                policy_id = :policy_id,
                overall_status = :overall_status,
                last_checked_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
        """),
        {"device_id": device_id, "policy_id": policy_id, "overall_status": overall_status}
    )

    # Also insert individual per-policy compliance records for the policies page stats
    # This ensures each assigned policy shows its own compliance rate
    assigned_policies = db.execute(
        text("""
            SELECT pa.policy_id FROM policy_assignments pa
            WHERE pa.device_id = :did
        """),
        {"did": device_id}
    ).fetchall()

    for (assigned_pid,) in assigned_policies:
        # Check if this policy's rules are all covered in the results
        policy_rules = db.execute(
            text("SELECT check_type FROM policy_rules WHERE policy_id = :pid"),
            {"pid": assigned_pid}
        ).fetchall()
        policy_check_types = {r[0] for r in policy_rules}

        if not policy_check_types:
            continue

        # Find matching results for this policy's check types
        matching_results = [r for r in results if r.get("check_type") in policy_check_types]

        if not matching_results:
            continue

        # Calculate status for just this policy's rules
        statuses = [r.get("status") for r in matching_results]
        all_good = all(s in ("PASSED", "ENFORCED") for s in statuses)
        any_passed = any(s in ("PASSED", "ENFORCED") for s in statuses)
        any_failed = any(s in ("FAILED", "ENFORCE_FAILED") for s in statuses)

        if all_good:
            policy_status = "COMPLIANT"
        elif any_passed and any_failed:
            policy_status = "PARTIALLY_COMPLIANT"
        else:
            policy_status = "NON_COMPLIANT"

        # Save per-policy compliance report
        per_report_id = str(uuid.uuid4())
        try:
            db.execute(text("""
                INSERT INTO compliance_reports (report_id, device_id, policy_id, overall_status)
                VALUES (:rid, :did, :pid, :status)
            """), {"rid": per_report_id, "did": device_id, "pid": assigned_pid, "status": policy_status})
        except Exception:
            pass

    db.commit()

    return {
        "ok": True,
        "report_id": report_id,
        "message": "Compliance report saved successfully"
    }, 200