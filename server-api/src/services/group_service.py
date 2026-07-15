"""
src/services/group_service.py

All device group CRUD operations.
"""

import uuid
from datetime import datetime
from sqlalchemy import text
from sqlalchemy.orm import Session


def create_group(db: Session, name: str, description: str | None,
                 parent_group_id: str | None, created_by: str) -> dict:
    group_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat()
    db.execute(text("""
        INSERT INTO device_groups (group_id, name, description, parent_group_id, created_by, created_at)
        VALUES (:gid, :name, :desc, :parent, :creator, :now)
    """), {"gid": group_id, "name": name, "desc": description,
           "parent": parent_group_id, "creator": created_by, "now": now})
    db.commit()
    return {"ok": True, "group_id": group_id, "name": name}


def list_groups(db: Session, parent_group_id: str | None = None) -> list:
    """List top-level groups (parent_group_id=None) or sub-groups of a parent."""
    if parent_group_id is None:
        rows = db.execute(text("""
            SELECT g.group_id, g.name, g.description, g.parent_group_id, g.created_at,
                   COUNT(DISTINCT d.device_id) as device_count,
                   (SELECT username FROM users u WHERE u.group_id = g.group_id
                    AND u.role = 'NETWORK_ADMIN' LIMIT 1) as network_admin
            FROM device_groups g
            LEFT JOIN devices d ON d.group_id = g.group_id
            WHERE g.parent_group_id IS NULL
            GROUP BY g.group_id
        """)).fetchall()
    else:
        rows = db.execute(text("""
            SELECT g.group_id, g.name, g.description, g.parent_group_id, g.created_at,
                   COUNT(DISTINCT d.device_id) as device_count,
                   (SELECT username FROM users u WHERE u.group_id = g.group_id
                    AND u.role = 'NETWORK_ADMIN' LIMIT 1) as network_admin
            FROM device_groups g
            LEFT JOIN devices d ON d.group_id = g.group_id
            WHERE g.parent_group_id = :parent
            GROUP BY g.group_id
        """), {"parent": parent_group_id}).fetchall()

    return [dict(r._mapping) for r in rows]


def get_group(db: Session, group_id: str) -> dict | None:
    row = db.execute(
        text("SELECT * FROM device_groups WHERE group_id = :gid"),
        {"gid": group_id}
    ).fetchone()
    return dict(row._mapping) if row else None


def update_group(db: Session, group_id: str, name: str | None,
                 description: str | None) -> dict:
    if name:
        db.execute(text("UPDATE device_groups SET name = :name WHERE group_id = :gid"),
                   {"name": name, "gid": group_id})
    if description is not None:
        db.execute(text("UPDATE device_groups SET description = :desc WHERE group_id = :gid"),
                   {"desc": description, "gid": group_id})
    db.commit()
    return {"ok": True}


def delete_group(db: Session, group_id: str) -> dict:
    # Check no devices are assigned
    count = db.execute(
        text("SELECT COUNT(*) FROM devices WHERE group_id = :gid"),
        {"gid": group_id}
    ).scalar()
    if count and count > 0:
        return {"ok": False, "error": "Cannot delete group with assigned devices"}
    # Check no sub-groups
    sub_count = db.execute(
        text("SELECT COUNT(*) FROM device_groups WHERE parent_group_id = :gid"),
        {"gid": group_id}
    ).scalar()
    if sub_count and sub_count > 0:
        return {"ok": False, "error": "Cannot delete group with sub-groups"}
    db.execute(text("DELETE FROM device_groups WHERE group_id = :gid"), {"gid": group_id})
    db.commit()
    return {"ok": True}


def assign_device_to_group(db: Session, device_id: str, group_id: str | None) -> dict:
    """Super Admin only — reassign a device to a group or unassign (None)."""
    db.execute(
        text("UPDATE devices SET group_id = :gid WHERE device_id = :did"),
        {"gid": group_id, "did": device_id}
    )
    db.commit()
    return {"ok": True}


def get_group_stats(db: Session, group_id: str) -> dict:
    """KPI stats for a single group."""
    devices = db.execute(
        text("SELECT COUNT(*) FROM devices WHERE group_id = :gid AND status = 'ACTIVE'"),
        {"gid": group_id}
    ).scalar() or 0

    findings = db.execute(text("""
        SELECT COUNT(*) FROM findings f
        JOIN devices d ON d.device_id = f.device_id
        WHERE d.group_id = :gid AND f.state = 'OPEN'
    """), {"gid": group_id}).scalar() or 0

    critical = db.execute(text("""
        SELECT COUNT(*) FROM findings f
        JOIN devices d ON d.device_id = f.device_id
        WHERE d.group_id = :gid AND f.state = 'OPEN' AND f.severity = 'CRITICAL'
    """), {"gid": group_id}).scalar() or 0

    compliant = db.execute(text("""
        SELECT COUNT(*) FROM device_compliance_state dcs
        JOIN devices d ON d.device_id = dcs.device_id
        WHERE d.group_id = :gid AND dcs.overall_status = 'COMPLIANT'
    """), {"gid": group_id}).scalar() or 0

    total_with_compliance = db.execute(text("""
        SELECT COUNT(*) FROM device_compliance_state dcs
        JOIN devices d ON d.device_id = dcs.device_id
        WHERE d.group_id = :gid
    """), {"gid": group_id}).scalar() or 0

    compliance_rate = round((compliant / total_with_compliance) * 100) if total_with_compliance > 0 else 0

    return {
        "group_id": group_id,
        "devices_count": devices,
        "findings_count": findings,
        "critical_findings": critical,
        "compliance_rate": compliance_rate,
    }


def get_all_group_stats(db: Session) -> list:
    """Super Admin — one stats dict per group."""
    groups = list_groups(db)
    return [get_group_stats(db, g["group_id"]) | g for g in groups]


def list_users(db: Session) -> list:
    rows = db.execute(text("""
        SELECT u.user_id, u.username, u.role, u.status, u.last_login,
               u.group_id, g.name as group_name
        FROM users u
        LEFT JOIN device_groups g ON g.group_id = u.group_id
        ORDER BY u.created_at DESC
    """)).fetchall()
    return [dict(r._mapping) for r in rows]


def set_user_status(db: Session, user_id: str, status: str) -> dict:
    db.execute(
        text("UPDATE users SET status = :s WHERE user_id = :uid"),
        {"s": status, "uid": user_id}
    )
    db.commit()
    return {"ok": True}


def reset_user_password(db: Session, user_id: str, new_password: str) -> dict:
    import hashlib
    phash = hashlib.sha256(new_password.encode()).hexdigest()
    db.execute(
        text("UPDATE users SET password_hash = :ph WHERE user_id = :uid"),
        {"ph": phash, "uid": user_id}
    )
    db.commit()
    return {"ok": True}