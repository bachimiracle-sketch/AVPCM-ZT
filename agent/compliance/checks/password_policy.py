"""
Password Policy Compliance Check
Verifies Windows password policy settings meet minimum security requirements.
"""
import subprocess


def _get_password_policy() -> dict:
    """Read local security policy via net accounts."""
    try:
        r = subprocess.run(
            ["net", "accounts"],
            capture_output=True, text=True, timeout=15
        )
        lines = r.stdout.splitlines()
        policy = {}
        for line in lines:
            line = line.strip()
            if "Minimum password length" in line:
                parts = line.split(":")
                if len(parts) == 2:
                    try:
                        policy["min_length"] = int(parts[1].strip().split()[0])
                    except ValueError:
                        policy["min_length"] = 0
            elif "Maximum password age" in line:
                parts = line.split(":")
                if len(parts) == 2:
                    try:
                        val = parts[1].strip().split()[0]
                        policy["max_age"] = int(val) if val.isdigit() else 999
                    except (ValueError, IndexError):
                        policy["max_age"] = 999
            elif "Password history length" in line:
                parts = line.split(":")
                if len(parts) == 2:
                    try:
                        policy["history"] = int(parts[1].strip().split()[0])
                    except ValueError:
                        policy["history"] = 0
            elif "Lockout threshold" in line:
                parts = line.split(":")
                if len(parts) == 2:
                    try:
                        val = parts[1].strip().split()[0]
                        policy["lockout_threshold"] = int(val) if val.isdigit() else 0
                    except (ValueError, IndexError):
                        policy["lockout_threshold"] = 0
        return policy
    except Exception as e:
        return {"error": str(e)}


def _enforce_min_length(min_len: int) -> dict:
    """Set minimum password length via secedit."""
    try:
        import tempfile, os
        cfg = f"[System Access]\nMinimumPasswordLength = {min_len}\n"
        with tempfile.NamedTemporaryFile(mode='w', suffix='.inf', delete=False) as f:
            f.write(cfg)
            tmp = f.name
        r = subprocess.run(
            ["secedit", "/configure", "/cfg", tmp, "/areas", "SECURITYPOLICY"],
            capture_output=True, text=True, timeout=30
        )
        os.unlink(tmp)
        return {"ok": r.returncode == 0, "msg": r.stdout.strip() or r.stderr.strip()}
    except Exception as e:
        return {"ok": False, "msg": str(e)}


def check_password_policy(mode: str = "assess", parameters: dict | None = None) -> dict:
    params        = parameters or {}
    required_len  = params.get("min_length", 8)
    required_age  = params.get("max_age_days", 90)
    required_hist = params.get("history_count", 5)
    require_lock  = params.get("require_lockout", True)

    policy = _get_password_policy()

    if "error" in policy:
        return {
            "status": "FAILED",
            "detail": f"Could not read password policy: {policy['error']}"
        }

    issues = []
    current_len  = policy.get("min_length", 0)
    current_age  = policy.get("max_age", 999)
    current_hist = policy.get("history", 0)
    current_lock = policy.get("lockout_threshold", 0)

    if current_len < required_len:
        issues.append(f"Min length {current_len} < required {required_len}")
    if current_age > required_age:
        issues.append(f"Max age {current_age} days > required {required_age}")
    if current_hist < required_hist:
        issues.append(f"Password history {current_hist} < required {required_hist}")
    if require_lock and current_lock == 0:
        issues.append("Account lockout not configured")

    detail_summary = (
        f"Length:{current_len} MaxAge:{current_age}d "
        f"History:{current_hist} Lockout:{current_lock}"
    )

    if not issues:
        return {"status": "PASSED", "detail": f"Password policy compliant. {detail_summary}"}

    if mode == "enforce":
        enforced = []
        if current_len < required_len:
            result = _enforce_min_length(required_len)
            if result["ok"]:
                enforced.append(f"Set min length to {required_len}")
            else:
                return {
                    "status": "ENFORCE_FAILED",
                    "detail": f"Could not enforce password length: {result['msg']}"
                }
        if enforced:
            return {
                "status": "ENFORCED",
                "detail": f"Enforced: {', '.join(enforced)}. {detail_summary}"
            }

    return {
        "status": "FAILED",
        "detail": f"Policy issues: {'; '.join(issues)}. {detail_summary}"
    }