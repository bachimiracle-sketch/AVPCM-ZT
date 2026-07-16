from compliance.checks.firewall import check_firewall
from compliance.checks.antivirus import check_antivirus
from compliance.checks.auto_updates import check_auto_updates
from compliance.checks.blacklist import check_blacklist
from compliance.checks.disk_encryption import check_disk_encryption
from compliance.checks.rdp_disabled import check_rdp_disabled
from compliance.checks.password_policy import check_password_policy
from compliance.checks.patch_management import check_patch_management
try:
    from compliance.checks.screen_lock import check_screen_lock
except ImportError:
    def check_screen_lock(mode="assess", parameters=None):  # type: ignore
        return {"status": "FAILED", "detail": "screen_lock check not available on this platform"}


CHECK_REGISTRY = {
    "firewall_enabled":      check_firewall,
    "antivirus_running":     check_antivirus,
    "auto_updates_enabled":  check_auto_updates,
    "blacklisted_software":  check_blacklist,
    "disk_encryption_enabled": check_disk_encryption,
    "rdp_disabled":          check_rdp_disabled,
    "password_policy":       check_password_policy,
    "patch_management":      check_patch_management,
    "screen_lock":           check_screen_lock,
}


def run_compliance_checks(policy: dict):
    """
    Receives a policy dict with rules.
    Runs each rule check.
    Returns overall status and individual results.
    """
    print("COMPLIANCE EXECUTOR: Starting compliance checks")
    print("POLICY:", policy.get("name"))

    rules = policy.get("rules", [])

    if not rules:
        print("COMPLIANCE EXECUTOR: No rules found in policy")
        return {
            "overall_status": "COMPLIANT",
            "results": []
        }

    results = []

    for rule in rules:
        rule_id = rule.get("rule_id")
        check_type = rule.get("check_type")
        mode = rule.get("mode")
        # parameters may be stored as a JSON string in the DB — parse it
        raw_params = rule.get("parameters") or {}
        if isinstance(raw_params, str):
            import json
            try:
                parameters = json.loads(raw_params)
            except Exception:
                parameters = {}
        else:
            parameters = raw_params

        print(f"COMPLIANCE EXECUTOR: Running check '{check_type}' in mode '{mode}'")

        check_fn = CHECK_REGISTRY.get(check_type)

        if not check_fn:
            print(f"COMPLIANCE EXECUTOR: No handler found for check_type '{check_type}'")
            results.append({
                "rule_id": rule_id,
                "check_type": check_type,
                "mode": mode,
                "status": "FAILED",
                "detail": f"Unknown check type: {check_type}"
            })
            continue

        try:
            result: dict = check_fn(mode=mode, parameters=parameters) or {}
            print(f"COMPLIANCE EXECUTOR: Result for '{check_type}':", result)

            results.append({
                "rule_id": rule_id,
                "check_type": check_type,
                "mode": mode,
                "status": result.get("status", "FAILED"),
                "detail": result.get("detail", "No detail returned"),
            })

        except Exception as e:
            print(f"COMPLIANCE EXECUTOR: Exception during '{check_type}':", str(e))
            results.append({
                "rule_id": rule_id,
                "check_type": check_type,
                "mode": mode,
                "status": "FAILED",
                "detail": f"Check crashed with error: {str(e)}"
            })

    overall_status = calculate_overall_status(results)
    print("COMPLIANCE EXECUTOR: Overall status:", overall_status)

    return {
        "overall_status": overall_status,
        "results": results
    }


def calculate_overall_status(results: list):
    """
    COMPLIANT         — all checks PASSED or ENFORCED
    PARTIALLY_COMPLIANT — mix of PASSED/ENFORCED and some ENFORCE_FAILED
    NON_COMPLIANT     — one or more FAILED or ENFORCE_FAILED with no fixes
    """
    if not results:
        return "COMPLIANT"

    statuses = [r.get("status") for r in results]

    all_good = all(s in ("PASSED", "ENFORCED") for s in statuses)
    if all_good:
        return "COMPLIANT"

    any_passed = any(s in ("PASSED", "ENFORCED") for s in statuses)
    any_failed = any(s in ("FAILED", "ENFORCE_FAILED") for s in statuses)

    if any_passed and any_failed:
        return "PARTIALLY_COMPLIANT"

    return "NON_COMPLIANT"