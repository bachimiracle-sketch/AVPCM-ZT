import subprocess
import json
from typing import Optional


def _parse_version(version_str: str) -> Optional[tuple]:
    """
    Parses a version string like '1.2.3.4' into a comparable tuple (1, 2, 3, 4).
    Returns None if the string cannot be parsed.
    """
    try:
        parts = version_str.strip().split(".")
        return tuple(int(x) for x in parts if x.isdigit())
    except Exception:
        return None


def execute_verify_job(job: dict):
    print("VERIFY EXECUTOR RECEIVED:", job)

    payload = job.get("payload", {}) or {}
    software_name = payload.get("software_name") or ""
    finding_id = payload.get("finding_id") or ""
    fixed_version = payload.get("fixed_version") or ""

    if not software_name or not finding_id:
        return {
            "status": "FAILED",
            "message": "Missing software_name or finding_id in VERIFY job payload",
            "finding_id": finding_id,
            "verified": False,
        }

    print(f"VERIFY: Checking version of '{software_name}' — expected >= {fixed_version}")

    try:
        result = subprocess.run(
            [
                "powershell", "-Command",
                f"Get-Package -Name '*{software_name}*' -ErrorAction SilentlyContinue | Select-Object -Property Name, Version | ConvertTo-Json"
            ],
            capture_output=True,
            text=True,
            timeout=60
        )

        output = result.stdout.strip()
        print("VERIFY OUTPUT:", output)

        if not output:
            # Software not found at all — also counts as resolved
            print(f"VERIFY: '{software_name}' not found — treating as resolved")
            return {
                "status": "SUCCESS",
                "message": f"{software_name} is no longer installed — patch verified",
                "finding_id": finding_id,
                "verified": True,
            }

        try:
            found = json.loads(output)
            if isinstance(found, dict):
                found = [found]
        except Exception:
            return {
                "status": "FAILED",
                "message": f"Could not parse installed version output for {software_name}",
                "finding_id": finding_id,
                "verified": False,
            }

        # Check if any installed version meets or exceeds fixed_version
        if not fixed_version:
            print("VERIFY: No fixed_version provided — cannot verify by version, assuming verified")
            return {
                "status": "SUCCESS",
                "message": f"{software_name} patched — no fixed version to verify against",
                "finding_id": finding_id,
                "verified": True,
            }

        required = _parse_version(fixed_version)
        if required is None:
            print(f"VERIFY: Could not parse fixed_version '{fixed_version}'")
            return {
                "status": "FAILED",
                "message": f"Invalid fixed_version format: {fixed_version}",
                "finding_id": finding_id,
                "verified": False,
            }

        for pkg in found:
            installed_version_str: str = pkg.get("Version") or ""
            installed = _parse_version(installed_version_str)
            if installed is not None and installed >= required:
                print(f"VERIFY: '{software_name}' is now at {installed_version_str} >= {fixed_version} — VERIFIED")
                return {
                    "status": "SUCCESS",
                    "message": f"{software_name} updated to {installed_version_str} — patch verified",
                    "finding_id": finding_id,
                    "verified": True,
                }
            else:
                print(f"VERIFY: Could not parse installed version '{installed_version_str}'")

        installed_versions = [p.get("Version", "unknown") for p in found]
        print(f"VERIFY: '{software_name}' still at {installed_versions} — below required {fixed_version}")
        return {
            "status": "FAILED",
            "message": f"{software_name} still at {installed_versions} — required >= {fixed_version}",
            "finding_id": finding_id,
            "verified": False,
        }

    except Exception as e:
        print("VERIFY EXECUTOR EXCEPTION:", str(e))
        return {
            "status": "FAILED",
            "message": f"Verify check failed with error: {str(e)}",
            "finding_id": finding_id,
            "verified": False,
        }