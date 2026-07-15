import subprocess
import json


def check_blacklist(mode: str, parameters: dict):
    """
    Checks if any blacklisted software is installed.
    If mode is enforce, uninstalls any blacklisted software found.
    """
    print("COMPLIANCE CHECK: blacklisted_software")

    blacklist = parameters.get("blacklist", [])

    if not blacklist:
        return {
            "status": "PASSED",
            "detail": "No blacklist defined — skipping check"
        }

    print("BLACKLIST:", blacklist)

    try:
        result = subprocess.run(
            [
                "powershell", "-Command",
                "Get-Package | Select-Object -Property Name | ConvertTo-Json"
            ],
            capture_output=True,
            text=True,
            timeout=60
        )

        print("INSTALLED SOFTWARE OUTPUT:", result.stdout[:500])

        if result.returncode != 0 or not result.stdout.strip():
            return {
                "status": "FAILED",
                "detail": "Could not retrieve installed software list"
            }

        try:
            raw = json.loads(result.stdout.strip())
            if isinstance(raw, dict):
                raw = [raw]
            installed_names = [
                pkg.get("Name", "").lower()
                for pkg in raw
                if pkg.get("Name")
            ]
        except Exception:
            return {
                "status": "FAILED",
                "detail": "Could not parse installed software list"
            }

        found_blacklisted = []

        for blacklisted_name in blacklist:
            blacklisted_lower = blacklisted_name.lower()
            for installed in installed_names:
                if blacklisted_lower in installed:
                    found_blacklisted.append(blacklisted_name)
                    break

        if not found_blacklisted:
            return {
                "status": "PASSED",
                "detail": "No blacklisted software found on this device"
            }

        if mode == "assess":
            return {
                "status": "FAILED",
                "detail": f"Blacklisted software found: {', '.join(found_blacklisted)}"
            }

        if mode == "enforce":
            print("BLACKLIST: Attempting to uninstall blacklisted software:", found_blacklisted)

            failed_uninstalls = []
            successful_uninstalls = []

            for software in found_blacklisted:
                print(f"BLACKLIST: Uninstalling {software}")

                uninstall_result = subprocess.run(
                    [
                        "powershell", "-Command",
                        f"Get-Package -Name '*{software}*' | Uninstall-Package -Force"
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120
                )

                if uninstall_result.returncode == 0:
                    print(f"BLACKLIST: Successfully uninstalled {software}")
                    successful_uninstalls.append(software)
                else:
                    print(f"BLACKLIST: Failed to uninstall {software}")
                    failed_uninstalls.append(software)

            if not failed_uninstalls:
                return {
                    "status": "ENFORCED",
                    "detail": f"Blacklisted software successfully removed: {', '.join(successful_uninstalls)}"
                }

            if successful_uninstalls:
                return {
                    "status": "ENFORCE_FAILED",
                    "detail": f"Partially enforced — removed: {', '.join(successful_uninstalls)} | failed to remove: {', '.join(failed_uninstalls)}"
                }

            return {
                "status": "ENFORCE_FAILED",
                "detail": f"Failed to remove blacklisted software: {', '.join(failed_uninstalls)}"
            }

    except Exception as e:
        print("BLACKLIST CHECK EXCEPTION:", str(e))
        return {
            "status": "FAILED",
            "detail": f"Blacklist check failed with error: {str(e)}"
        }