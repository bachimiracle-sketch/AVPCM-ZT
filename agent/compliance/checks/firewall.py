import subprocess


def check_firewall(mode: str, parameters: dict):
    """
    Checks if Windows Firewall is enabled.
    If mode is enforce, enables it if it is off.
    """
    print("COMPLIANCE CHECK: firewall_enabled")

    try:
        result = subprocess.run(
            [
                "powershell", "-Command",
                "(Get-NetFirewallProfile | Where-Object { $_.Enabled -eq $false }).Count"
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        output = result.stdout.strip()
        print("FIREWALL CHECK OUTPUT:", output)

        disabled_count = int(output) if output.isdigit() else 0
        firewall_on = disabled_count == 0

        if firewall_on:
            return {
                "status": "PASSED",
                "detail": "Firewall is enabled on all profiles"
            }

        if mode == "assess":
            return {
                "status": "FAILED",
                "detail": f"Firewall is disabled on {disabled_count} profile(s)"
            }

        if mode == "enforce":
            print("FIREWALL: Attempting to enable firewall on all profiles")

            enforce_result = subprocess.run(
                [
                    "powershell", "-Command",
                    "Set-NetFirewallProfile -All -Enabled True"
                ],
                capture_output=True,
                text=True,
                timeout=30
            )

            if enforce_result.returncode == 0:
                return {
                    "status": "ENFORCED",
                    "detail": "Firewall was disabled — successfully enabled on all profiles"
                }
            else:
                return {
                    "status": "ENFORCE_FAILED",
                    "detail": f"Failed to enable firewall: {enforce_result.stderr.strip()}"
                }

    except Exception as e:
        print("FIREWALL CHECK EXCEPTION:", str(e))
        return {
            "status": "FAILED",
            "detail": f"Firewall check failed with error: {str(e)}"
        }