import subprocess


def check_rdp_disabled(mode: str, parameters: dict):
    """
    Checks if Remote Desktop (RDP) is disabled.
    If mode is enforce, disables RDP if it is currently enabled.
    """
    print("COMPLIANCE CHECK: rdp_disabled")

    try:
        # Check RDP status via registry
        result = subprocess.run(
            [
                "powershell", "-Command",
                "(Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections').fDenyTSConnections"
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        print("RDP CHECK OUTPUT:", result.stdout.strip())

        if result.returncode != 0:
            return {
                "status": "FAILED",
                "detail": "Could not retrieve RDP status from registry"
            }

        output = result.stdout.strip()

        if not output.isdigit():
            return {
                "status": "FAILED",
                "detail": "Unexpected RDP registry value format"
            }

        rdp_disabled = int(output) == 1  # 1 = disabled, 0 = enabled

        if rdp_disabled:
            return {
                "status": "PASSED",
                "detail": "Remote Desktop is disabled"
            }

        if mode == "assess":
            return {
                "status": "FAILED",
                "detail": "Remote Desktop is enabled — should be disabled for security"
            }

        if mode == "enforce":
            print("RDP: Attempting to disable Remote Desktop")

            # Disable RDP via registry
            disable_result = subprocess.run(
                [
                    "powershell", "-Command",
                    "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1"
                ],
                capture_output=True,
                text=True,
                timeout=30
            )

            if disable_result.returncode == 0:
                # Also disable the Remote Desktop Services service
                service_result = subprocess.run(
                    [
                        "powershell", "-Command",
                        "Stop-Service -Name 'TermService' -Force; Set-Service -Name 'TermService' -StartupType Disabled"
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30
                )

                if service_result.returncode == 0:
                    return {
                        "status": "ENFORCED",
                        "detail": "Remote Desktop was enabled — successfully disabled RDP service and connections"
                    }
                else:
                    return {
                        "status": "ENFORCED",
                        "detail": "Remote Desktop registry disabled, but service stop failed — RDP connections blocked"
                    }
            else:
                return {
                    "status": "ENFORCE_FAILED",
                    "detail": f"Failed to disable RDP: {disable_result.stderr.strip()}"
                }

    except Exception as e:
        print("RDP CHECK EXCEPTION:", str(e))
        return {
            "status": "FAILED",
            "detail": f"RDP check failed with error: {str(e)}"
        }
