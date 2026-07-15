import subprocess


def check_auto_updates(mode: str, parameters: dict):
    """
    Checks if Windows automatic updates are enabled.
    If mode is enforce, enables them if they are off.
    """
    print("COMPLIANCE CHECK: auto_updates_enabled")

    try:
        result = subprocess.run(
            [
                "powershell", "-Command",
                """
                $AUSettings = (New-Object -com \"Microsoft.Update.AutoUpdate\").Settings
                $AUSettings.NotificationLevel
                """
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        print("AUTO UPDATES CHECK OUTPUT:", result.stdout)

        output = result.stdout.strip()

        # NotificationLevel values:
        # 0 = Not configured
        # 1 = Disabled
        # 2 = Notify before download
        # 3 = Notify before install
        # 4 = Scheduled install (fully automatic) — this is what we want

        if not output.isdigit():
            return {
                "status": "FAILED",
                "detail": "Could not retrieve automatic updates status"
            }

        level = int(output)

        if level == 4:
            return {
                "status": "PASSED",
                "detail": "Automatic updates are fully enabled (scheduled install)"
            }

        if level == 3:
            return {
                "status": "PASSED",
                "detail": "Automatic updates are enabled (notify before install)"
            }

        if level == 2:
            return {
                "status": "FAILED",
                "detail": "Automatic updates set to notify only — not fully enabled"
            }

        if level in (0, 1):
            if mode == "assess":
                return {
                    "status": "FAILED",
                    "detail": "Automatic updates are disabled"
                }

            if mode == "enforce":
                print("AUTO UPDATES: Attempting to enable automatic updates")

                enforce_result = subprocess.run(
                    [
                        "powershell", "-Command",
                        """
                        $AUSettings = (New-Object -com \"Microsoft.Update.AutoUpdate\").Settings
                        $AUSettings.NotificationLevel = 4
                        $AUSettings.Save()
                        """
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30
                )

                if enforce_result.returncode == 0:
                    return {
                        "status": "ENFORCED",
                        "detail": "Automatic updates were disabled — successfully enabled (scheduled install)"
                    }
                else:
                    return {
                        "status": "ENFORCE_FAILED",
                        "detail": f"Failed to enable automatic updates: {enforce_result.stderr.strip()}"
                    }

        return {
            "status": "FAILED",
            "detail": f"Unexpected automatic updates level: {level}"
        }

    except Exception as e:
        print("AUTO UPDATES CHECK EXCEPTION:", str(e))
        return {
            "status": "FAILED",
            "detail": f"Auto updates check failed with error: {str(e)}"
        }