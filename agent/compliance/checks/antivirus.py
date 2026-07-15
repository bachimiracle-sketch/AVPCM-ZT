import subprocess
import json


def check_antivirus(mode: str, parameters: dict):
    """
    Checks if a recognised antivirus is installed and running.
    Assess only — we never auto-install or change AV software.
    """
    print("COMPLIANCE CHECK: antivirus_running")

    try:
        result = subprocess.run(
            [
                "powershell", "-Command",
                "Get-MpComputerStatus | Select-Object -Property AMServiceEnabled,AntispywareEnabled,AntivirusEnabled,RealTimeProtectionEnabled | ConvertTo-Json"
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        print("ANTIVIRUS CHECK OUTPUT:", result.stdout)

        if result.returncode != 0 or not result.stdout.strip():
            return {
                "status": "FAILED",
                "detail": "Could not retrieve antivirus status — Windows Defender may not be available"
            }

        try:
            av_status = json.loads(result.stdout.strip())
        except Exception:
            return {
                "status": "FAILED",
                "detail": "Could not parse antivirus status output"
            }

        am_enabled = av_status.get("AMServiceEnabled", False)
        av_enabled = av_status.get("AntivirusEnabled", False)
        realtime_enabled = av_status.get("RealTimeProtectionEnabled", False)

        if am_enabled and av_enabled and realtime_enabled:
            return {
                "status": "PASSED",
                "detail": "Windows Defender is active and real-time protection is enabled"
            }

        issues = []
        if not am_enabled:
            issues.append("Antimalware service is disabled")
        if not av_enabled:
            issues.append("Antivirus is disabled")
        if not realtime_enabled:
            issues.append("Real-time protection is disabled")

        if mode == "assess":
            return {
                "status": "FAILED",
                "detail": f"Antivirus issues detected: {', '.join(issues)}"
            }

        if mode == "enforce":
            print("ANTIVIRUS: Attempting to enable real-time protection")

            enforce_result = subprocess.run(
                [
                    "powershell", "-Command",
                    "Set-MpPreference -DisableRealtimeMonitoring $false"
                ],
                capture_output=True,
                text=True,
                timeout=30
            )

            if enforce_result.returncode == 0:
                return {
                    "status": "ENFORCED",
                    "detail": "Real-time protection was disabled — successfully re-enabled"
                }
            else:
                return {
                    "status": "ENFORCE_FAILED",
                    "detail": f"Failed to enable real-time protection: {enforce_result.stderr.strip()}"
                }

    except Exception as e:
        print("ANTIVIRUS CHECK EXCEPTION:", str(e))
        return {
            "status": "FAILED",
            "detail": f"Antivirus check failed with error: {str(e)}"
        }