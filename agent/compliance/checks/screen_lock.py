"""
Screen Lock Compliance Check
Verifies automatic screen lock / session timeout is configured.
"""
import subprocess
import winreg


def _get_screen_lock_timeout() -> int | None:
    """Returns screen saver timeout in seconds, or None if not set."""
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Control Panel\Desktop"
        )
        try:
            active, _ = winreg.QueryValueEx(key, "ScreenSaveActive")
            timeout, _ = winreg.QueryValueEx(key, "ScreenSaveTimeOut")
            if active == "1":
                return int(timeout)
        except FileNotFoundError:
            pass
        winreg.CloseKey(key)
    except Exception:
        pass
    return None


def _set_screen_lock(timeout_seconds: int) -> bool:
    """Enable screen saver with timeout via registry."""
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Control Panel\Desktop",
            0, winreg.KEY_SET_VALUE
        )
        winreg.SetValueEx(key, "ScreenSaveActive", 0, winreg.REG_SZ, "1")
        winreg.SetValueEx(key, "ScreenSaveTimeOut", 0, winreg.REG_SZ, str(timeout_seconds))
        winreg.SetValueEx(key, "ScreenSaverIsSecure", 0, winreg.REG_SZ, "1")
        winreg.CloseKey(key)
        return True
    except Exception:
        return False


def check_screen_lock(mode: str = "assess", parameters: dict | None = None) -> dict:
    params          = parameters or {}
    max_timeout_sec = params.get("max_timeout_seconds", 900)  # default 15 min
    enforce_timeout = params.get("enforce_timeout_seconds", 600)  # enforce 10 min

    current = _get_screen_lock_timeout()

    if current is not None and current <= max_timeout_sec:
        return {
            "status": "PASSED",
            "detail": f"Screen lock active with {current}s timeout (max allowed: {max_timeout_sec}s)"
        }

    issue = (
        f"Screen lock not configured" if current is None
        else f"Screen lock timeout {current}s exceeds max {max_timeout_sec}s"
    )

    if mode == "enforce":
        if _set_screen_lock(enforce_timeout):
            return {
                "status": "ENFORCED",
                "detail": f"Screen lock set to {enforce_timeout}s timeout"
            }
        return {
            "status": "ENFORCE_FAILED",
            "detail": f"Could not configure screen lock: {issue}"
        }

    return {"status": "FAILED", "detail": issue}