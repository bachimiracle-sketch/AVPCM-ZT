"""
Tiered Patch Executor
=====================
Tier 1 — winget         : Microsoft Store + modern packages
Tier 2 — Chocolatey     : 10,000+ packages including enterprise/legacy software
Tier 3 — PSWindowsUpdate: Windows OS patches, security updates, drivers
Tier 4 — Direct Install : Vendor-provided silent installers via URL

Resolution order for a specific software_name:
  1. Check patch_map.json for preferred method
  2. If not found, try winget by software name
  3. If winget fails or not found, try Chocolatey by software name
  4. For Windows Updates, always use PSWindowsUpdate

For "patch all" (no specific software):
  1. winget upgrade --all
  2. choco upgrade all -y
  3. Windows security updates via PSWindowsUpdate
"""

import json
import os
import subprocess
import tempfile
import urllib.request

PATCH_MAP_PATH = os.path.join(os.path.dirname(__file__), "../data/patch_map.json")
CHOCO_CHECK_DONE = False
CHOCO_AVAILABLE = None


# ── Utility ────────────────────────────────────────────────────────────────────

def load_patch_map() -> list:
    with open(PATCH_MAP_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def find_patch_entry(software_name: str) -> dict | None:
    patch_map = load_patch_map()
    name_lower = (software_name or "").lower()
    for entry in patch_map:
        if any(kw in name_lower for kw in entry.get("exclude_keywords", [])):
            continue
        if any(kw in name_lower for kw in entry.get("match_keywords", [])):
            return entry
    return None


def _run(cmd: list, timeout: int = 600) -> subprocess.CompletedProcess:
    print(f"[patch] Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if result.stdout.strip():
        print(f"[patch] stdout: {result.stdout.strip()[:300]}")
    if result.stderr.strip():
        print(f"[patch] stderr: {result.stderr.strip()[:300]}")
    print(f"[patch] exit code: {result.returncode}")
    return result


def _is_already_uptodate(output: str) -> bool:
    markers = [
        "no available upgrade",
        "no newer package",
        "already installed",
        "already up to date",
        "up-to-date",
        "no applicable updates",
    ]
    return any(m in output.lower() for m in markers)


# ── Tier 1: winget ─────────────────────────────────────────────────────────────

def _winget_upgrade_id(winget_id: str, display_name: str) -> dict:
    r = _run([
        "winget", "upgrade", "--id", winget_id, "--silent",
        "--accept-source-agreements", "--accept-package-agreements"
    ])
    out = f"{r.stdout}\n{r.stderr}"
    if r.returncode == 0:
        return {"status": "SUCCESS", "message": f"{display_name} upgraded via winget"}
    if _is_already_uptodate(out):
        return {"status": "SUCCESS", "message": f"{display_name} is already up to date"}
    return {"status": "FAILED", "message": f"winget: {r.stderr.strip() or r.stdout.strip() or 'unknown error'}"}


def _winget_upgrade_name(software_name: str) -> dict:
    """Try winget by display name when no patch_map entry exists."""
    r = _run([
        "winget", "upgrade", "--name", software_name, "--silent",
        "--accept-source-agreements", "--accept-package-agreements"
    ])
    out = f"{r.stdout}\n{r.stderr}"
    if r.returncode == 0:
        return {"status": "SUCCESS", "message": f"{software_name} upgraded via winget"}
    if _is_already_uptodate(out):
        return {"status": "SUCCESS", "message": f"{software_name} is already up to date"}
    return {"status": "FAILED", "message": f"winget name search: {r.stderr.strip() or 'not found in winget'}"}


def _winget_upgrade_all() -> dict:
    r = _run([
        "winget", "upgrade", "--all", "--silent",
        "--accept-source-agreements", "--accept-package-agreements"
    ], timeout=900)
    if r.returncode == 0 or _is_already_uptodate(f"{r.stdout}\n{r.stderr}"):
        lines = [l for l in r.stdout.splitlines() if l.strip()]
        upgraded = sum(1 for l in lines if "successfully" in l.lower() or "upgraded" in l.lower())
        return {"status": "SUCCESS", "message": f"winget: {upgraded} packages upgraded"}
    return {"status": "PARTIAL", "message": f"winget upgrade all completed with warnings: {r.returncode}"}


# ── Tier 2: Chocolatey ─────────────────────────────────────────────────────────

def _choco_available() -> bool:
    global CHOCO_AVAILABLE, CHOCO_CHECK_DONE
    if CHOCO_CHECK_DONE:
        return bool(CHOCO_AVAILABLE)
    try:
        r = subprocess.run(["choco", "--version"], capture_output=True, text=True, timeout=10)
        CHOCO_AVAILABLE = r.returncode == 0
    except Exception:
        CHOCO_AVAILABLE = False
    CHOCO_CHECK_DONE = True
    if not CHOCO_AVAILABLE:
        print("[patch] Chocolatey not installed — skipping choco tier")
    else:
        print(f"[patch] Chocolatey available")
    return bool(CHOCO_AVAILABLE)


def _install_chocolatey() -> bool:
    """Install Chocolatey via PowerShell if not present."""
    print("[patch] Installing Chocolatey...")
    ps_cmd = (
        "Set-ExecutionPolicy Bypass -Scope Process -Force; "
        "[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; "
        "iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))"
    )
    try:
        r = _run(["powershell", "-Command", ps_cmd], timeout=180)
        if r.returncode == 0:
            global CHOCO_AVAILABLE, CHOCO_CHECK_DONE
            CHOCO_AVAILABLE = True
            CHOCO_CHECK_DONE = True
            print("[patch] Chocolatey installed successfully")
            return True
    except Exception as e:
        print(f"[patch] Chocolatey install failed: {e}")
    return False


def _choco_upgrade_package(choco_id: str, display_name: str) -> dict:
    if not _choco_available():
        if not _install_chocolatey():
            return {"status": "FAILED", "message": "Chocolatey not available and could not be installed"}
    r = _run(["choco", "upgrade", choco_id, "-y", "--no-progress"])
    out = f"{r.stdout}\n{r.stderr}"
    if r.returncode == 0 or "already the latest version" in out.lower():
        return {"status": "SUCCESS", "message": f"{display_name} upgraded via Chocolatey"}
    return {"status": "FAILED", "message": f"choco: {r.stderr.strip() or r.stdout.strip()[-200:]}"}


def _choco_upgrade_name(software_name: str) -> dict:
    """Try to upgrade by software name via Chocolatey search + install."""
    if not _choco_available():
        if not _install_chocolatey():
            return {"status": "FAILED", "message": "Chocolatey not available"}
    # Use a sanitised package ID guess from the name
    pkg = software_name.lower().replace(" ", "-").replace("(", "").replace(")", "")
    r = _run(["choco", "upgrade", pkg, "-y", "--no-progress"])
    out = f"{r.stdout}\n{r.stderr}"
    if r.returncode == 0 or "already the latest version" in out.lower():
        return {"status": "SUCCESS", "message": f"{software_name} upgraded via Chocolatey"}
    return {"status": "FAILED", "message": f"choco name search failed for {pkg}"}


def _choco_upgrade_all() -> dict:
    if not _choco_available():
        if not _install_chocolatey():
            return {"status": "FAILED", "message": "Chocolatey not available"}
    r = _run(["choco", "upgrade", "all", "-y", "--no-progress"], timeout=900)
    out = f"{r.stdout}\n{r.stderr}"
    upgraded = out.lower().count("upgraded")
    if r.returncode == 0:
        return {"status": "SUCCESS", "message": f"Chocolatey: {upgraded} packages upgraded"}
    return {"status": "PARTIAL", "message": f"choco upgrade all completed with warnings"}


# ── Tier 3: PSWindowsUpdate ────────────────────────────────────────────────────

def _pswindowsupdate_available() -> bool:
    r = subprocess.run(
        ["powershell", "-Command", "Get-Module -ListAvailable -Name PSWindowsUpdate"],
        capture_output=True, text=True, timeout=30
    )
    return bool(r.stdout.strip())


def _install_pswindowsupdate() -> bool:
    print("[patch] Installing PSWindowsUpdate module...")
    r = _run([
        "powershell", "-Command",
        "Set-ExecutionPolicy Bypass -Scope Process -Force; "
        "Install-Module -Name PSWindowsUpdate -Force -SkipPublisherCheck -Confirm:$false"
    ], timeout=120)
    return r.returncode == 0


def run_windows_updates(security_only: bool = True) -> dict:
    """Install Windows security updates via PSWindowsUpdate."""
    print("[patch] Running Windows Updates...")

    if not _pswindowsupdate_available():
        if not _install_pswindowsupdate():
            # Fallback: use wuauclt / UsoClient
            print("[patch] PSWindowsUpdate unavailable, using wuauclt fallback")
            try:
                _run(["wuauclt", "/detectnow", "/updatenow"], timeout=60)
                return {"status": "SUCCESS", "message": "Windows Update triggered via wuauclt (runs in background)"}
            except Exception:
                return {"status": "FAILED", "message": "PSWindowsUpdate module could not be installed"}

    filter_flag = "-Category 'Security Updates'" if security_only else ""
    ps_cmd = (
        f"Import-Module PSWindowsUpdate; "
        f"Install-WindowsUpdate -AcceptAll -AutoReboot:$false "
        f"{filter_flag} -Confirm:$false | Out-String"
    )
    r = _run(["powershell", "-Command", ps_cmd], timeout=1800)
    out = f"{r.stdout}\n{r.stderr}"

    if r.returncode == 0:
        installed = r.stdout.count("KB")
        msg = f"Windows updates installed: {installed} update(s)" if installed else "Windows is up to date"
        return {"status": "SUCCESS", "message": msg}

    if "no updates" in out.lower() or "reboot" in out.lower():
        return {"status": "SUCCESS", "message": "Windows updates applied — reboot may be required"}

    return {"status": "FAILED", "message": f"PSWindowsUpdate: {r.stderr.strip()[:300]}"}


# ── Tier 4: Direct Installer ───────────────────────────────────────────────────

def _run_installer(entry: dict) -> dict:
    display_name  = entry["display_name"]
    installer_url = entry.get("installer_url")
    installer_args = entry.get("installer_args", [])

    if not installer_url:
        return {"status": "FAILED", "message": f"No installer URL for {display_name}"}

    print(f"[patch] Downloading installer for {display_name} from {installer_url}")
    try:
        suffix = ".msi" if installer_url.lower().endswith(".msi") else ".exe"
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp_path = tmp.name

        req = urllib.request.Request(installer_url, headers={"User-Agent": "AVPCM-ZT/2.0"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            with open(tmp_path, "wb") as f:
                f.write(resp.read())

        print(f"[patch] Downloaded to {tmp_path}")
        r = _run([tmp_path] + installer_args)
        os.unlink(tmp_path)

        if r.returncode == 0:
            return {"status": "SUCCESS", "message": f"{display_name} installed via direct installer"}
        return {"status": "FAILED", "message": f"Installer exit {r.returncode}: {r.stderr.strip()[:200]}"}
    except Exception as e:
        return {"status": "FAILED", "message": f"Direct install error: {e}"}


# ── Main entry ─────────────────────────────────────────────────────────────────

def execute_patch_job(job: dict) -> dict:
    print("PATCH EXECUTOR RECEIVED:", job)

    payload       = job.get("payload", {}) or {}
    software_name = payload.get("software_name") or ""
    action        = payload.get("action") or "update"

    if action not in ("update", "install"):
        return {"status": "FAILED", "message": f"Unsupported action: {action}"}

    # ── "Patch all" mode — no specific software targeted ──────────────────────
    if not software_name:
        results = []

        print("[patch] No target software — running full system patch")

        w = _winget_upgrade_all()
        results.append(f"winget: {w['message']}")

        c = _choco_upgrade_all()
        results.append(f"choco: {c['message']}")

        wu = run_windows_updates(security_only=True)
        results.append(f"windows: {wu['message']}")

        any_failed = all("FAILED" in r for r in [w["status"], c["status"], wu["status"]])
        return {
            "status":  "FAILED" if any_failed else "SUCCESS",
            "message": " | ".join(results),
        }

    # ── Targeted patch — specific software ────────────────────────────────────
    entry = find_patch_entry(software_name)

    if entry:
        method = entry.get("patch_method")
        print(f"[patch] Found patch map entry: {entry['display_name']} via {method}")

        if method == "winget":
            result = _winget_upgrade_id(entry["winget_id"], entry["display_name"])
            if result["status"] == "SUCCESS":
                return result
            # winget failed — fall through to choco
            print(f"[patch] winget failed, trying Chocolatey...")
            if entry.get("choco_id"):
                return _choco_upgrade_package(entry["choco_id"], entry["display_name"])
            return _choco_upgrade_name(software_name)

        elif method == "choco":
            result = _choco_upgrade_package(entry["choco_id"], entry["display_name"])
            if result["status"] == "SUCCESS":
                return result
            # choco failed — try winget as fallback
            print(f"[patch] choco failed, trying winget...")
            return _winget_upgrade_name(software_name)

        elif method == "installer":
            result = _run_installer(entry)
            if result["status"] == "SUCCESS":
                return result
            # installer failed — try winget as last resort
            print(f"[patch] Installer failed, trying winget...")
            return _winget_upgrade_name(software_name)

        elif method == "windows_update":
            return run_windows_updates(security_only=False)

        elif method == "not_supported":
            return {
                "status":  "FAILED",
                "message": f"{entry['display_name']}: {entry.get('reason', 'No automated patch available')}"
            }

    # ── No patch map entry — try winget then Chocolatey ───────────────────────
    print(f"[patch] No patch map entry for '{software_name}' — trying winget then Chocolatey")

    winget_result = _winget_upgrade_name(software_name)
    if winget_result["status"] == "SUCCESS":
        return winget_result

    print(f"[patch] winget failed, trying Chocolatey for '{software_name}'")
    choco_result = _choco_upgrade_name(software_name)
    if choco_result["status"] == "SUCCESS":
        return choco_result

    return {
        "status":  "FAILED",
        "message": (
            f"Could not patch '{software_name}': "
            f"winget — {winget_result['message']} | "
            f"choco — {choco_result['message']}"
        )
    }