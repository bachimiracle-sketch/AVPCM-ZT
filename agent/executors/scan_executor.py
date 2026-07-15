import json
import platform
import socket
import subprocess
import hashlib
from datetime import datetime, timedelta



def generate_software_fingerprint(software_list):
    """
    Generate a stable fingerprint of installed software
    """

    normalized = []

    for sw in software_list:
        normalized.append({
            "name": sw.get("name"),
            "version": sw.get("version"),
            "vendor": sw.get("vendor"),
        })

    # sort for deterministic order
    normalized = sorted(normalized, key=lambda x: (x["name"] or "", x["version"] or ""))

    serialized = json.dumps(normalized, sort_keys=True)

    fingerprint = hashlib.sha256(serialized.encode()).hexdigest()

    return fingerprint

def normalize_software_name(name: str | None) -> str | None:
    if not name:
        return name

    normalized = name.strip()

    replacements = [
        ("(64-bit)", ""),
        ("(32-bit)", ""),
        ("Microsoft Visual C++ 2022 X64 Additional Runtime", "Microsoft Visual C++ 2022 Redistributable"),
        ("Microsoft Visual C++ 2022 X64 Minimum Runtime", "Microsoft Visual C++ 2022 Redistributable"),
        ("Microsoft Visual C++ 2022 X86 Additional Runtime", "Microsoft Visual C++ 2022 Redistributable"),
        ("Microsoft Visual C++ 2022 X86 Minimum Runtime", "Microsoft Visual C++ 2022 Redistributable"),
    ]

    for old, new in replacements:
        normalized = normalized.replace(old, new)

    return " ".join(normalized.split())

def should_skip_software(name: str | None) -> bool:
    if not name:
        return True

    lowered = name.lower()

    skip_keywords = [
        "setup metadata",
        "proofing",
        "proof ",
        " proof",
        "mui",
    ]

    for keyword in skip_keywords:
        if keyword in lowered:
            return True

    return False


def execute_scan_job(job: dict):
    payload = job.get("payload", {})
    if isinstance(payload, str):
        import json
        try:
            payload = json.loads(payload)
        except Exception:
            payload = {}

    scan_type = payload.get("scan_type") or "basic_inventory"

    if scan_type == "basic_inventory":
        return run_basic_inventory_scan()

    if scan_type == "software_inventory":
        return run_software_inventory_scan()

    # Default: run both
    return {
        "inventory": run_basic_inventory_scan(),
        "software": run_software_inventory_scan(),
    }


def run_basic_inventory_scan():
    return {
        "hostname": socket.gethostname(),
        "os_name": platform.system(),
        "os_version": platform.version(),
        "platform": platform.platform(),
        "architecture": platform.machine(),
        "processor": platform.processor(),
    }


def _parse_registry_output(output: str) -> list:
    """Parse JSON output from a PowerShell registry query into software list."""
    if not output.strip():
        return []
    try:
        data = json.loads(output.strip())
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    results = []
    for item in data:
        normalized_name = normalize_software_name(item.get("DisplayName"))
        if should_skip_software(normalized_name):
            continue
        results.append({
            "name": normalized_name,
            "version": item.get("DisplayVersion"),
            "vendor": item.get("Publisher"),
            "install_path": item.get("InstallLocation"),
            "source": "registry",
        })
    return results


def _collect_hklm_registry() -> list:
    """Collect 64-bit and 32-bit apps installed system-wide (HKLM)."""
    ps = r"""
    $paths = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $results = foreach ($path in $paths) {
        Get-ItemProperty $path -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object DisplayName, DisplayVersion, Publisher, InstallLocation
    }
    $results | ConvertTo-Json -Depth 3
    """
    try:
        r = subprocess.run(["powershell", "-Command", ps],
                           capture_output=True, text=True, timeout=60)
        return _parse_registry_output(r.stdout)
    except Exception as e:
        print(f"[scan] HKLM registry scan failed: {e}")
        return []


def _collect_hkcu_registry() -> list:
    """
    Collect apps installed per-user (HKCU) — catches Spotify, Discord,
    some Teams installs, and other user-scoped installers that skip HKLM.
    """
    ps = r"""
    $path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $results = Get-ItemProperty $path -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object DisplayName, DisplayVersion, Publisher, InstallLocation
    $results | ConvertTo-Json -Depth 3
    """
    try:
        r = subprocess.run(["powershell", "-Command", ps],
                           capture_output=True, text=True, timeout=60)
        items = _parse_registry_output(r.stdout)
        for item in items:
            item["source"] = "registry_user"
        return items
    except Exception as e:
        print(f"[scan] HKCU registry scan failed: {e}")
        return []


# Internal Windows packages to skip
_STORE_SKIP_PREFIXES = (
    "microsoft.ui.", "microsoft.net", "microsoft.vclibsdesktop",
    "windows.cbe", "microsoft.directx", "amd.", "intel.", "nvidia.",
    "realtek.", "microsoft.windows", "windows.immersivecontrolpanel",
    "microsoft.549981c3f5f10",  # Cortana
)

def _parse_appx_output(stdout: str) -> list:
    """Parse Get-AppxPackage JSON output into software list."""
    if not stdout.strip():
        return []
    try:
        data = json.loads(stdout.strip())
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    results = []
    for item in data:
        name = (item.get("Name") or "").strip()
        if not name:
            continue
        name_lower = name.lower()
        if any(name_lower.startswith(p) for p in _STORE_SKIP_PREFIXES):
            continue
        if should_skip_software(name):
            continue
        results.append({
            "name": name,
            "version": item.get("Version"),
            "vendor": item.get("Publisher"),
            "install_path": item.get("PackageFullName"),
            "source": "microsoft_store",
        })
    return results


def _collect_store_apps() -> list:
    """
    Collect Microsoft Store / AppX / MSIX packages.
    Tries current-user first (works without admin), then -AllUsers (needs admin).
    This ensures per-user apps like Spotify are always captured.
    """
    results = []
    seen_names = set()

    # Pass 1: Current user packages (no admin needed — catches Spotify, Discord etc.)
    ps_current = r"""
    Get-AppxPackage -ErrorAction SilentlyContinue |
    Where-Object { $_.IsFramework -eq $false } |
    Select-Object Name, Version, Publisher, PackageFullName |
    ConvertTo-Json -Depth 3
    """
    try:
        r = subprocess.run(["powershell", "-Command", ps_current],
                           capture_output=True, text=True, timeout=60)
        for item in _parse_appx_output(r.stdout):
            if item["name"] not in seen_names:
                seen_names.add(item["name"])
                results.append(item)
        print(f"[scan] Store (current user): {len(results)} apps")
    except Exception as e:
        print(f"[scan] Store current-user scan failed: {e}")

    # Pass 2: All users (may need admin — catches system-wide Store apps)
    ps_all = r"""
    Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue |
    Where-Object { $_.IsFramework -eq $false } |
    Select-Object Name, Version, Publisher, PackageFullName |
    ConvertTo-Json -Depth 3
    """
    try:
        r = subprocess.run(["powershell", "-Command", ps_all],
                           capture_output=True, text=True, timeout=60)
        extra = 0
        for item in _parse_appx_output(r.stdout):
            if item["name"] not in seen_names:
                seen_names.add(item["name"])
                results.append(item)
                extra += 1
        print(f"[scan] Store (all users): +{extra} additional apps")
    except Exception as e:
        print(f"[scan] Store all-users scan failed (may need admin): {e}")

    return results


def _collect_winget_list() -> list:
    """
    Use winget list to catch anything missed by registry and Store scans.
    winget can see apps the registry approach misses in some edge cases.
    """
    try:
        r = subprocess.run(
            ["winget", "list", "--accept-source-agreements"],
            capture_output=True, text=True, timeout=60
        )
        if r.returncode != 0 or not r.stdout.strip():
            return []
        lines = r.stdout.strip().splitlines()
        # Find the header line to determine column positions
        header_idx = next(
            (i for i, l in enumerate(lines) if "Name" in l and "Id" in l and "Version" in l),
            None
        )
        if header_idx is None:
            return []
        header = lines[header_idx]
        name_start = header.index("Name")
        id_start   = header.index("Id")
        ver_start  = header.index("Version")
        results = []
        for line in lines[header_idx + 2:]:  # skip header and separator
            if not line.strip() or line.startswith("-"):
                continue
            try:
                name    = line[name_start:id_start].strip()
                version = line[ver_start:ver_start + 30].strip()
                if not name or should_skip_software(name):
                    continue
                results.append({
                    "name": normalize_software_name(name),
                    "version": version or None,
                    "vendor": None,
                    "install_path": None,
                    "source": "winget",
                })
            except Exception:
                continue
        return results
    except Exception as e:
        print(f"[scan] winget list failed: {e}")
        return []


def run_software_inventory_scan() -> list:
    """
    Comprehensive software inventory using four collection methods:
      1. HKLM registry  — system-wide traditional installers (64 + 32 bit)
      2. HKCU registry  — per-user installers (Spotify, Discord, etc.)
      3. Microsoft Store — AppX/MSIX sandboxed packages
      4. winget list    — catches anything the above miss
    Results are deduplicated by name+version.
    """
    print("[scan] Collecting HKLM registry apps...")
    hklm   = _collect_hklm_registry()
    print(f"[scan] HKLM: {len(hklm)} apps found")

    print("[scan] Collecting HKCU registry apps (user-installed)...")
    hkcu   = _collect_hkcu_registry()
    print(f"[scan] HKCU: {len(hkcu)} apps found")

    print("[scan] Collecting Microsoft Store apps...")
    store  = _collect_store_apps()
    print(f"[scan] Store: {len(store)} apps found")

    print("[scan] Collecting winget list...")
    winget = _collect_winget_list()
    print(f"[scan] winget: {len(winget)} apps found")

    # Merge and deduplicate by normalised name + version
    seen = set()
    software_list = []
    for item in hklm + hkcu + store + winget:
        key = (
            (item.get("name") or "").lower().strip(),
            (item.get("version") or "").lower().strip(),
        )
        if key in seen or not key[0]:
            continue
        seen.add(key)
        software_list.append(item)

    print(f"[scan] Total unique apps after deduplication: {len(software_list)}")
    return software_list




def should_run_software_scan(current_fingerprint, scan_state):
    """
    Decide whether a software scan should run
    """

    if not scan_state:
        return True

    previous_fingerprint = scan_state.get("last_software_fingerprint")
    last_scan_time = scan_state.get("last_software_scan_at")

    # first ever scan
    if previous_fingerprint is None:
        return True

    # new software installed / removed
    if current_fingerprint != previous_fingerprint:
        return True

    # weekly scheduled scan
    if last_scan_time:
        last_scan = datetime.fromisoformat(last_scan_time)
        if datetime.utcnow() - last_scan > timedelta(days=7):
            return True

    return False