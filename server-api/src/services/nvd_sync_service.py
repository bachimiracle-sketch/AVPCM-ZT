"""
NVD Feed Sync Service
Fetches real CVE data from NIST NVD API and merges into vulnerabilities.json.
Run manually or schedule via a cron/background task.

Usage:
    python -m src.services.nvd_sync_service
"""
import json
import os
import urllib.request
import urllib.parse
from datetime import datetime, timedelta
from pathlib import Path

VULN_FILE = Path(__file__).parent.parent / "data" / "vulnerabilities.json"
NVD_API   = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Software keywords we care about — mapped to vuln file software names
WATCH_LIST = [
    {"keyword": "Google Chrome",              "name": "Google Chrome"},
    {"keyword": "Microsoft Edge",             "name": "Microsoft Edge"},
    {"keyword": "VMware Workstation",         "name": "VMware Workstation"},
    {"keyword": "Docker Desktop",             "name": "Docker Desktop"},
    {"keyword": "VLC",                        "name": "VLC media player"},
    {"keyword": "Oracle Java",                "name": "Java"},
    {"keyword": "Microsoft Office",           "name": "Microsoft Office"},
    {"keyword": "WinRAR",                     "name": "WinRAR"},
    {"keyword": "Malwarebytes",               "name": "Malwarebytes"},
    {"keyword": "Mozilla Firefox",            "name": "Mozilla Firefox"},
    {"keyword": "7-Zip",                      "name": "7-Zip"},
    {"keyword": "Notepad++",                  "name": "Notepad++"},
]

SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH":     "HIGH",
    "MEDIUM":   "MEDIUM",
    "LOW":      "LOW",
    "NONE":     "LOW",
}


def _fetch_nvd(keyword: str, days_back: int = 30) -> list:
    start = (datetime.utcnow() - timedelta(days=days_back)).strftime("%Y-%m-%dT00:00:00.000")
    end   = datetime.utcnow().strftime("%Y-%m-%dT23:59:59.999")
    params = urllib.parse.urlencode({
        "keywordSearch":  keyword,
        "pubStartDate":   start,
        "pubEndDate":     end,
        "resultsPerPage": 20,
    })
    url = f"{NVD_API}?{params}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AVPCM-ZT/2.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        return data.get("vulnerabilities", [])
    except Exception as e:
        print(f"[nvd_sync] fetch error for '{keyword}': {e}")
        return []


def _parse_cve(vuln_item: dict, software_name: str) -> dict | None:
    cve = vuln_item.get("cve", {})
    cve_id = cve.get("id", "")
    descriptions = cve.get("descriptions", [])
    desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")

    metrics = cve.get("metrics", {})
    severity = "MEDIUM"
    cvss_score = None

    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        if key in metrics and metrics[key]:
            m = metrics[key][0]
            cvss_data = m.get("cvssData", {})
            severity  = SEVERITY_MAP.get(m.get("baseSeverity") or cvss_data.get("baseSeverity") or "MEDIUM", "MEDIUM")
            cvss_score = cvss_data.get("baseScore")
            break

    if not cve_id or not desc:
        return None

    return {
        "software":      software_name,
        "version":       "<999.0.0",   # placeholder — update manually after review
        "cve":           cve_id,
        "severity":      severity,
        "cvss":          cvss_score,
        "description":   desc[:200],
        "fixed_version": "Latest",
        "source":        "nvd_auto",
        "fetched_at":    datetime.utcnow().isoformat(),
    }


def sync_nvd(days_back: int = 30, dry_run: bool = False) -> dict:
    print(f"[nvd_sync] Starting sync (last {days_back} days)...")

    existing = json.loads(VULN_FILE.read_text()) if VULN_FILE.exists() else []
    existing_cves = {e["cve"] for e in existing}

    new_entries = []
    for item in WATCH_LIST:
        vulns = _fetch_nvd(item["keyword"], days_back)
        for v in vulns:
            parsed = _parse_cve(v, item["name"])
            if parsed and parsed["cve"] not in existing_cves:
                new_entries.append(parsed)
                existing_cves.add(parsed["cve"])
                print(f"[nvd_sync] New: {parsed['cve']} — {item['name']} ({parsed['severity']})")

    print(f"[nvd_sync] Found {len(new_entries)} new CVEs")

    if not dry_run and new_entries:
        merged = existing + new_entries
        VULN_FILE.write_text(json.dumps(merged, indent=2))
        print(f"[nvd_sync] Written to {VULN_FILE}")

    return {"new": len(new_entries), "total": len(existing) + len(new_entries), "dry_run": dry_run}


if __name__ == "__main__":
    result = sync_nvd(days_back=30)
    print(f"\nSync complete: {result}")