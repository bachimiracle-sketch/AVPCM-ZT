"""
EOL (End-of-Life) software detection service.
Flags installed software that no longer receives security patches.
"""
from datetime import datetime

EOL_RULES = [
    {"match": "microsoft office professional plus 2010", "eol_date": "2020-10-13", "reason": "Office 2010 EOL Oct 2020 — no security patches issued"},
    {"match": "microsoft office 2010",                   "eol_date": "2020-10-13", "reason": "Office 2010 EOL Oct 2020 — no security patches issued"},
    {"match": "microsoft office professional plus 2013", "eol_date": "2023-04-11", "reason": "Office 2013 EOL Apr 2023 — no security patches issued"},
    {"match": "microsoft office 2013",                   "eol_date": "2023-04-11", "reason": "Office 2013 EOL Apr 2023 — no security patches issued"},
    {"match": "java 8 update",                           "eol_date": "2019-01-01", "reason": "Java 8 public updates ended Jan 2019 — use JDK 17 LTS or later"},
    {"match": "java(tm) se development kit 8",           "eol_date": "2019-01-01", "reason": "JDK 8 public updates ended — upgrade to JDK 17+"},
    {"match": "python 2",                                "eol_date": "2020-01-01", "reason": "Python 2 EOL Jan 2020"},
    {"match": "vmware workstation 15",                   "eol_date": "2022-10-31", "reason": "VMware Workstation 15 EOL Oct 2022"},
    {"match": "vmware workstation 16",                   "eol_date": "2023-10-31", "reason": "VMware Workstation 16 EOL Oct 2023"},
    {"match": "windows 7",                               "eol_date": "2020-01-14", "reason": "Windows 7 EOL Jan 2020"},
    {"match": "windows server 2008",                     "eol_date": "2020-01-14", "reason": "Windows Server 2008 EOL Jan 2020"},
    {"match": "internet explorer",                       "eol_date": "2022-06-15", "reason": "Internet Explorer EOL Jun 2022"},
    {"match": "silverlight",                             "eol_date": "2021-10-12", "reason": "Microsoft Silverlight EOL Oct 2021"},
    {"match": "adobe flash",                             "eol_date": "2020-12-31", "reason": "Adobe Flash EOL Dec 2020"},
    {"match": "adobe acrobat dc 2015",                   "eol_date": "2020-04-07", "reason": "Acrobat DC 2015 EOL Apr 2020"},
    {"match": "microsoft visual studio 2015",            "eol_date": "2025-10-14", "reason": "Visual Studio 2015 EOL Oct 2025"},
    {"match": "openssl 1.0",                             "eol_date": "2019-12-31", "reason": "OpenSSL 1.0.x EOL Dec 2019"},
    {"match": "openssl 1.1",                             "eol_date": "2023-09-11", "reason": "OpenSSL 1.1.x EOL Sep 2023"},
]


def check_eol_software(software_list: list) -> list:
    """
    Returns list of EOL findings for any installed software that has passed its EOL date.
    """
    findings = []
    today = datetime.utcnow().date()

    for sw in software_list:
        name_low = (sw.get("name") or "").lower()
        for rule in EOL_RULES:
            if rule["match"] in name_low:
                eol_date = datetime.strptime(rule["eol_date"], "%Y-%m-%d").date()
                if today >= eol_date:
                    findings.append({
                        "software":          sw.get("name"),
                        "installed_version": sw.get("version") or "Unknown",
                        "cve":               "EOL",
                        "severity":          "CRITICAL",
                        "cvss":              None,
                        "title":             f"EOL Software Detected: {sw.get('name')}",
                        "description":       rule["reason"],
                        "fix_available":     True,
                        "recommended_fix":   f"Upgrade {sw.get('name')} to a currently supported version",
                        "fixed_version":     "Latest supported version",
                    })
                break  # one match per software is enough

    return findings