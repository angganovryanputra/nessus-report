"""Write a synthetic Nessus export for trying the app without real scan data.

    python scripts/make_demo_scan.py demo.nessus

Every host, address and finding is made up (10.0.0.0/24, *.example.internal).
The output is deterministic, so screenshots and tests stay reproducible.
"""
from __future__ import annotations

import random
import sys
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

START = "Mon Nov  9 13:56:00 2026"
END = "Mon Nov  9 15:12:00 2026"

# (plugin_id, name, family, severity, cvss3, vpr, cves, exploit, solution, port, svc)
LINUX = [
    (210001, "Oracle Linux 8 : kernel (ELSA-2026-1001)", "Oracle Linux Local Security Checks", 4, 9.8, 9.2,
     ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"], True, "Update the affected kernel packages.", 0, "general"),
    (210002, "Oracle Linux 8 : openssl (ELSA-2026-1010)", "Oracle Linux Local Security Checks", 3, 7.5, 6.7,
     ["CVE-2026-1010", "CVE-2026-1011"], True, "Update the affected openssl packages.", 0, "general"),
    (210003, "Oracle Linux 8 : glibc (ELSA-2026-1020)", "Oracle Linux Local Security Checks", 3, 7.8, 5.9,
     ["CVE-2026-1020"], False, "Update the affected glibc packages.", 0, "general"),
    (210004, "Oracle Linux 8 : sudo (ELSA-2026-1030)", "Oracle Linux Local Security Checks", 4, 8.8, 8.4,
     ["CVE-2026-1030"], True, "Update the affected sudo package.", 0, "general"),
    (210005, "Oracle Linux 8 : curl (ELSA-2026-1040)", "Oracle Linux Local Security Checks", 2, 5.3, 3.6,
     ["CVE-2026-1040", "CVE-2026-1041"], False, "Update the affected curl packages.", 0, "general"),
    (210006, "Oracle Linux 8 : bind (ELSA-2026-1050)", "Oracle Linux Local Security Checks", 2, 5.9, 4.4,
     ["CVE-2026-1050"], False, "Update the affected bind packages.", 0, "general"),
]
WINDOWS = [
    (220001, "KB5036001: Windows Server 2019 Security Update (November 2026)", "Windows : Microsoft Bulletins", 4,
     9.8, 9.6, ["CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003", "CVE-2026-2004"], True,
     "Apply Cumulative Update KB5036001.", 445, "cifs"),
    (220002, "Microsoft .NET Framework Security Update (November 2026)", "Windows : Microsoft Bulletins", 3,
     7.8, 6.1, ["CVE-2026-2010"], False, "Apply the .NET Framework security update.", 445, "cifs"),
    (220003, "SMB Signing not required", "Misc.", 2, 5.3, None, [], False,
     "Enforce message signing in the host's configuration.", 445, "cifs"),
]
WEB = [
    (230001, "Apache HTTP Server 2.4.x < 2.4.62 Multiple Vulnerabilities", "Web Servers", 3, 7.5, 6.4,
     ["CVE-2026-3001", "CVE-2026-3002"], True, "Upgrade to Apache version 2.4.62 or later.", 443, "www"),
    (230002, "SSL Certificate Cannot Be Trusted", "General", 2, 6.5, None, [], False,
     "Purchase or generate a proper SSL certificate for this service.", 443, "www"),
    (230003, "TLS Version 1.0 Protocol Detection", "Service detection", 2, 6.5, None, [], False,
     "Enable support for TLS 1.2 and 1.3, and disable support for TLS 1.0.", 443, "www"),
    (230004, "HTTP TRACE / TRACK Methods Allowed", "Web Servers", 2, 5.3, None, ["CVE-2026-3010"], False,
     "Disable these HTTP methods.", 80, "www"),
]
LOW = [
    (240001, "SSH Weak MAC Algorithms Enabled", "Misc.", 1, 2.6, None, [], False,
     "Disable MD5 and 96-bit MAC algorithms.", 22, "ssh"),
    (240002, "ICMP Timestamp Request Remote Date Disclosure", "General", 1, 2.1, None, ["CVE-1999-0524"], False,
     "Filter out the ICMP timestamp requests (13) and replies (14).", 0, "general"),
]
INFO = [
    (19506, "Nessus Scan Information", "Settings", 0, None, None, [], False, "n/a", 0, "general"),
    (11219, "Nessus SYN scanner", "Port scanners", 0, None, None, [], False, "n/a", 22, "ssh"),
]

HOSTS = [
    ("10.0.0.11", "web01.example.internal", "Oracle Linux 8.8", LINUX + WEB + LOW),
    ("10.0.0.12", "web02.example.internal", "Oracle Linux 8.8", LINUX[1:] + WEB[1:] + LOW),
    ("10.0.0.21", "db01.example.internal", "Oracle Linux 8.6", LINUX + LOW[:1]),
    ("10.0.0.31", "app01.example.internal", "Microsoft Windows Server 2019 Standard", WINDOWS + WEB[1:3]),
    ("10.0.0.32", "app02.example.internal", "Microsoft Windows Server 2019 Standard", WINDOWS[1:] + LOW[1:]),
    ("10.0.0.40", "", "Linux Kernel 5.x", WEB[2:] + LOW),
]


def _item(rng: random.Random, f: tuple) -> str:
    pid, name, family, sev, cvss, vpr, cves, exploit, solution, port, svc = f
    attrs = {"port": port, "svc_name": svc, "protocol": "tcp", "severity": sev,
             "pluginID": pid, "pluginName": name, "pluginFamily": family}
    head = " ".join(f"{k}={quoteattr(str(v))}" for k, v in attrs.items())
    body = {
        "synopsis": f"The remote host is affected by: {name}.",
        "description": f"The remote host is missing a security update or has a weak configuration ({name}).",
        "solution": solution,
        "plugin_output": f"Detected on port {port}/{svc}." if port else "Installed package version is outdated.",
        "plugin_publication_date": "2026/10/14",
    }
    if sev:
        (year, month), age = rng.choice([((2024, 3), "730 days +"), ((2025, 6), "365 - 730 days"),
                                         ((2026, 2), "180 - 365 days"), ((2026, 9), "60 - 180 days")])
        body["patch_publication_date"] = f"{year}/{month:02d}/15"
        body["vuln_publication_date"] = f"{year}/{month:02d}/01"
        body["age_of_vuln"] = age  # Nessus's own age bucket, used by the age chart
        body["exploit_available"] = "true" if exploit else "false"
        if exploit:
            body["exploit_code_maturity"] = rng.choice(["Functional", "High", "Proof of concept"])
    if cvss is not None:
        body["cvss3_base_score"] = cvss
        body["cvss3_vector"] = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    if vpr is not None:
        body["vpr_score"] = vpr
        body["epss_score"] = round(rng.uniform(0.01, 0.9), 4)
    xml = [f"<ReportItem {head}>"]
    for k, v in body.items():
        xml.append(f"<{k}>{escape(str(v))}</{k}>")
    xml += [f"<cve>{c}</cve>" for c in cves]
    xml.append("</ReportItem>")
    return "\n".join(xml)


def demo_scan() -> str:
    rng = random.Random(7)
    out = ['<?xml version="1.0" ?>', '<NessusClientData_v2><Report name="Demo scan">']
    for ip, fqdn, os_name, findings in HOSTS:
        out.append(f"<ReportHost name={quoteattr(ip)}><HostProperties>")
        props = {"host-ip": ip, "operating-system": os_name, "HOST_START": START, "HOST_END": END,
                 "Credentialed_Scan": "true"}
        if fqdn:
            props["host-fqdn"] = fqdn
        out += [f"<tag name={quoteattr(k)}>{escape(v)}</tag>" for k, v in props.items()]
        out.append("</HostProperties>")
        out += [_item(rng, f) for f in findings + INFO]
        out.append("</ReportHost>")
    out.append("</Report></NessusClientData_v2>")
    return "\n".join(out)


def main() -> None:
    dest = Path(sys.argv[1] if len(sys.argv) > 1 else "demo.nessus")
    dest.write_text(demo_scan(), encoding="utf-8")
    print(f"Wrote {dest} ({len(HOSTS)} hosts, synthetic data)")


if __name__ == "__main__":
    main()
