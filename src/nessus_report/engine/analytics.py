from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from .grouping import FindingGroup, group_findings
from .models import Finding, HostData

AGE_MAP: list[tuple[str, str]] = [
    ("0 - 7 days", "0–7 d"),
    ("7 - 30 days", "7–30 d"),
    ("30 - 60 days", "1–2 mo"),
    ("60 - 180 days", "2–6 mo"),
    ("180 - 365 days", "6–12 mo"),
    ("365 - 730 days", "1–2 yr"),
    ("730 days +", "> 2 yr"),
]

_MATURITY = {
    "unproven": "Unproven",
    "proof-of-concept": "PoC",
    "poc": "PoC",
    "functional": "Functional",
    "high": "High",
}


@dataclass
class HostSummary:
    severity_counts: dict[int, int]
    total: int
    unique_cves: int
    indicators: dict[str, int]
    age_buckets: list[tuple[str, int]]
    older_than_year: int
    median_patch_age_days: int | None
    cvss_bins: dict[int, int]
    top_priorities: list[Finding]
    groups: list[FindingGroup]
    top_packages: list[FindingGroup]
    services: list[tuple[int, str, str]]
    maturity: dict[str, int]


def build_summary(host: HostData, reference_date: date | None = None) -> HostSummary:
    if reference_date is None:
        reference_date = host.scan_start.date() if host.scan_start else date.today()
    fs = host.findings

    sev = {s: 0 for s in (1, 2, 3, 4)}
    for f in fs:
        if f.severity in sev:
            sev[f.severity] += 1

    indicators = {
        "total": len(fs),
        "exploit": sum(1 for f in fs if f.exploit_available),
        "epss_gt_10": sum(1 for f in fs if f.epss is not None and f.epss > 0.1),
        "kev": sum(1 for f in fs if f.kev_date is not None),
        "malware": sum(1 for f in fs if f.malware),
        "metasploit": sum(1 for f in fs if f.metasploit),
    }

    label_of = dict(AGE_MAP)
    ages = {label: 0 for _, label in AGE_MAP}
    for f in fs:
        label = label_of.get((f.age_of_vuln or "").strip())
        if label:
            ages[label] += 1

    days = sorted((reference_date - f.patch_pub_date).days for f in fs if f.patch_pub_date)
    cvss_bins: dict[int, int] = {}
    for f in fs:
        if f.cvss3_base is not None:
            b = int(f.cvss3_base)
            cvss_bins[b] = cvss_bins.get(b, 0) + 1

    maturity = {"Unproven": 0, "PoC": 0, "Functional": 0, "High": 0}
    for f in fs:
        key = _MATURITY.get((f.exploit_maturity or "").strip().lower())
        if key:
            maturity[key] += 1

    groups = group_findings(fs)
    packages = sorted((g for g in groups if g.is_package),
                      key=lambda g: (-len(g.findings), g.title))[:10]
    with_vpr = [f for f in fs if f.vpr is not None]
    top = sorted(with_vpr, key=lambda f: (-f.vpr, -f.severity, f.plugin_id))[:6]
    svc = sorted({(s.port, s.protocol, s.svc_name) for s in host.services if s.port != 0})

    return HostSummary(
        severity_counts=sev,
        total=len(fs),
        unique_cves=len({c for f in fs for c in f.cves}),
        indicators=indicators,
        age_buckets=list(ages.items()),
        older_than_year=ages["1–2 yr"] + ages["> 2 yr"],
        median_patch_age_days=days[len(days) // 2] if days else None,
        cvss_bins=dict(sorted(cvss_bins.items())),
        top_priorities=top,
        groups=groups,
        top_packages=packages,
        services=svc,
        maturity=maturity,
    )
