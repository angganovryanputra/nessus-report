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
    "proof of concept": "PoC",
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

    days = sorted(max(0, (reference_date - f.patch_pub_date).days) for f in fs if f.patch_pub_date)
    cvss_bins: dict[int, int] = {}
    for f in fs:
        if f.cvss3_base is not None:
            b = max(0, min(10, int(f.cvss3_base)))
            cvss_bins[b] = cvss_bins.get(b, 0) + 1

    maturity = {"Unproven": 0, "PoC": 0, "Functional": 0, "High": 0}
    for f in fs:
        key = _MATURITY.get((f.exploit_maturity or "").strip().lower())
        if key:
            maturity[key] += 1

    groups = group_findings(fs)
    # Most findings resolved first; ties go to the most severe / most urgent package so the
    # "single most impactful update" named in the narrative is never picked alphabetically.
    packages = sorted((g for g in groups if g.is_package),
                      key=lambda g: (-len(g.findings), -g.max_severity,
                                     -(g.max_vpr if g.max_vpr is not None else -1.0),
                                     -len(g.unique_cves), g.title))[:10]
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


DEFAULT_SLA_DAYS: dict[str, int] = {
    "immediate_hours": 72,
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180,
}


def compute_risk_posture(summary: HostSummary) -> tuple[str, int]:
    """Compute host Risk Grade ('CRITICAL'|'HIGH'|'MODERATE'|'LOW'|'CLEAN') and 0-100 index."""
    sc = summary.severity_counts
    crit = sc.get(4, 0)
    high = sc.get(3, 0)
    med = sc.get(2, 0)
    low = sc.get(1, 0)
    kev = summary.indicators.get("kev", 0)
    epss = summary.indicators.get("epss_gt_10", 0)
    if summary.total == 0:
        return "CLEAN", 0
    raw = min(100, crit * 22 + high * 10 + med * 3 + low * 1 + kev * 18 + epss * 4)
    if kev > 0 or crit > 0:
        grade = "CRITICAL"
    elif high > 0 or raw >= 50:
        grade = "HIGH"
    elif med > 0:
        grade = "MODERATE"
    else:
        grade = "LOW"
    return grade, max(5, raw)


def compute_sla_tiers(
    summary: HostSummary,
    sla_days: dict[str, int] | None = None,
) -> list[dict]:
    """Classify findings and action groups into 5 remediation SLA priority tiers."""
    cfg = {**DEFAULT_SLA_DAYS, **(sla_days or {})}
    tiers = [
        {"key": "Immediate", "findings": 0, "groups": 0, "hours": cfg["immediate_hours"], "days": 0},
        {"key": "Critical", "findings": 0, "groups": 0, "hours": 0, "days": cfg["critical"]},
        {"key": "High", "findings": 0, "groups": 0, "hours": 0, "days": cfg["high"]},
        {"key": "Med", "findings": 0, "groups": 0, "hours": 0, "days": cfg["medium"]},
        {"key": "Low", "findings": 0, "groups": 0, "hours": 0, "days": cfg["low"]},
    ]
    for g in summary.groups:
        has_imm = any(f.kev_date is not None or (f.vpr is not None and f.vpr >= 9.0) for f in g.findings)
        if has_imm:
            tiers[0]["groups"] += 1
        elif g.max_severity >= 4:
            tiers[1]["groups"] += 1
        elif g.max_severity == 3:
            tiers[2]["groups"] += 1
        elif g.max_severity == 2:
            tiers[3]["groups"] += 1
        else:
            tiers[4]["groups"] += 1

        for f in g.findings:
            if f.kev_date is not None or (f.vpr is not None and f.vpr >= 9.0):
                tiers[0]["findings"] += 1
            elif f.severity >= 4:
                tiers[1]["findings"] += 1
            elif f.severity == 3:
                tiers[2]["findings"] += 1
            elif f.severity == 2:
                tiers[3]["findings"] += 1
            else:
                tiers[4]["findings"] += 1
    return tiers


def quick_win_packages(summary: HostSummary, top_n: int = 3) -> dict | None:
    """Count Critical & High findings resolved by updating the top N packages."""
    ch_total = summary.severity_counts.get(4, 0) + summary.severity_counts.get(3, 0)
    if not ch_total or not summary.top_packages:
        return None
    top = [
        g for g in summary.top_packages
        if any(f.severity >= 3 for f in g.findings)
    ][:top_n]
    if not top:
        return None
    resolved = sum(1 for g in top for f in g.findings if f.severity >= 3)
    pct = min(100, round(resolved * 100 / ch_total))
    return {
        "n": len(top),
        "packages": [g.title for g in top],
        "resolved": resolved,
        "total": ch_total,
        "pct": pct,
    }


def scored_counts(host: HostData) -> dict[str, int]:
    """Counts of findings carrying CVSS v3, age_of_vuln, and unspecified exploit maturity."""
    fs = host.findings
    cvss = sum(1 for f in fs if f.cvss3_base is not None)
    age = sum(1 for f in fs if (f.age_of_vuln or "").strip() in {k for k, _ in AGE_MAP})
    mat = sum(1 for f in fs if (f.exploit_maturity or "").strip().lower() in _MATURITY)
    return {
        "cvss_scored": cvss,
        "age_scored": age,
        "maturity_unspecified": max(0, len(fs) - mat),
    }
