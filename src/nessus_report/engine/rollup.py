"""Multi-host portfolio aggregation for Executive Roll-Up PDFs and Excel exports."""
from __future__ import annotations

from dataclasses import dataclass, field

from .analytics import DEFAULT_SLA_DAYS, build_summary, compute_risk_posture
from .models import HostData
from .remediation import os_family
from .retest import RetestResult

_GRADE_RANK = {"CLEAN": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}


def _sla_key(severity: int, is_kev: bool, vpr: float | None) -> str:
    if is_kev or (vpr is not None and vpr >= 9.0):
        return "Immediate"
    if severity >= 4:
        return "Critical"
    if severity == 3:
        return "High"
    if severity == 2:
        return "Med"
    return "Low"


def _shorten(text: str | None, limit: int = 160) -> str:
    s = " ".join((text or "").split())
    if len(s) <= limit:
        return s
    return s[: limit - 1].rstrip() + "…"


@dataclass
class HostRollupRow:
    ip: str
    server_name: str | None
    os_family: str
    credentialed: bool
    crit: int
    high: int
    med: int
    low: int
    info: int
    total_scored: int
    risk_grade: str
    risk_score: int
    max_cvss: float | None
    max_vpr: float | None
    kev_count: int
    retest_fixed: int = 0
    retest_open: int = 0
    retest_new: int = 0
    out_of_scope: bool = False
    os_name: str = ""


def short_os_name(name: str | None, limit: int = 30) -> str:
    """Readable OS label for a narrow table cell, e.g. 'Windows Server 2019'."""
    # Nessus lists several OS guesses one per line; the first is the best match.
    first = (name or "").strip().splitlines()[0] if (name or "").strip() else ""
    s = " ".join(first.split())
    if not s:
        return ""
    for prefix in ("Microsoft ",):
        if s.startswith(prefix):
            s = s[len(prefix):]
    for suffix in (" Standard", " Datacenter", " Enterprise", " Server Edition"):
        if s.endswith(suffix):
            s = s[: -len(suffix)]
    return _shorten(s, limit)


@dataclass
class CrossHostFinding:
    plugin_id: int
    title: str
    severity: int
    max_cvss: float | None
    max_vpr: float | None
    is_kev: bool
    affected_count: int
    affected_hosts: list[str]
    solution_summary: str
    sla_tier: str


@dataclass
class RollupSummary:
    total_hosts: int
    scanned_hosts: int
    credentialed_hosts: int
    total_crit: int
    total_high: int
    total_med: int
    total_low: int
    total_info: int
    total_kev: int
    unique_cves: int
    portfolio_grade: str
    portfolio_score: int
    sla_buckets: list[dict]
    host_rows: list[HostRollupRow]
    top_findings: list[CrossHostFinding]
    missing_hosts: list[tuple[str, str | None]] = field(default_factory=list)
    is_retest: bool = False
    retest_totals: dict[str, int] = field(default_factory=dict)


def build_rollup(
    hosts_data: list[tuple[str | None, HostData, RetestResult | None]],
    missing: list[tuple[str, str | None]] | None = None,
    is_retest: bool = False,
    sla_days: dict[str, int] | None = None,
) -> RollupSummary:
    """Aggregate host-level findings and retest deltas into a portfolio summary."""
    cfg = {**DEFAULT_SLA_DAYS, **(sla_days or {})}
    sla_map = {
        "Immediate": {"key": "Immediate", "hours": cfg["immediate_hours"], "days": 0, "findings": 0, "hosts": set()},
        "Critical": {"key": "Critical", "hours": 0, "days": cfg["critical"], "findings": 0, "hosts": set()},
        "High": {"key": "High", "hours": 0, "days": cfg["high"], "findings": 0, "hosts": set()},
        "Med": {"key": "Med", "hours": 0, "days": cfg["medium"], "findings": 0, "hosts": set()},
        "Low": {"key": "Low", "hours": 0, "days": cfg["low"], "findings": 0, "hosts": set()},
    }

    host_rows: list[HostRollupRow] = []
    all_cves: set[str] = set()
    plugin_agg: dict[int, dict] = {}
    tot_crit = tot_high = tot_med = tot_low = tot_info = tot_kev = cred_hosts = 0
    rt_totals = {"fixed": 0, "partially_fixed": 0, "still_open": 0, "new_findings": 0,
                 "initial_total": 0, "retest_total": 0}

    for server_name, hd, comp in hosts_data:
        summary = build_summary(hd)
        grade, score = compute_risk_posture(summary)
        sc = summary.severity_counts
        c, h, m, lo = sc.get(4, 0), sc.get(3, 0), sc.get(2, 0), sc.get(1, 0)
        info_n = hd.raw_counts.get(0, len(hd.services))
        tot_crit += c
        tot_high += h
        tot_med += m
        tot_low += lo
        tot_info += info_n
        tot_kev += summary.indicators.get("kev", 0)
        if hd.credentialed:
            cred_hosts += 1

        max_cvss = max((cv for f in hd.findings if (cv := f.best_cvss[0]) is not None), default=None)
        max_vpr = max((f.vpr for f in hd.findings if f.vpr is not None), default=None)

        rf = ro = rn = 0
        if comp is not None:
            rf = sum(st.fixed for st in comp.statuses)
            pf = sum(1 for st in comp.statuses if st.status == "partial")
            ro = sum(len(st.remaining) for st in comp.statuses)
            rn = len(comp.new)
            rt_totals["fixed"] += rf
            rt_totals["partially_fixed"] += pf
            rt_totals["still_open"] += ro
            rt_totals["new_findings"] += rn
            rt_totals["initial_total"] += comp.initial_total
            rt_totals["retest_total"] += sum(comp.retest_counts.values())

        label = f"{server_name} ({hd.ip})" if server_name and server_name != hd.ip else hd.ip
        for f in hd.findings:
            all_cves.update(f.cves)
            is_kev = f.kev_date is not None
            tier = _sla_key(f.severity, is_kev, f.vpr)
            if f.severity >= 1:
                sla_map[tier]["findings"] += 1
                sla_map[tier]["hosts"].add(hd.ip)
            entry = plugin_agg.get(f.plugin_id)
            if entry is None:
                entry = {
                    "plugin_id": f.plugin_id,
                    "title": f.plugin_name,
                    "severity": f.severity,
                    "max_cvss": f.best_cvss[0],
                    "max_vpr": f.vpr,
                    "is_kev": is_kev,
                    "solution": f.solution or f.synopsis,
                    "hosts": [],
                    "seen_ips": set(),
                }
                plugin_agg[f.plugin_id] = entry
            else:
                entry["severity"] = max(entry["severity"], f.severity)
                if (cv := f.best_cvss[0]) is not None:
                    entry["max_cvss"] = max(entry["max_cvss"] or 0.0, cv)
                if f.vpr is not None:
                    entry["max_vpr"] = max(entry["max_vpr"] or 0.0, f.vpr)
                entry["is_kev"] = entry["is_kev"] or is_kev
            if hd.ip not in entry["seen_ips"]:
                entry["seen_ips"].add(hd.ip)
                entry["hosts"].append(label)

        host_rows.append(HostRollupRow(
            ip=hd.ip,
            server_name=server_name,
            os_family=os_family(hd.os),
            os_name=short_os_name(hd.os),
            credentialed=bool(hd.credentialed),
            crit=c,
            high=h,
            med=m,
            low=lo,
            info=info_n,
            total_scored=c + h + m + lo,
            risk_grade=grade,
            risk_score=score,
            max_cvss=max_cvss,
            max_vpr=max_vpr,
            kev_count=summary.indicators.get("kev", 0),
            retest_fixed=rf,
            retest_open=ro,
            retest_new=rn,
            out_of_scope=bool(is_retest and comp is None),
        ))

    host_rows.sort(key=lambda r: (-r.risk_score, -r.crit, -r.high, r.ip))

    if not host_rows:
        p_grade, p_score = "CLEAN", 0
    else:
        worst = max(host_rows, key=lambda r: _GRADE_RANK.get(r.risk_grade, 0))
        p_grade = worst.risk_grade
        max_sc = max(r.risk_score for r in host_rows)
        avg_sc = sum(r.risk_score for r in host_rows) / len(host_rows)
        p_score = min(100, round(max_sc * 0.6 + avg_sc * 0.4))

    top_findings: list[CrossHostFinding] = []
    for e in plugin_agg.values():
        if e["severity"] < 1:
            continue
        tier = _sla_key(e["severity"], e["is_kev"], e["max_vpr"])
        top_findings.append(CrossHostFinding(
            plugin_id=e["plugin_id"],
            title=e["title"],
            severity=e["severity"],
            max_cvss=e["max_cvss"],
            max_vpr=e["max_vpr"],
            is_kev=e["is_kev"],
            affected_count=len(e["hosts"]),
            affected_hosts=e["hosts"],
            solution_summary=_shorten(e["solution"]),
            sla_tier=tier,
        ))

    top_findings.sort(key=lambda x: (
        -x.severity,
        -(1 if x.is_kev else 0),
        -(x.max_vpr if x.max_vpr is not None else -1.0),
        -x.affected_count,
        x.plugin_id,
    ))

    sla_buckets = [
        {"key": b["key"], "hours": b["hours"], "days": b["days"],
         "findings": b["findings"], "hosts": len(b["hosts"])}
        for b in sla_map.values()
    ]

    return RollupSummary(
        total_hosts=len(host_rows),
        scanned_hosts=len(host_rows),
        credentialed_hosts=cred_hosts,
        total_crit=tot_crit,
        total_high=tot_high,
        total_med=tot_med,
        total_low=tot_low,
        total_info=tot_info,
        total_kev=tot_kev,
        unique_cves=len(all_cves),
        portfolio_grade=p_grade,
        portfolio_score=p_score,
        sla_buckets=sla_buckets,
        host_rows=host_rows,
        top_findings=top_findings[:15],
        missing_hosts=list(missing or []),
        is_retest=is_retest,
        retest_totals=rt_totals if is_retest else {},
    )
