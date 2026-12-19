"""View model for Consolidated Multi-Host Executive Roll-Up PDF reports."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from types import SimpleNamespace

from ..rollup import RollupSummary
from .context import DEFAULT_BRAND, localize_classification
from .covers import normalize_cover
from .i18n import date_long, norm_lang, risk_label, sev_label, tr
from .views import brand_deep, brand_ink, brand_on, fmt_score, safe_color, safe_image, tint


@dataclass
class RollupContext:
    consultant_name: str
    consultant_logo: str | None
    client_name: str
    client_logo: str | None
    brand_color: str
    cover_image: str | None
    cover: str
    ticket_no: str
    doc_number: str | None
    report_date: date
    report_title: str | None
    footer_text: str | None
    requester: str | None
    assessor: str | None
    classification: str
    language: str
    summary: RollupSummary

    def __post_init__(self) -> None:
        self.classification = localize_classification(self.classification, self.language)


def build_rollup_view(rctx: RollupContext):
    lang = norm_lang(rctx.language)
    s = rctx.summary
    brand = safe_color(rctx.brand_color or DEFAULT_BRAND)
    b_ink = brand_ink(brand)
    b_tint = tint(brand, 0.14)
    b_wash = tint(brand, 0.06)

    title = rctx.report_title or tr(lang, "rollup_default_title")
    if s.is_retest:
        title += tr(lang, "retest_suffix")

    footer = rctx.footer_text or tr(lang, "footer_default", classification=rctx.classification)
    severity_totals = [
        (4, sev_label(4, lang), s.total_crit),
        (3, sev_label(3, lang), s.total_high),
        (2, sev_label(2, lang), s.total_med),
        (1, sev_label(1, lang), s.total_low),
    ]

    sla_rows = []
    tier_keys = {
        "Immediate": "sla_immediate",
        "Critical": "sla_critical",
        "High": "sla_high_tier",
        "Short": "sla_short",
        "Med": "sla_medium",
        "Low": "sla_routine",
    }
    for b in s.sla_buckets:
        key = b["key"]
        tier_key = tier_keys.get(key, "sla_routine")
        window = (
            tr(lang, "sla_hours", h=b["hours"]) if b.get("hours")
            else tr(lang, "sla_low", d=b["days"])
        )
        sla_rows.append({
            "key": key,
            "tier": tr(lang, tier_key),
            "window": window,
            "criteria": tr(lang, f"sla_crit_{key}"),
            "findings": b["findings"],
            "hosts": b["hosts"],
        })

    host_rows = [
        {
            "ip": r.ip,
            "server_name": r.server_name or "—",
            # The family key ("rhel", "other") is for remediation commands only; show the real OS.
            "os_family": r.os_name or "—",
            "auth": tr(lang, "credentialed") if r.credentialed else tr(lang, "uncredentialed"),
            "auth_short": tr(lang, "rollup_cred_badge" if r.credentialed else "rollup_uncred_badge"),
            "credentialed": r.credentialed,
            "out_of_scope": r.out_of_scope,
            "crit": r.crit,
            "high": r.high,
            "med": r.med,
            "low": r.low,
            "risk_grade": r.risk_grade,
            "risk_label": risk_label(r.risk_grade, lang),
            "risk_score": r.risk_score,
            "max_cvss": fmt_score(r.max_cvss),
            "max_vpr": fmt_score(r.max_vpr),
            "kev": r.kev_count,
            "retest_fixed": r.retest_fixed,
            "retest_open": r.retest_open,
            "retest_new": r.retest_new,
        }
        for r in s.host_rows
    ]

    top_findings = [
        {
            "plugin_id": f.plugin_id,
            "title": f.title,
            "severity": f.severity,
            "severity_label": sev_label(f.severity, lang),
            "max_cvss": fmt_score(f.max_cvss),
            "max_vpr": fmt_score(f.max_vpr),
            "is_kev": f.is_kev,
            "affected_count": f.affected_count,
            "affected_hosts": ", ".join(f.affected_hosts[:6])
            + (f" (+{f.affected_count - 6})" if f.affected_count > 6 else ""),
            "solution_summary": f.solution_summary,
            "sla_tier": f.sla_tier,
        }
        for f in s.top_findings
    ]

    cover_val = normalize_cover(rctx.cover)
    cover_ctx = SimpleNamespace(
        consultant_name=rctx.consultant_name,
        consultant_logo=safe_image(rctx.consultant_logo),
        client_name=rctx.client_name,
        client_logo=safe_image(rctx.client_logo),
        cover=cover_val,
        doc_number=rctx.doc_number,
        report_date=rctx.report_date,
        assessor=rctx.assessor,
        classification=rctx.classification,
        host=SimpleNamespace(ip=f"{s.total_hosts} {tr(lang, 'hosts_count_lbl')}"),
        summary=SimpleNamespace(unique_cves=s.unique_cves),
    )

    view = SimpleNamespace(
        lang=lang,
        brand=brand,
        brand_ink=b_ink,
        brand_tint=b_tint,
        brand_wash=b_wash,
        brand_deep=brand_deep(brand),
        brand_on=brand_on(brand),
        scope_label=tr(lang, "rollup_hosts_in_scope"),
        client_logo=safe_image(rctx.client_logo),
        consultant_logo=safe_image(rctx.consultant_logo),
        cover_image=safe_image(rctx.cover_image),
        assessment_badge=tr(lang, "badge_rollup"),
        risk_grade=s.portfolio_grade,
        risk_label=risk_label(s.portfolio_grade, lang),
        risk_score=s.portfolio_score,
        title=title,
        server_name=rctx.ticket_no or tr(lang, "rollup_portfolio_default"),
        cover_ip_cls="cover-ip-md",
        fqdn=f"{s.credentialed_hosts}/{s.total_hosts} {tr(lang, 'credentialed_short')}",
        os=f"{s.total_hosts} {tr(lang, 'hosts_count_lbl')}",
        credentialed=f"{s.credentialed_hosts}/{s.total_hosts} {tr(lang, 'credentialed_short')}",
        severity_totals=severity_totals,
        report_date=date_long(rctx.report_date, lang),
        footer=footer,
        sla_rows=sla_rows,
        host_rows=host_rows,
        top_findings=top_findings,
        summary=s,
    )
    return cover_ctx, view
