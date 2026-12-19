"""View models for the report templates.

All data shaping (formatting, chart geometry, detail blocks) happens here so the
Jinja templates stay declarative.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

from .. import analytics as an
from .. import narratives as nv
from ..grouping import FindingGroup, package_key
from ..models import Finding
from ..remediation import remediation_command
from ..versions import is_kernel_package, parse_should_be, pkg_name
from .assets import default_consultant_logo_uri as _unused  # kept for callers
from .context import DEFAULT_BRAND, ReportContext, host_display_name
from .i18n import DASH, date_long as _i18n_date_long, date_short as _i18n_date_short
from .i18n import maturity_name, norm_lang, risk_label, sev_label, tr

SEV_LABEL = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}
OUTPUT_MAX_LINES = 60
OUTPUT_MAX_LINE_CHARS = 400
ADVISORIES_SHOWN = 5
DESCRIPTION_MAX = 900
SERVICES_SHOWN = 18

_HEX = re.compile(r"\A#[0-9A-Fa-f]{6}\Z")
_DATA_URI = re.compile(r"\Adata:image/(?:png|jpeg);base64,[A-Za-z0-9+/=\s]+\Z")
_ADVISORY = re.compile(r"\(([^()]+)\)\s*$")
_MATURITY = {
    "unproven": "Unproven",
    "proof-of-concept": "PoC",
    "proof of concept": "PoC",
    "poc": "PoC",
    "functional": "Functional",
    "high": "High",
}
_AGE_ID = {
    "0–7 d": "0–7 hr",
    "7–30 d": "7–30 hr",
    "1–2 mo": "1–2 bln",
    "2–6 mo": "2–6 bln",
    "6–12 mo": "6–12 bln",
    "1–2 yr": "1–2 thn",
    "> 2 yr": "> 2 thn",
}


# ---------------------------------------------------------------- formatting

def fmt_score(x: float | None) -> str:
    return DASH if x is None else f"{x:.1f}"


def fmt_epss(x: float | None) -> str:
    return DASH if x is None else f"{x * 100:.1f}%"


def date_long(d: date | None, lang: str = "en") -> str:
    return _i18n_date_long(d, lang)


def date_short(d: date | None, lang: str = "en") -> str:
    return _i18n_date_short(d, lang)


def maturity_label(m: str | None, lang: str = "en") -> str:
    key = _MATURITY.get((m or "").strip().lower())
    return maturity_name(key, lang) if key else DASH


def safe_color(c: str | None) -> str:
    return c if c and _HEX.match(c) else DEFAULT_BRAND


def safe_image(uri: str | None) -> str | None:
    """Only inline PNG/JPEG data URIs are allowed (no network, no SVG script)."""
    return uri if uri and _DATA_URI.match(uri) else None


def tint(hex_color: str, amount: float) -> str:
    """Mix `hex_color` with white; `amount` is the share of the colour (0..1)."""
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    mix = (round(255 - (255 - v) * amount) for v in (r, g, b))
    return "#" + "".join(f"{v:02X}" for v in mix)


def brand_ink(hex_color: str) -> str:
    """Darken bright brand colors so text on light paper keeps >= 4.5:1 contrast."""
    r, g, b = (int(hex_color[i:i + 2], 16) / 255.0 for i in (1, 3, 5))
    lum = 0.2126 * r + 0.7152 * g + 0.0722 * b
    if lum <= 0.42:
        return hex_color
    scale = 0.55
    return "#" + "".join(f"{max(0, min(255, round(c * 255 * scale))):02X}" for c in (r, g, b))


def _luminance(hex_color: str) -> float:
    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (lin(int(hex_color[i:i + 2], 16) / 255.0) for i in (1, 3, 5))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def brand_deep(hex_color: str) -> str:
    """A dark shade of the brand colour that white text reads well on (>= 7:1)."""
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    base = (10, 16, 24)  # cool near-black, keeps the hue recognisable
    for share in (0.42, 0.34, 0.27, 0.21, 0.15, 0.1):
        out = "#" + "".join(f"{round(c * share + k * (1 - share)):02X}"
                            for c, k in zip((r, g, b), base, strict=True))
        if _luminance(out) <= 0.03:
            return out
    return "#0A1018"


def brand_on(hex_color: str) -> str:
    """Text colour on a solid brand fill: white, or dark ink for pale brands."""
    return "#FFFFFF" if _luminance(hex_color) <= 0.32 else "#14202B"


def cover_ip_class(ip: str) -> str:
    if len(ip) > 22:
        return "cover-ip-xs"
    if len(ip) > 15:
        return "cover-ip-sm"
    return ""


def advisory_name(f: Finding) -> str:
    """Advisory id in the trailing parentheses (e.g. ELSA-2022-0267), else plugin name."""
    m = _ADVISORY.search(f.plugin_name)
    return m.group(1).strip() if m and package_key(f.plugin_name) else f.plugin_name


def truncate_lines(text: str, limit: int = OUTPUT_MAX_LINES) -> tuple[str, int]:
    """First `limit` lines (each capped at OUTPUT_MAX_LINE_CHARS) and the number of lines cut."""
    lines = (text or "").splitlines()
    kept = [ln if len(ln) <= OUTPUT_MAX_LINE_CHARS else ln[:OUTPUT_MAX_LINE_CHARS] + " …"
            for ln in lines[:limit]]
    return "\n".join(kept), max(0, len(lines) - limit)


def _count(n: int, one: str, many: str) -> str:
    return f"{nv.fmt_int(n)} {one if n == 1 else many}"


def _clip(text: str, n: int = DESCRIPTION_MAX) -> str:
    text = " ".join((text or "").split())
    if len(text) <= n:
        return text
    return text[:n].rsplit(" ", 1)[0] + " …"


# ---------------------------------------------------------------- detail blocks

@dataclass
class Metric:
    value: str
    label: str
    kev_pill: bool = False


@dataclass
class DetailBlock:
    title: str
    severity: int
    multi: bool
    id_line: str
    metrics: list[Metric]
    description: str
    ports: str
    versions: list[tuple[str, str]]
    exposure: str
    solution: str
    command: str | None
    references: list[str]
    advisories: list[tuple[str, bool]] = field(default_factory=list)
    advisories_more: int = 0
    output: str = ""
    output_more: int = 0
    status_label: str = ""  # retest only: "Still Open", "Partially Fixed (x/y)", "New – …"
    status_cls: str = ""
    lang: str = "en"
    finding_ref: str = ""
    anchor: str = ""
    group_key: str = ""
    sla_breached: bool = False
    cvss_vector: str = ""
    synopsis: str = ""
    threat_pills: list[tuple[str, str]] = field(default_factory=list)
    ref_links: list[tuple[str, bool]] = field(default_factory=list)
    sla_breached: bool = False

    @property
    def severity_label(self) -> str:
        return sev_label(self.severity, self.lang)


def id_line(g: FindingGroup, lang: str = "en") -> str:
    f = g.latest
    cves = sorted(set(f.cves))
    parts = []
    adv = advisory_name(f)
    if adv != f.plugin_name:
        parts.append(adv)
    if cves:
        c = ", ".join(cves[:3])
        parts.append(c + (f" +{len(cves) - 3}" if len(cves) > 3 else ""))
    parts.append(f"Nessus plugin {f.plugin_id}")
    return " · ".join(parts)


def _multi_id_line(g: FindingGroup, lang: str = "en") -> str:
    if lang == "id":
        parts = [f"{nv.fmt_int(len(g.findings))} temuan Nessus",
                 f"{nv.fmt_int(len(g.unique_cves))} CVE unik"]
        if g.kev_count:
            parts.append(f"{nv.fmt_int(g.kev_count)} terdaftar di CISA KEV")
        if g.unique_cves:
            cves = sorted(g.unique_cves)
            sample = ", ".join(cves[:4]) + (f" +{len(cves) - 4}" if len(cves) > 4 else "")
            parts.append(sample)
        return " · ".join(parts)
    parts = [_count(len(g.findings), "Nessus finding", "Nessus findings"),
             _count(len(g.unique_cves), "unique CVE", "unique CVEs")]
    if g.kev_count:
        parts.append(f"{nv.fmt_int(g.kev_count)} listed in CISA KEV")
    if g.unique_cves:
        cves = sorted(g.unique_cves)
        sample = ", ".join(cves[:4]) + (f" +{len(cves) - 4}" if len(cves) > 4 else "")
        parts.append(sample)
    return " · ".join(parts)


def _single_metrics(f: Finding, lang: str = "en") -> list[Metric]:
    if lang == "id":
        kev = (Metric("CISA KEV", f"sejak {date_short(f.kev_date, lang)}", kev_pill=True)
               if f.kev_date else Metric("Tidak", "CISA KEV"))
        return [Metric(fmt_score(f.vpr), "VPR"), Metric(fmt_score(f.best_cvss[0]), f.best_cvss[1]),
                Metric(fmt_epss(f.epss), "EPSS"), Metric(maturity_label(f.exploit_maturity, lang),
                                                          "Exploit Maturity"), kev]
    kev = (Metric("CISA KEV", f"since {date_short(f.kev_date)}", kev_pill=True)
           if f.kev_date else Metric("No", "CISA KEV"))
    return [Metric(fmt_score(f.vpr), "VPR"), Metric(fmt_score(f.best_cvss[0]), f.best_cvss[1]),
            Metric(fmt_epss(f.epss), "EPSS"), Metric(maturity_label(f.exploit_maturity),
                                                      "Exploit maturity"), kev]


def _multi_metrics(g: FindingGroup, lang: str = "en") -> list[Metric]:
    sc = g.severity_counts
    sevs = [s for s in (4, 3, 2, 1) if s in sc or s >= 3]
    if lang == "id":
        return [
            Metric(fmt_score(g.max_vpr), "VPR Tertinggi"),
            Metric(" / ".join(nv.fmt_int(sc.get(s, 0)) for s in sevs),
                   " / ".join(sev_label(s, lang) for s in sevs)),
            Metric(nv.fmt_int(g.kev_count), "CISA KEV"),
            Metric(date_short(g.latest.patch_pub_date, lang), "Advisory Terbaru"),
            Metric("1", "Aksi Diperlukan"),
        ]
    return [
        Metric(fmt_score(g.max_vpr), "Highest VPR"),
        Metric(" / ".join(nv.fmt_int(sc.get(s, 0)) for s in sevs),
               " / ".join(SEV_LABEL[s] for s in sevs)),
        Metric(nv.fmt_int(g.kev_count), "CISA KEV"),
        Metric(date_short(g.latest.patch_pub_date), "Latest advisory"),
        Metric("1", "Action required"),
    ]


def _ports(g: FindingGroup) -> str:
    seen = sorted({(f.port, f.protocol, f.svc_name) for f in g.findings if f.port})
    return ", ".join(f"{p}/{proto}" + (f" ({svc})" if svc and svc != "general" else "")
                     for p, proto, svc in seen)


def _effective_family(family: str, findings: list[Finding]) -> str:
    if family and family != "other":
        return family
    text = " ".join(f"{x.family} {x.plugin_name}".lower() for x in findings)
    if any(k in text for k in ("ubuntu", "debian")):
        return "debian"
    if any(k in text for k in ("oracle linux", "red hat", "centos", "rocky", "alma", "fedora", "elsa-", "rhsa-")):
        return "rhel"
    if any(k in text for k in ("suse", "opensuse", "sles")):
        return "suse"
    return family


def _is_sla_breached(
    findings: list[Finding],
    reference: date,
    sla_days: dict[str, int] | None = None,
) -> bool:
    cfg = {**an.DEFAULT_SLA_DAYS, **(sla_days or {})}
    for f in findings:
        if f.patch_pub_date is None or f.severity < 1:
            continue
        if f.kev_date is not None or (f.vpr is not None and f.vpr >= 9.0):
            target = max(1, cfg["immediate_hours"] // 24)
        elif f.severity >= 4:
            target = cfg["critical"]
        elif f.severity == 3:
            target = cfg["high"]
        elif f.severity == 2:
            target = cfg["medium"]
        else:
            target = cfg["low"]
        if (reference - f.patch_pub_date).days > target:
            return True
    return False


def build_detail_block(
    g: FindingGroup,
    family: str,
    reference: date,
    lang: str = "en",
    finding_ref: str = "",
    anchor: str = "",
    sla_days: dict[str, int] | None = None,
) -> DetailBlock:
    lang = norm_lang(lang)
    ranked_desc = sorted(
        g.findings,
        key=lambda x: (
            x.severity,
            x.kev_date is not None,
            x.vpr if x.vpr is not None else -1.0,
            (x.patch_pub_date or date.min).toordinal(),
        ),
        reverse=True,
    )
    f = ranked_desc[0]
    multi = g.is_package and len(g.findings) > 1
    seen_pairs: set[tuple[str, str]] = set()
    pairs: list[tuple[str, str]] = []
    for item in ranked_desc:
        for pair in parse_should_be(item.plugin_output):
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                pairs.append(pair)
    pkgs = list(dict.fromkeys(pkg_name(cur) for cur, _ in pairs))
    eff_family = _effective_family(family, g.findings)
    command = remediation_command(eff_family, pkgs, any(is_kernel_package(p) for p in pkgs)) \
        if pkgs else None
    patch_dates = [x.patch_pub_date for x in g.findings if x.patch_pub_date]
    exposure = ""
    if patch_dates:
        since = min(patch_dates)
        days = max(0, (reference - since).days)
        if lang == "id":
            exposure = f"Patch tersedia sejak {date_short(since, lang)} ({nv.fmt_int(days)} hari)."
        else:
            exposure = (f"Patch available since {date_short(since)} "
                        f"({_count(days, 'day', 'days')}).")
    refs = [r.strip() for r in f.see_also if r.strip()]
    ref_links = [(r, r.lower().startswith(("https://", "http://"))) for r in refs]
    threat_pills = _pills(g) if multi else [
        p for cond, p in ((f.metasploit, ("msf", "Metasploit")), (f.malware, ("mal", "Malware")))
        if cond
    ]
    desc = _clip(f.synopsis, 360) if multi else _clip(f.description or f.synopsis)
    syn = _clip(f.synopsis, 300) if (not multi and f.description and f.synopsis and f.synopsis != f.description) else ""
    if multi:
        title = (
            f"{g.title} — {nv.fmt_int(len(g.findings))} advisory keamanan"
            if lang == "id"
            else f"{g.title} — {_count(len(g.findings), 'security advisory', 'security advisories')}"
        )
    else:
        title = g.title
    block = DetailBlock(
        title=title,
        severity=g.max_severity,
        multi=multi,
        id_line=_multi_id_line(g, lang) if multi else id_line(g, lang),
        metrics=_multi_metrics(g, lang) if multi else _single_metrics(f, lang),
        description=desc,
        ports="" if g.is_package else _ports(g),
        versions=pairs,
        exposure=exposure,
        solution=" ".join(f.solution.split()),
        command=command,
        references=refs,
        lang=lang,
        finding_ref=finding_ref,
        anchor=anchor,
        group_key=g.key,
        cvss_vector=f.best_cvss_vector or "",
        synopsis=syn,
        threat_pills=threat_pills,
        ref_links=ref_links,
        sla_breached=_is_sla_breached(g.findings, reference, sla_days),
    )
    if multi:
        ranked = sorted(g.findings, key=lambda x: (-(x.vpr if x.vpr is not None else -1),
                                                   x.kev_date is None,
                                                   -(x.patch_pub_date or date.min).toordinal()))
        block.advisories = [(advisory_name(x), x.kev_date is not None)
                            for x in ranked[:ADVISORIES_SHOWN]]
        block.advisories_more = max(0, len(ranked) - ADVISORIES_SHOWN)
    if (not g.is_package or not pairs) and f.plugin_output:
        block.output, block.output_more = truncate_lines(f.plugin_output)
    return block


# ---------------------------------------------------------------- tables / charts

@dataclass
class GroupRow:
    index: int
    title: str
    severity: int
    findings: int
    cves: int
    vpr: str
    cvss: str
    pills: list[tuple[str, str]]
    lang: str = "en"
    finding_ref: str = ""
    anchor: str = ""
    group_key: str = ""
    sla_breached: bool = False

    @property
    def severity_label(self) -> str:
        return sev_label(self.severity, self.lang)


def _pills(g: FindingGroup) -> list[tuple[str, str]]:
    out = []
    for n, cls, label in ((g.kev_count, "kev", "KEV"), (g.metasploit_count, "msf", "Metasploit"),
                          (g.malware_count, "mal", "Malware")):
        if n:
            out.append((cls, label if n == 1 else f"{label} ×{nv.fmt_int(n)}"))
    return out


def _group_row(
    i: int,
    g: FindingGroup,
    lang: str = "en",
    anchor: str = "",
    reference: date | None = None,
    sla_days: dict[str, int] | None = None,
) -> GroupRow:
    cvss = [cv for f in g.findings if (cv := f.best_cvss[0]) is not None]
    ref = f"F-{i:02d}"
    breached = _is_sla_breached(g.findings, reference, sla_days) if reference else False
    return GroupRow(i, g.title, g.max_severity, len(g.findings), len(g.unique_cves),
                    fmt_score(g.max_vpr), fmt_score(max(cvss) if cvss else None), _pills(g),
                    lang=lang, finding_ref=ref, anchor=anchor, group_key=g.key,
                    sla_breached=breached)


@dataclass
class Bar:
    x: float
    y: float
    w: float
    h: float
    color: str
    label: str
    value: int
    emphasis: bool

    @property
    def cx(self) -> float:
        return round(self.x + self.w / 2, 1)


_BASE, _MAXH, _WIDTH = 118, 100, 320


def _bars(items: list[tuple[str, int, str]], bar_w: float) -> list[Bar]:
    if not items:
        return []
    peak = max(v for _, v, _ in items) or 1
    slot = _WIDTH / len(items)
    w = min(bar_w, slot * 0.8)
    out = []
    for i, (label, v, color) in enumerate(items):
        h = round(v / peak * _MAXH, 1) if v else 0
        if v and h < 1:
            h = 1
        out.append(Bar(round(i * slot + (slot - w) / 2, 1), round(_BASE - h, 1), round(w, 1), h,
                       color, label, v, v == peak and v > 0))
    return out


def _age_color(i: int, n: int) -> str:
    palette = ("#94A3B8", "#94A3B8", "#64748B", "#D97706", "#EA580C", "#DC2626", "#991B1B")
    if n == len(palette):
        return palette[i]
    return "#C0262D" if i == n - 1 else "#EA6A1F" if i == n - 2 else "#94A3B8"


def _cvss_color(b: int) -> str:
    return "#C0262D" if b >= 9 else "#EA6A1F" if b >= 7 else "#F2B705" if b >= 4 else "#4A86D9"


@dataclass
class ReportView:
    title: str
    footer: str
    brand: str
    brand_ink: str
    brand_tint: str
    brand_wash: str
    client_logo: str | None
    consultant_logo: str | None
    cover_image: str | None
    server_name: str
    fqdn: str
    os: str
    scan_text: str
    scan_duration: str
    credentialed: str
    credentialed_bool: bool
    report_date: str
    severity_totals: list[tuple[int, str, int]]
    captions: dict[str, str]
    ladder: list[dict]
    age_bars: list[Bar]
    cvss_bars: list[Bar]
    priorities: list[dict]
    packages: list[dict]
    services: list[tuple[int, str, str]]
    services_more: int
    all_services: list[tuple[int, str, str]]
    maturity: list[tuple[str, int, str]]
    overview: list[GroupRow]
    overview_rest: dict[str, int]
    details: list[DetailBlock]
    appendix_a: list[GroupRow]
    appendix_b: list[dict]
    lang: str = "en"
    host_label: str = ""
    cover_ip_cls: str = ""
    brand_deep: str = "#0A1018"
    brand_on: str = "#FFFFFF"
    scope_label: str = ""
    assessment_badge: str = "INITIAL ASSESSMENT"
    assessment_type_label: str = "Initial Assessment"
    risk_grade: str = "LOW"
    risk_label: str = "Low Risk"
    risk_score: int = 0
    executive_narrative: str = ""
    sla_tiers: list[dict] = field(default_factory=list)
    quick_win: dict | None = None
    quick_win_cmd: str | None = None
    scored: dict[str, int] = field(default_factory=dict)
    info_count: int = 0
    maturity_unspec: int = 0
    is_fallback_priorities: bool = False


def _scan_text(ctx: ReportContext, lang: str = "en") -> tuple[str, str]:
    s, e = ctx.host.scan_start, ctx.host.scan_end
    if s is None:
        return DASH, DASH
    t = f"{date_short(s.date(), lang)}, {s:%H:%M}"
    dur = DASH
    if e is not None:
        t += f"–{e:%H:%M}" if e.date() == s.date() else f" – {date_short(e.date(), lang)}, {e:%H:%M}"
        mins = max(0, int((e - s).total_seconds() // 60))
        if mins >= 60:
            dur = f"{mins // 60}h {mins % 60}m" if lang == "en" else f"{mins // 60}j {mins % 60}m"
        else:
            dur = f"{mins}m"
    return t, dur


def build_view(ctx: ReportContext) -> ReportView:
    lang = norm_lang(ctx.language)
    s = ctx.summary
    host = ctx.host
    brand = safe_color(ctx.brand_color)
    b_ink = brand_ink(brand)
    reference = host.scan_start.date() if host.scan_start else ctx.report_date
    retest = ctx.retest is not None
    total = s.indicators["total"] or 1

    ind = s.indicators
    ladder = [
        dict(label=tr(lang, "ind_total"), sub=tr(lang, "ind_total_sub"), value=ind["total"],
             color="#CBD3D6"),
        dict(label=tr(lang, "ind_exp"), sub=tr(lang, "ind_exp_sub"), value=ind["exploit"],
             color="#F2B705"),
        dict(label=tr(lang, "ind_epss"), sub=tr(lang, "ind_epss_sub"),
             value=ind["epss_gt_10"], color="#EA6A1F"),
        dict(label=tr(lang, "ind_kev"), sub=tr(lang, "ind_kev_sub"), value=ind["kev"],
             color="#C0262D", alert=True),
        dict(label=tr(lang, "ind_mal"), sub=tr(lang, "ind_mal_sub"), value=ind["malware"],
             color="#8F1B21"),
        dict(label=tr(lang, "ind_msf"), sub=tr(lang, "ind_msf_sub"),
             value=ind["metasploit"], color="#5E1216"),
    ]
    for r in ladder:
        raw_pct = round(r["value"] * 100 / total, 1)
        r["pct"] = max(1.5, raw_pct) if r["value"] > 0 else 0
        r.setdefault("alert", False)

    ages = s.age_buckets
    age_bars = _bars(
        [(_AGE_ID.get(lbl, lbl) if lang == "id" else lbl, n, _age_color(i, len(ages)))
         for i, (lbl, n) in enumerate(ages)],
        36,
    )
    cvss_bars = []
    if s.cvss_bins:
        lo = min(s.cvss_bins)
        cvss_bars = _bars([(str(b), s.cvss_bins.get(b, 0), _cvss_color(b))
                           for b in range(lo, 11)], 28)

    is_fallback = False
    prio_src = s.top_priorities
    if not prio_src and host.findings:
        is_fallback = True
        prio_src = sorted(
            host.findings,
            key=lambda f: (-(cv if (cv := f.best_cvss[0]) is not None else -1.0), -f.severity, f.plugin_id),
        )[:6]
    priorities = []
    for f in prio_src:
        pkg = package_key(f.plugin_name)
        name = f"{pkg} — {advisory_name(f)}" if pkg else f.plugin_name
        priorities.append(dict(name=name, vpr=fmt_score(f.vpr), epss=fmt_epss(f.epss),
                               cvss=fmt_score(f.best_cvss[0]), kev=f.kev_date is not None,
                               sev=f.severity, sev_label=sev_label(f.severity, lang)))

    peak = max((len(g.findings) for g in s.top_packages), default=1)
    packages = [dict(title=g.title, findings=len(g.findings), cves=len(g.unique_cves),
                     pct=round(len(g.findings) * 100 / peak, 1)) for g in s.top_packages]

    ports: dict[tuple[int, str], list[str]] = {}
    for port, proto, svc in s.services:
        ports.setdefault((port, proto), [])
        if svc and svc not in ports[(port, proto)]:
            ports[(port, proto)].append(svc)
    chips = [(p, proto, "/".join(names)) for (p, proto), names in sorted(ports.items())]

    mat_colors = {"Unproven": "#DDE3E5", "PoC": "#F2B705", "Functional": "#EA6A1F",
                  "High": "#C0262D"}
    maturity = [(maturity_name(k, lang), v, mat_colors[k]) for k, v in s.maturity.items()]

    major = [g for g in s.groups if g.max_severity >= 3]
    minor = [g for g in s.groups if g.max_severity < 3]

    appendix_b = []
    for g in s.groups:
        entries = sorted(g.findings, key=lambda f: (
            -f.severity, -(f.vpr if f.vpr is not None else -1), f.plugin_id))
        appendix_b.append(dict(
            title=g.title, count=len(g.findings),
            entries=[dict(name=advisory_name(f), plugin=f.plugin_id,
                          severity=sev_label(f.severity, lang),
                          cves=", ".join(sorted(set(f.cves))[:3]),
                          port="" if g.is_package or not f.port else f"{f.port}/{f.protocol}",
                          kev=f.kev_date is not None) for f in entries]))

    base_title = ctx.report_title or tr(lang, "default_title")
    title = base_title + (tr(lang, "retest_suffix") if retest else "")
    footer = ctx.footer_text or tr(lang, "footer_default", classification=ctx.classification)
    scan_text, scan_dur = _scan_text(ctx, lang)
    risk_grade, risk_score = an.compute_risk_posture(s)
    sla_tiers = an.compute_sla_tiers(s, ctx.sla_days)
    qwin = an.quick_win_packages(s)
    qwin_cmd = None
    if qwin:
        top_pkgs = []
        top_qwin = [
            g for g in s.top_packages
            if any(f.severity >= 3 for f in g.findings)
        ][: qwin["n"]]
        for g in top_qwin:
            pairs = []
            for item in g.findings:
                pairs.extend(parse_should_be(item.plugin_output))
            top_pkgs.extend(pkg_name(cur) for cur, _ in pairs)
        top_pkgs = list(dict.fromkeys(top_pkgs))[:8]
        if top_pkgs:
            eff_qwin_family = _effective_family(
                ctx.os_family, [f for g in top_qwin for f in g.findings]
            )
            qwin_cmd = remediation_command(
                eff_qwin_family, top_pkgs, any(is_kernel_package(p) for p in top_pkgs),
            )
    sc_counts = an.scored_counts(host)
    c_logo = safe_image(ctx.consultant_logo)
    host_name = host_display_name(ctx.server_name, host)

    return ReportView(
        title=title,
        footer=footer,
        brand=brand,
        brand_ink=b_ink,
        brand_tint=tint(brand, 0.12),
        brand_wash=tint(brand, 0.05),
        brand_deep=brand_deep(brand),
        brand_on=brand_on(brand),
        scope_label=tr(lang, "doc_scope"),
        client_logo=safe_image(ctx.client_logo),
        consultant_logo=c_logo,
        cover_image=safe_image(ctx.cover_image),
        server_name=host_name or DASH,
        fqdn=host.fqdn if host.fqdn and host.fqdn != host_name else DASH,
        host_label=f"{host.ip} · {host_name}" if host_name and host_name != host.ip else host.ip,
        os=host.os or DASH,
        scan_text=scan_text,
        scan_duration=scan_dur,
        credentialed=tr(lang, "credentialed" if host.credentialed else "uncredentialed"),
        credentialed_bool=host.credentialed,
        report_date=date_long(ctx.report_date, lang),
        severity_totals=[(sev, sev_label(sev, lang), s.severity_counts.get(sev, 0))
                         for sev in (4, 3, 2, 1)],
        captions=dict(
            indicators=nv.indicators_text(s, lang),
            age=nv.age_text(s, lang),
            cvss=nv.cvss_text(s, lang),
            priorities=nv.priorities_text(s, lang, has_fallback=is_fallback),
            packages=nv.packages_text(s, lang, os_family=ctx.os_family),
            services=nv.services_text(s, lang),
            maturity=nv.maturity_text(s, lang),
        ),
        ladder=ladder,
        age_bars=age_bars,
        cvss_bars=cvss_bars,
        priorities=priorities,
        packages=packages,
        services=chips[:SERVICES_SHOWN],
        services_more=max(0, len(chips) - SERVICES_SHOWN),
        all_services=chips,
        maturity=maturity,
        overview=[
            _group_row(i, g, lang=lang, anchor=f"f-{i:02d}", reference=reference, sla_days=ctx.sla_days)
            for i, g in enumerate(major, 1)
        ],
        overview_rest=dict(medium=sum(1 for g in minor if g.max_severity == 2),
                           low=sum(1 for g in minor if g.max_severity == 1)),
        # Retest reports render the retest view's own detail blocks (r.details) instead.
        details=[] if retest else [
            build_detail_block(g, ctx.os_family, reference, lang=lang,
                               finding_ref=f"F-{i:02d}", anchor=f"f-{i:02d}",
                               sla_days=ctx.sla_days)
            for i, g in enumerate(major, 1)
        ],
        appendix_a=[_group_row(i, g, lang=lang, reference=reference, sla_days=ctx.sla_days) for i, g in enumerate(minor, 1)],
        appendix_b=appendix_b,
        lang=lang,
        cover_ip_cls=cover_ip_class(host.ip),
        assessment_badge=tr(lang, "badge_retest" if retest else "badge_initial"),
        assessment_type_label=tr(lang, "badge_retest" if retest else "badge_initial").title(),
        risk_grade=risk_grade,
        risk_label=risk_label(risk_grade, lang),
        risk_score=risk_score,
        executive_narrative=nv.executive_posture_narrative(
            s, host.credentialed, risk_label(risk_grade, lang), lang,
        ),
        sla_tiers=sla_tiers,
        quick_win=qwin,
        quick_win_cmd=qwin_cmd,
        scored=sc_counts,
        info_count=host.raw_counts.get(0, len(host.services)),
        maturity_unspec=sc_counts["maturity_unspecified"],
        is_fallback_priorities=is_fallback,
    )
