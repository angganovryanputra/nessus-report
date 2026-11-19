"""View models for the report templates.

All data shaping (formatting, chart geometry, detail blocks) happens here so the
Jinja templates stay declarative.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

from .. import narratives as nv
from ..grouping import FindingGroup, package_key
from ..models import Finding
from ..remediation import remediation_command
from ..versions import parse_should_be, rpm_name
from .context import DEFAULT_BRAND, ReportContext

SEV_LABEL = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}
DASH = "—"
OUTPUT_MAX_LINES = 60
OUTPUT_MAX_LINE_CHARS = 400
ADVISORIES_SHOWN = 5
DESCRIPTION_MAX = 900
SERVICES_SHOWN = 18

_HEX = re.compile(r"^#[0-9A-Fa-f]{6}$")
_DATA_URI = re.compile(r"^data:image/(?:png|jpeg);base64,[A-Za-z0-9+/=\s]+$")
_ADVISORY = re.compile(r"\(([^()]+)\)\s*$")
_MATURITY = {"unproven": "Unproven", "proof-of-concept": "PoC", "poc": "PoC",
             "functional": "Functional", "high": "High"}


# ---------------------------------------------------------------- formatting

def fmt_score(x: float | None) -> str:
    return DASH if x is None else f"{x:.1f}"


def fmt_epss(x: float | None) -> str:
    return DASH if x is None else f"{x * 100:.1f}%"


def date_long(d: date | None) -> str:
    return DASH if d is None else f"{d.day} {d:%B %Y}"


def date_short(d: date | None) -> str:
    return DASH if d is None else f"{d.day} {d:%b %Y}"


def maturity_label(m: str | None) -> str:
    return _MATURITY.get((m or "").strip().lower(), DASH)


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

    @property
    def severity_label(self) -> str:
        return SEV_LABEL[self.severity]


def id_line(g: FindingGroup) -> str:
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


def _multi_id_line(g: FindingGroup) -> str:
    parts = [_count(len(g.findings), "Nessus finding", "Nessus findings"),
             _count(len(g.unique_cves), "unique CVE", "unique CVEs")]
    if g.kev_count:
        parts.append(f"{nv.fmt_int(g.kev_count)} listed in CISA KEV")
    return " · ".join(parts)


def _single_metrics(f: Finding) -> list[Metric]:
    kev = (Metric("CISA KEV", f"since {date_short(f.kev_date)}", kev_pill=True)
           if f.kev_date else Metric("No", "CISA KEV"))
    return [Metric(fmt_score(f.vpr), "VPR"), Metric(fmt_score(f.cvss3_base), "CVSS v3"),
            Metric(fmt_epss(f.epss), "EPSS"), Metric(maturity_label(f.exploit_maturity),
                                                      "Exploit maturity"), kev]


def _multi_metrics(g: FindingGroup) -> list[Metric]:
    sc = g.severity_counts
    sevs = [s for s in (4, 3, 2, 1) if s in sc or s >= 3]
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


def build_detail_block(g: FindingGroup, family: str, reference: date) -> DetailBlock:
    f = g.latest
    multi = g.is_package and len(g.findings) > 1
    pairs = parse_should_be(f.plugin_output)
    pkgs = list(dict.fromkeys(rpm_name(cur) for cur, _ in pairs))
    command = remediation_command(family, pkgs, any(p.startswith("kernel") for p in pkgs)) \
        if pkgs else None
    patch_dates = [x.patch_pub_date for x in g.findings if x.patch_pub_date]
    exposure = ""
    if patch_dates:
        since = min(patch_dates)
        exposure = (f"Patch available since {date_short(since)} "
                    f"({_count(max(0, (reference - since).days), 'day', 'days')}).")
    block = DetailBlock(
        title=f"{g.title} — {_count(len(g.findings), 'security advisory', 'security advisories')}"
        if multi else g.title,
        severity=g.max_severity,
        multi=multi,
        id_line=_multi_id_line(g) if multi else id_line(g),
        metrics=_multi_metrics(g) if multi else _single_metrics(f),
        description="" if multi else _clip(f.description or f.synopsis),
        ports="" if g.is_package else _ports(g),
        versions=pairs,
        exposure=exposure,
        solution=" ".join(f.solution.split()),
        command=command,
        references=[r for r in f.see_also if r.strip()],
    )
    if multi:
        ranked = sorted(g.findings, key=lambda x: (-(x.vpr if x.vpr is not None else -1),
                                                   x.kev_date is None,
                                                   -(x.patch_pub_date or date.min).toordinal()))
        block.advisories = [(advisory_name(x), x.kev_date is not None)
                            for x in ranked[:ADVISORIES_SHOWN]]
        block.advisories_more = max(0, len(ranked) - ADVISORIES_SHOWN)
    if not g.is_package and f.plugin_output:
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

    @property
    def severity_label(self) -> str:
        return SEV_LABEL[self.severity]


def _pills(g: FindingGroup) -> list[tuple[str, str]]:
    out = []
    for n, cls, label in ((g.kev_count, "kev", "KEV"), (g.metasploit_count, "msf", "Metasploit"),
                          (g.malware_count, "mal", "Malware")):
        if n:
            out.append((cls, label if n == 1 else f"{label} ×{nv.fmt_int(n)}"))
    return out


def _group_row(i: int, g: FindingGroup) -> GroupRow:
    cvss = [f.cvss3_base for f in g.findings if f.cvss3_base is not None]
    return GroupRow(i, g.title, g.max_severity, len(g.findings), len(g.unique_cves),
                    fmt_score(g.max_vpr), fmt_score(max(cvss) if cvss else None), _pills(g))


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
    return "#C0262D" if i == n - 1 else "#EA6A1F" if i == n - 2 else "#A3ADB5"


def _cvss_color(b: int) -> str:
    return "#C0262D" if b >= 9 else "#EA6A1F" if b >= 7 else "#F2B705" if b >= 4 else "#4A86D9"


@dataclass
class ReportView:
    title: str
    footer: str
    brand: str
    brand_tint: str
    brand_wash: str
    client_logo: str | None
    consultant_logo: str | None
    cover_image: str | None
    server_name: str
    fqdn: str
    os: str
    scan_text: str
    credentialed: str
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
    maturity: list[tuple[str, int, str]]
    overview: list[GroupRow]
    overview_rest: dict[str, int]
    details: list[DetailBlock]
    appendix_a: list[GroupRow]
    appendix_b: list[dict]


def _scan_text(ctx: ReportContext) -> str:
    s, e = ctx.host.scan_start, ctx.host.scan_end
    if s is None:
        return DASH
    t = f"{date_short(s.date())}, {s:%H:%M}"
    if e is not None:
        t += f"–{e:%H:%M}" if e.date() == s.date() else f" – {date_short(e.date())}, {e:%H:%M}"
    return t


def build_view(ctx: ReportContext) -> ReportView:
    s = ctx.summary
    host = ctx.host
    brand = safe_color(ctx.brand_color)
    reference = host.scan_start.date() if host.scan_start else ctx.report_date
    retest = ctx.retest is not None
    total = s.indicators["total"] or 1

    ind = s.indicators
    ladder = [
        dict(label="Total findings", sub="Low to Critical severity", value=ind["total"],
             color="#CBD3D6"),
        dict(label="Public exploit available", sub="Source: Tenable", value=ind["exploit"],
             color="#F2B705"),
        dict(label="Exploit probability > 10%", sub="EPSS, next 30 days",
             value=ind["epss_gt_10"], color="#EA6A1F"),
        dict(label="Actively exploited", sub="Listed in CISA KEV", value=ind["kev"],
             color="#C0262D", alert=True),
        dict(label="Exploited by malware", sub="Source: Tenable", value=ind["malware"],
             color="#8F1B21"),
        dict(label="Metasploit module available", sub="Public exploitation framework",
             value=ind["metasploit"], color="#5E1216"),
    ]
    for r in ladder:
        r["pct"] = round(r["value"] * 100 / total, 1)
        r.setdefault("alert", False)

    ages = s.age_buckets
    age_bars = _bars([(lbl, n, _age_color(i, len(ages))) for i, (lbl, n) in enumerate(ages)], 36)
    cvss_bars = []
    if s.cvss_bins:
        lo = min(s.cvss_bins)
        cvss_bars = _bars([(str(b), s.cvss_bins.get(b, 0), _cvss_color(b))
                           for b in range(lo, 11)], 28)

    priorities = []
    for f in s.top_priorities:
        pkg = package_key(f.plugin_name)
        name = f"{pkg} — {advisory_name(f)}" if pkg else f.plugin_name
        priorities.append(dict(name=name, vpr=fmt_score(f.vpr), epss=fmt_epss(f.epss),
                               cvss=fmt_score(f.cvss3_base), kev=f.kev_date is not None))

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
    maturity = [(k, v, mat_colors[k]) for k, v in s.maturity.items()]

    major = [g for g in s.groups if g.max_severity >= 3]
    minor = [g for g in s.groups if g.max_severity < 3]

    appendix_b = []
    for g in s.groups:
        entries = sorted(g.findings, key=lambda f: (
            -f.severity, -(f.vpr if f.vpr is not None else -1), f.plugin_id))
        appendix_b.append(dict(
            title=g.title, count=len(g.findings),
            entries=[dict(name=advisory_name(f), plugin=f.plugin_id,
                          severity=SEV_LABEL.get(f.severity, ""),
                          port="" if g.is_package or not f.port else f"{f.port}/{f.protocol}",
                          kev=f.kev_date is not None) for f in entries]))

    title = (ctx.report_title or "Vulnerability Assessment Report") + (" (Retest)" if retest else "")
    return ReportView(
        title=title,
        footer=ctx.footer_text or f"{ctx.classification} — intended recipient only",
        brand=brand,
        brand_tint=tint(brand, 0.12),
        brand_wash=tint(brand, 0.05),
        client_logo=safe_image(ctx.client_logo),
        consultant_logo=safe_image(ctx.consultant_logo),
        cover_image=safe_image(ctx.cover_image),
        server_name=ctx.server_name or DASH,
        fqdn=host.fqdn or DASH,
        os=host.os or DASH,
        scan_text=_scan_text(ctx),
        credentialed="Credentialed scan" if host.credentialed else "Uncredentialed scan",
        report_date=date_long(ctx.report_date),
        severity_totals=[(sev, SEV_LABEL[sev], s.severity_counts.get(sev, 0))
                         for sev in (4, 3, 2, 1)],
        captions=dict(
            indicators=nv.indicators_text(s), age=nv.age_text(s), cvss=nv.cvss_text(s),
            priorities=nv.priorities_text(s), packages=nv.packages_text(s),
            services=nv.services_text(s), maturity=nv.maturity_text(s),
        ),
        ladder=ladder,
        age_bars=age_bars,
        cvss_bars=cvss_bars,
        priorities=priorities,
        packages=packages,
        services=chips[:SERVICES_SHOWN],
        services_more=max(0, len(chips) - SERVICES_SHOWN),
        maturity=maturity,
        overview=[_group_row(i, g) for i, g in enumerate(major, 1)],
        overview_rest=dict(medium=sum(1 for g in minor if g.max_severity == 2),
                           low=sum(1 for g in minor if g.max_severity == 1)),
        # Retest reports render the retest view's own detail blocks (r.details) instead.
        details=[] if retest else [build_detail_block(g, ctx.os_family, reference)
                                   for g in major],
        appendix_a=[_group_row(i, g) for i, g in enumerate(minor, 1)],
        appendix_b=appendix_b,
    )
