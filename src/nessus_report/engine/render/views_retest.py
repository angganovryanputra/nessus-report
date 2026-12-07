"""View models for the retest pages (comparison, status table, retest finding details)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .. import narratives as nv
from ..grouping import FindingGroup, group_findings
from ..retest import SEVERITIES, GroupStatus, RetestResult
from .context import ReportContext
from .i18n import norm_lang, sev_label, tr
from .views import DetailBlock, build_detail_block, date_long

NEW_LABEL = {
    "published_after": "New – published after initial scan",
    "not_detected": "New – not previously detected",
}
NEW_LABEL_ID = {
    "published_after": "Baru – dipublikasikan setelah scan awal",
    "not_detected": "Baru – tidak terdeteksi sebelumnya",
}
STATUS_CLS = {"fixed": "st-fixed", "partial": "st-partial", "open": "st-open"}
# Stacked-bar segments: key, legend label (en, id), colour, text colour.
SEGMENTS = [
    ("fixed", ("Fixed", "Selesai"), "#1D7A3E", "#FFFFFF"),
    ("partial", ("Partially Fixed", "Sebagian"), "#F2B705", "#3A2D00"),
    ("open", ("Still Open", "Masih Terbuka"), "#C0262D", "#FFFFFF"),
    ("new", ("New", "Baru"), "#4A86D9", "#FFFFFF"),
]


def status_label(s: GroupStatus, lang: str = "en") -> str:
    if lang == "id":
        if s.status == "fixed":
            return "Selesai"
        if s.status == "partial":
            return f"Sebagian ({s.fixed}/{s.total})"
        return "Masih Terbuka"
    if s.status == "fixed":
        return "Fixed"
    if s.status == "partial":
        return f"Partially Fixed ({s.fixed}/{s.total})"
    return "Still Open"


def _signed(n: int) -> str:
    return "0" if n == 0 else f"+{nv.fmt_int(n)}" if n > 0 else f"−{nv.fmt_int(-n)}"


def _plural(n: int, one: str, many: str) -> str:
    return f"{nv.fmt_int(n)} {one if n == 1 else many}"


@dataclass
class StatusRow:
    index: int
    title: str
    severity: int
    findings: int
    remaining: int
    label: str
    cls: str
    lang: str = "en"

    @property
    def severity_label(self) -> str:
        return sev_label(self.severity, self.lang)


@dataclass
class NewSection:
    label: str
    caption: str
    rows: list[StatusRow]


@dataclass
class RetestView:
    initial_date: str
    remediated: str
    summary_text: str
    new_text: str
    compare_rows: list[dict]
    bars: list[dict]
    legend: list[tuple[str, str]]
    status_rows: list[StatusRow]
    new_sections: list[NewSection]
    details: list[DetailBlock]
    verdict_label: str = "ACTION REQUIRED"
    verdict_cls: str = "verdict-action"
    show_donut: bool = True
    remediated_pct_int: int = 0
    donut_dash: str = "0 251.3"
    grouped_bars: list[dict] = field(default_factory=list)
    parity_warning: str = ""


def _new_groups(r: RetestResult) -> dict[str, list[FindingGroup]]:
    return {reason: group_findings([n.finding for n in r.new if n.reason == reason])
            for reason in NEW_LABEL}


def _texts(r: RetestResult, initial_date: str, lang: str = "en") -> tuple[str, str, str]:
    total = r.initial_total
    if total:
        fixed = sum(s.fixed for s in r.statuses)
        pct = int(r.remediated_pct + 0.5)
        if fixed < total:
            pct = min(pct, 99)
        if fixed:
            pct = max(pct, 1)
        by = {k: sum(1 for s in r.statuses if s.status == k) for k in STATUS_CLS}
        if lang == "id":
            remediated = f"{pct}% temuan awal telah berhasil diremediasi."
            summary = (
                f"{nv.fmt_int(fixed)} dari {nv.fmt_int(total)} temuan pada asesmen awal "
                f"({initial_date}) tidak lagi terdeteksi. Dari {nv.fmt_int(len(r.statuses))} "
                f"kelompok temuan, {nv.fmt_int(by['fixed'])} Selesai, "
                f"{nv.fmt_int(by['partial'])} Sebagian, dan {nv.fmt_int(by['open'])} Masih Terbuka."
            )
        else:
            remediated = f"{pct}% of initial findings have been remediated."
            summary = (
                f"{nv.fmt_int(fixed)} of {_plural(total, 'finding', 'findings')} from the "
                f"initial assessment ({initial_date}) {'is' if fixed == 1 else 'are'} no longer "
                f"detected. Of {_plural(len(r.statuses), 'finding group', 'finding groups')}, "
                f"{nv.fmt_int(by['fixed'])} {'is' if by['fixed'] == 1 else 'are'} Fixed, "
                f"{nv.fmt_int(by['partial'])} Partially Fixed and "
                f"{nv.fmt_int(by['open'])} Still Open."
            )
    else:
        if lang == "id":
            remediated = "Tidak ada temuan pada asesmen awal; tidak ada yang dibandingkan."
        else:
            remediated = ("No findings were recorded in the initial assessment; there is nothing "
                          "to compare.")
        summary = ""
    after = sum(1 for n in r.new if n.reason == "published_after")
    older = len(r.new) - after
    if not r.new:
        new = (
            "Tidak ditemukan temuan baru pada pemindaian retest."
            if lang == "id"
            else "No new findings were detected in the retest."
        )
    elif lang == "id":
        new = (
            f"Retest mendeteksi {nv.fmt_int(len(r.new))} temuan baru. "
            f"{nv.fmt_int(after)} terkait advisory yang rilis setelah scan awal; "
            f"{nv.fmt_int(older)} belum terdeteksi pada scan awal."
        )
    else:
        relates = "relates to an advisory" if after == 1 else "relate to advisories"
        new = (
            f"The retest detected {_plural(len(r.new), 'new finding', 'new findings')}. "
            f"{nv.fmt_int(after)} {relates} published after the initial scan and could not have been addressed at that "
            f"time; {nv.fmt_int(older)} {'was' if older == 1 else 'were'} not detected in the "
            "initial scan."
        )
    return remediated, summary, new


def _bars(r: RetestResult, new_groups: dict[str, list[FindingGroup]], lang: str = "en") -> list[dict]:
    li = 1 if lang == "id" else 0
    counts = {sev: {k: 0 for k, *_ in SEGMENTS} for sev in SEVERITIES}
    for s in r.statuses:
        sev = s.group.max_severity
        if sev in counts:
            counts[sev][s.status] += 1
    for groups in new_groups.values():
        for g in groups:
            if g.max_severity in counts:
                counts[g.max_severity]["new"] += 1
    peak = max((sum(c.values()) for c in counts.values()), default=0) or 1
    rows = []
    for sev in SEVERITIES:
        c = counts[sev]
        total = sum(c.values())
        segs = []
        for k, lbls, col, ink in SEGMENTS:
            if c[k]:
                share = (c[k] / total) if total else 0
                segs.append(dict(
                    key=k, label=lbls[li], n=c[k], color=col, ink=ink,
                    show_label=share >= 0.08,
                ))
        rows.append(dict(
            label=sev_label(sev, lang), sev=sev, total=total,
            width=round(total * 100 / peak, 1),
            segments=segs,
        ))
    return rows


def _compare_rows(r: RetestResult, lang: str = "en") -> list[dict]:
    rows = [dict(label=sev_label(s, lang), sev=s, initial=r.initial_counts.get(s, 0),
                 retest=r.retest_counts.get(s, 0), is_kev=False) for s in SEVERITIES]
    rows.append(dict(label="Total", sev=None, initial=sum(x["initial"] for x in rows),
                     retest=sum(x["retest"] for x in rows), is_kev=False))
    kev_lbl = "Terdaftar di CISA KEV" if lang == "id" else "Listed in CISA KEV"
    rows.append(dict(label=kev_lbl, sev=None, initial=r.initial_kev,
                     retest=r.retest_kev, is_kev=True))
    for x in rows:
        delta = x["retest"] - x["initial"]
        x["change"] = _signed(delta)
        x["delta_cls"] = "delta-good" if delta < 0 else "delta-bad" if delta > 0 else ""
    return rows


def _grouped_bars(r: RetestResult, lang: str = "en") -> list[dict]:
    peak = max(
        [r.initial_counts.get(s, 0) for s in SEVERITIES]
        + [r.retest_counts.get(s, 0) for s in SEVERITIES],
        default=0,
    ) or 1
    slot = 320 / len(SEVERITIES)
    bar_w = 18
    out = []
    for i, s in enumerate(SEVERITIES):
        ini = r.initial_counts.get(s, 0)
        ret = r.retest_counts.get(s, 0)
        hi = round(ini / peak * 82, 1) if ini else 0
        hr = round(ret / peak * 82, 1) if ret else 0
        if ini and hi < 2:
            hi = 2
        if ret and hr < 2:
            hr = 2
        cx = round(i * slot + slot / 2, 1)
        out.append(dict(
            label=sev_label(s, lang),
            ini=ini, ret=ret,
            x1=round(cx - bar_w - 2, 1), y1=round(96 - hi, 1), h1=hi,
            x2=round(cx + 2, 1), y2=round(96 - hr, 1), h2=hr,
            w=bar_w, cx=cx,
        ))
    return out


def build_retest_view(ctx: ReportContext) -> RetestView:
    r = ctx.retest
    assert r is not None
    lang = norm_lang(ctx.language)
    host = ctx.host
    reference = host.scan_start.date() if host.scan_start else ctx.report_date
    initial_date = date_long(r.initial_scan_date, lang)
    new_groups = _new_groups(r)
    remediated, summary, new = _texts(r, initial_date, lang)
    new_labels = NEW_LABEL_ID if lang == "id" else NEW_LABEL

    status_rows = [
        StatusRow(i, s.group.title, s.group.max_severity, s.total,
                  len(s.remaining), status_label(s, lang), STATUS_CLS[s.status], lang=lang)
        for i, s in enumerate(r.statuses, 1)
    ]
    if lang == "id":
        captions = {
            "published_after": f"Advisory yang dipublikasikan setelah asesmen awal ({initial_date}). Belum tersedia untuk diperbaiki saat asesmen awal.",
            "not_detected": "Temuan yang tanggal rilisnya mendahului scan awal namun baru terdeteksi pada retest (mis. perubahan konfigurasi/cakupan scan).",
        }
    else:
        captions = {
            "published_after": "Advisories published after the initial scan"
                               f" ({initial_date}). These could not have been addressed at the time "
                               "of the initial assessment.",
            "not_detected": "Findings whose advisories predate the initial scan but which were not "
                            "detected in it, for example because of a configuration or scan-coverage "
                            "change.",
        }
    new_sections = [
        NewSection(
            new_labels[reason],
            captions[reason],
            [StatusRow(i, g.title, g.max_severity, len(g.findings), len(g.findings),
                       new_labels[reason], "st-new", lang=lang) for i, g in enumerate(groups, 1)],
        )
        for reason, groups in new_groups.items()
    ]

    details: list[DetailBlock] = []
    idx = 0
    for s in r.statuses:
        if s.status == "fixed":
            continue
        g = FindingGroup(s.group.key, s.group.title, s.group.is_package, list(s.remaining))
        if g.max_severity >= 3:
            idx += 1
            b = build_detail_block(g, ctx.os_family, reference, lang=lang,
                                   finding_ref=f"R-{idx:02d}", anchor=f"r-{idx:02d}",
                                   sla_days=ctx.sla_days)
            b.status_label, b.status_cls = status_label(s, lang), STATUS_CLS[s.status]
            details.append(b)
    for reason, groups in new_groups.items():
        for g in groups:
            if g.max_severity >= 3:
                idx += 1
                b = build_detail_block(g, ctx.os_family, reference, lang=lang,
                                       finding_ref=f"R-{idx:02d}", anchor=f"r-{idx:02d}",
                                       sla_days=ctx.sla_days)
                b.status_label, b.status_cls = new_labels[reason], "st-new"
                details.append(b)

    pct_int = int(r.remediated_pct + 0.5)
    if r.initial_total and sum(s.fixed for s in r.statuses) < r.initial_total:
        pct_int = min(pct_int, 99)
    if r.initial_total and sum(s.fixed for s in r.statuses) > 0:
        pct_int = max(pct_int, 1)
    circ = 251.33  # 2 * pi * 40
    filled = round(circ * pct_int / 100.0, 1)

    if r.initial_credentialed is True and r.retest_credentialed is False:
        verdict_label, verdict_cls = tr(lang, "verdict_unverified"), "verdict-action"
    elif (not r.statuses or all(s.status == "fixed" for s in r.statuses)) and not r.new and r.retest_kev == 0:
        verdict_label, verdict_cls = tr(lang, "verdict_verified"), "verdict-ok"
    elif r.remediated_pct >= 50.0 and r.retest_kev == 0:
        verdict_label, verdict_cls = tr(lang, "verdict_partial"), "verdict-partial"
    else:
        verdict_label, verdict_cls = tr(lang, "verdict_action"), "verdict-action"

    parity_warn = ""
    if (
        r.initial_credentialed is not None
        and r.retest_credentialed is not None
        and r.initial_credentialed != r.retest_credentialed
    ):
        parity_warn = tr(
            lang,
            "retest_parity_warn",
            init_auth=tr(lang, "credentialed" if r.initial_credentialed else "uncredentialed"),
            ret_auth=tr(lang, "credentialed" if r.retest_credentialed else "uncredentialed"),
        )

    li = 1 if lang == "id" else 0
    return RetestView(
        initial_date=initial_date,
        remediated=remediated,
        summary_text=summary,
        new_text=new,
        compare_rows=_compare_rows(r, lang),
        bars=_bars(r, new_groups, lang),
        legend=[(lbls[li], col) for _, lbls, col, _ in SEGMENTS],
        status_rows=status_rows,
        new_sections=new_sections,
        details=details,
        verdict_label=verdict_label,
        verdict_cls=verdict_cls,
        show_donut=r.initial_total > 0,
        remediated_pct_int=pct_int,
        donut_dash=f"{filled} {circ}",
        grouped_bars=_grouped_bars(r, lang),
        parity_warning=parity_warn,
    )
