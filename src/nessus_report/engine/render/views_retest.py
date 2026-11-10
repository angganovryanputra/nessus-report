"""View models for the retest pages (comparison, status table, retest finding details)."""
from __future__ import annotations

from dataclasses import dataclass

from .. import narratives as nv
from ..grouping import FindingGroup, group_findings
from ..retest import SEVERITIES, GroupStatus, RetestResult
from .context import ReportContext
from .views import SEV_LABEL, DetailBlock, build_detail_block, date_long

NEW_LABEL = {"published_after": "New – published after initial scan",
             "not_detected": "New – not previously detected"}
STATUS_CLS = {"fixed": "st-fixed", "partial": "st-partial", "open": "st-open"}
# Stacked-bar segments: key, legend label, colour, text colour.
SEGMENTS = [("fixed", "Fixed", "#1D7A3E", "#FFFFFF"),
            ("partial", "Partially Fixed", "#F2B705", "#3A2D00"),
            ("open", "Still Open", "#C0262D", "#FFFFFF"),
            ("new", "New", "#4A86D9", "#FFFFFF")]


def status_label(s: GroupStatus) -> str:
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

    @property
    def severity_label(self) -> str:
        return SEV_LABEL[self.severity]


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


def _new_groups(r: RetestResult) -> dict[str, list[FindingGroup]]:
    return {reason: group_findings([n.finding for n in r.new if n.reason == reason])
            for reason in NEW_LABEL}


def _texts(r: RetestResult, initial_date: str) -> tuple[str, str, str]:
    total = r.initial_total
    if total:
        fixed = sum(s.fixed for s in r.statuses)
        # Whole-number percentage (narrative rule); never round up to 100% (or down to 0%)
        # while that is not literally true.
        pct = int(r.remediated_pct + 0.5)
        if fixed < total:
            pct = min(pct, 99)
        if fixed:
            pct = max(pct, 1)
        remediated = f"{pct}% of initial findings have been remediated."
        by = {k: sum(1 for s in r.statuses if s.status == k) for k in STATUS_CLS}
        summary = (f"{nv.fmt_int(fixed)} of {_plural(total, 'finding', 'findings')} from the "
                   f"initial assessment ({initial_date}) {'is' if fixed == 1 else 'are'} no longer "
                   f"detected. Of {_plural(len(r.statuses), 'finding group', 'finding groups')}, "
                   f"{nv.fmt_int(by['fixed'])} {'is' if by['fixed'] == 1 else 'are'} Fixed, "
                   f"{nv.fmt_int(by['partial'])} Partially Fixed and "
                   f"{nv.fmt_int(by['open'])} Still Open.")
    else:
        remediated = ("No findings were recorded in the initial assessment; there is nothing "
                      "to compare.")
        summary = ""
    after = sum(1 for n in r.new if n.reason == "published_after")
    older = len(r.new) - after
    if not r.new:
        new = "No new findings were detected in the retest."
    else:
        relates = "relates to an advisory" if after == 1 else "relate to advisories"
        new = (f"The retest detected {_plural(len(r.new), 'new finding', 'new findings')}. "
               f"{nv.fmt_int(after)} {relates} published after the initial scan and could not have been addressed at that "
               f"time; {nv.fmt_int(older)} {'was' if older == 1 else 'were'} not detected in the "
               f"initial scan.")
    return remediated, summary, new


def _bars(r: RetestResult, new_groups: dict[str, list[FindingGroup]]) -> list[dict]:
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
        rows.append(dict(
            label=SEV_LABEL[sev], sev=sev, total=total,
            width=round(total * 100 / peak, 1),
            segments=[dict(key=k, label=lbl, n=c[k], color=col, ink=ink)
                      for k, lbl, col, ink in SEGMENTS if c[k]]))
    return rows


def _compare_rows(r: RetestResult) -> list[dict]:
    rows = [dict(label=SEV_LABEL[s], sev=s, initial=r.initial_counts.get(s, 0),
                 retest=r.retest_counts.get(s, 0)) for s in SEVERITIES]
    rows.append(dict(label="Total", sev=None, initial=sum(x["initial"] for x in rows),
                     retest=sum(x["retest"] for x in rows)))
    rows.append(dict(label="Listed in CISA KEV", sev=None, initial=r.initial_kev,
                     retest=r.retest_kev))
    for x in rows:
        x["change"] = _signed(x["retest"] - x["initial"])
    return rows


def build_retest_view(ctx: ReportContext) -> RetestView:
    r = ctx.retest
    assert r is not None
    host = ctx.host
    reference = host.scan_start.date() if host.scan_start else ctx.report_date
    initial_date = date_long(r.initial_scan_date)
    new_groups = _new_groups(r)
    remediated, summary, new = _texts(r, initial_date)

    status_rows = [StatusRow(i, s.group.title, s.group.max_severity, s.total,
                             len(s.remaining), status_label(s), STATUS_CLS[s.status])
                   for i, s in enumerate(r.statuses, 1)]
    captions = {
        "published_after": "Advisories published after the initial scan"
                           f" ({initial_date}). These could not have been addressed at the time "
                           "of the initial assessment.",
        "not_detected": "Findings whose advisories predate the initial scan but which were not "
                        "detected in it, for example because of a configuration or scan-coverage "
                        "change.",
    }
    new_sections = [
        NewSection(NEW_LABEL[reason], captions[reason],
                   [StatusRow(i, g.title, g.max_severity, len(g.findings), len(g.findings),
                              NEW_LABEL[reason], "st-new") for i, g in enumerate(groups, 1)])
        for reason, groups in new_groups.items()]

    details: list[DetailBlock] = []
    for s in r.statuses:
        if s.status == "fixed":
            continue
        g = FindingGroup(s.group.key, s.group.title, s.group.is_package, list(s.remaining))
        if g.max_severity >= 3:
            b = build_detail_block(g, ctx.os_family, reference)
            b.status_label, b.status_cls = status_label(s), STATUS_CLS[s.status]
            details.append(b)
    for reason, groups in new_groups.items():
        for g in groups:
            if g.max_severity >= 3:
                b = build_detail_block(g, ctx.os_family, reference)
                b.status_label, b.status_cls = NEW_LABEL[reason], "st-new"
                details.append(b)

    return RetestView(
        initial_date=initial_date,
        remediated=remediated,
        summary_text=summary,
        new_text=new,
        compare_rows=_compare_rows(r),
        bars=_bars(r, new_groups),
        legend=[(lbl, col) for _, lbl, col, _ in SEGMENTS],
        status_rows=status_rows,
        new_sections=new_sections,
        details=details,
    )
