"""Retest comparison: initial assessment vs retest scan of the same host (spec §6a).

Matching is per finding by `Finding.match_key` (pluginID, port, protocol), as a multiset:
duplicate keys are paired one to one. Status is
assigned per initial finding group, so a package group with several advisories can be
Partially Fixed. New findings are split by publication date so that advisories published
after the initial scan are not presented as something the client missed.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import date, datetime
from typing import Literal

from .grouping import FindingGroup, group_findings
from .models import Finding, HostData

Status = Literal["fixed", "partial", "open"]
Reason = Literal["published_after", "not_detected"]
SEVERITIES = (4, 3, 2, 1)


@dataclass
class GroupStatus:
    group: FindingGroup  # the initial-report group
    status: Status
    fixed: int
    total: int
    # Findings of the group still present, as seen in the retest scan (current evidence).
    remaining: list[Finding]


@dataclass
class NewFinding:
    finding: Finding
    reason: Reason


@dataclass
class RetestResult:
    statuses: list[GroupStatus]
    new: list[NewFinding]
    initial_counts: dict[int, int]
    retest_counts: dict[int, int]
    initial_kev: int
    retest_kev: int
    # Fixed initial findings / initial findings, in percent (unrounded). With no initial
    # findings it is 100.0 (vacuous); the report then shows no percentage but states that
    # there is nothing to compare.
    remediated_pct: float
    initial_scan_date: date | None = None
    initial_credentialed: bool | None = None
    retest_credentialed: bool | None = None

    @property
    def initial_total(self) -> int:
        return sum(s.total for s in self.statuses)


def _counts(findings: list[Finding]) -> dict[int, int]:
    out = {s: 0 for s in SEVERITIES}
    for f in findings:
        if f.severity in out:
            out[f.severity] += 1
    return out


def _reason(f: Finding, initial_scan_date: date | None) -> Reason:
    if initial_scan_date is None:
        return "not_detected"
    published = f.vuln_pub_date or f.plugin_pub_date
    return "published_after" if published is not None and published > initial_scan_date \
        else "not_detected"


def compare(initial: HostData, retest: HostData, initial_scan_date: date | None) -> RetestResult:
    if isinstance(initial_scan_date, datetime):  # datetime is a date subclass; compare days
        initial_scan_date = initial_scan_date.date()
    # Multiset matching: each retest finding answers for at most one initial finding with
    # the same match_key, so duplicate ReportItems are neither double-counted nor lost.
    current: dict[tuple[int, int, str], deque[int]] = {}  # key -> retest indices
    for i, f in enumerate(retest.findings):
        current.setdefault(f.match_key, deque()).append(i)
    matched: set[int] = set()

    statuses = []
    for g in group_findings(initial.findings):
        remaining = []
        for f in g.findings:
            pool = current.get(f.match_key)
            if pool:
                i = pool.popleft()
                matched.add(i)
                remaining.append(retest.findings[i])
        total = len(g.findings)
        fixed = total - len(remaining)
        status: Status = "fixed" if not remaining else "open" if fixed == 0 else "partial"
        statuses.append(GroupStatus(g, status, fixed, total, remaining))

    new = [NewFinding(f, _reason(f, initial_scan_date))
           for i, f in enumerate(retest.findings) if i not in matched]

    n_initial = len(initial.findings)
    n_fixed = sum(s.fixed for s in statuses)
    return RetestResult(
        statuses=statuses,
        new=new,
        initial_counts=_counts(initial.findings),
        retest_counts=_counts(retest.findings),
        initial_kev=sum(1 for f in initial.findings if f.kev_date is not None),
        retest_kev=sum(1 for f in retest.findings if f.kev_date is not None),
        remediated_pct=n_fixed * 100 / n_initial if n_initial else 100.0,
        initial_scan_date=initial_scan_date,
        initial_credentialed=initial.credentialed,
        retest_credentialed=retest.credentialed,
    )
