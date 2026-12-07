from __future__ import annotations

from dataclasses import dataclass, field

from .analytics import HostSummary
from .grouping import group_findings
from .models import HostData


@dataclass
class ValidationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)


def reconcile(host: HostData, summary: HostSummary) -> ValidationResult:
    """Guarantee no finding is lost, duplicated or mis-severitied."""
    errors: list[str] = []
    fs = host.findings

    parsed = {s: 0 for s in (1, 2, 3, 4)}
    for f in fs:
        parsed[f.severity] = parsed.get(f.severity, 0) + 1

    for s in (1, 2, 3, 4):
        xml = host.raw_counts.get(s, 0)
        if xml != parsed[s]:
            errors.append(f"severity {s}: xml={xml}, parsed={parsed[s]}")
        got = summary.severity_counts.get(s, 0)
        if got != parsed[s]:
            errors.append(f"summary severity {s}: summary={got}, parsed={parsed[s]}")
    xml0 = host.raw_counts.get(0, 0)
    if xml0 != len(host.services):
        errors.append(f"severity 0: xml={xml0}, parsed={len(host.services)}")

    if summary.total != len(fs):
        errors.append(f"summary total: summary={summary.total}, parsed={len(fs)}")

    size = sum(len(g.findings) for g in summary.groups)
    if size != len(fs):
        errors.append(f"group sizes: groups={size}, findings={len(fs)}")

    seen: dict[int, list[str]] = {}
    for g in summary.groups:
        for f in g.findings:
            seen.setdefault(id(f), []).append(g.key)
    expected: dict[int, str] | None = None
    for f in fs:
        keys = seen.get(id(f), [])
        label = f"plugin {f.plugin_id} {f.port}/{f.protocol}"
        if not keys:
            if expected is None:
                expected = {id(x): g.key for g in group_findings(fs) for x in g.findings}
            errors.append(f"finding {label} not in any group (expected group {expected[id(f)]})")
        elif len(keys) > 1:
            errors.append(f"finding {label} appears more than once (groups: {', '.join(keys)})")
    own = {id(f) for f in fs}
    for g in summary.groups:
        if any(id(f) not in own for f in g.findings):
            errors.append(f"group {g.key} contains a finding not belonging to the host")

    return ValidationResult(ok=not errors, errors=errors)
