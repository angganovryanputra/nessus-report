from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import Finding

_PKG_RE = re.compile(
    r"^.*?:\s*(?P<pkg>.+?)\s*\((?:ELSA|RHSA|CESA|ALSA|RLSA|USN|DSA|DLA|ALAS|SUSE-SU|"
    r"openSUSE-SU|FEDORA|MGASA)[-\w:.]*\)"
)


def package_key(plugin_name: str) -> str | None:
    m = _PKG_RE.match(plugin_name)
    return m.group("pkg") if m else None


@dataclass
class FindingGroup:
    key: str
    title: str
    is_package: bool
    findings: list[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> int:
        return max(f.severity for f in self.findings)

    @property
    def max_vpr(self) -> float | None:
        v = [f.vpr for f in self.findings if f.vpr is not None]
        return max(v) if v else None

    @property
    def unique_cves(self) -> set[str]:
        return {c for f in self.findings for c in f.cves}

    @property
    def kev_count(self) -> int:
        return sum(1 for f in self.findings if f.kev_date is not None)

    @property
    def metasploit_count(self) -> int:
        return sum(1 for f in self.findings if f.metasploit)

    @property
    def malware_count(self) -> int:
        return sum(1 for f in self.findings if f.malware)

    @property
    def exploit_count(self) -> int:
        return sum(1 for f in self.findings if f.exploit_available)

    @property
    def latest(self) -> Finding:
        return max(
            self.findings,
            key=lambda f: (f.patch_pub_date is not None, f.patch_pub_date or "", f.plugin_id),
        )

    @property
    def severity_counts(self) -> dict[int, int]:
        out: dict[int, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out


def group_findings(findings: list[Finding]) -> list[FindingGroup]:
    groups: dict[str, FindingGroup] = {}
    for f in findings:
        pkg = package_key(f.plugin_name)
        if pkg is not None:
            key, title, is_pkg = f"pkg:{pkg}", pkg, True
        else:
            key, title, is_pkg = f"plugin:{f.plugin_id}", f.plugin_name, False
        g = groups.get(key)
        if g is None:
            g = groups[key] = FindingGroup(key, title, is_pkg)
        g.findings.append(f)
    return sorted(
        groups.values(),
        key=lambda g: (-(g.max_vpr if g.max_vpr is not None else -1), -g.max_severity,
                       -len(g.findings), g.title),
    )
