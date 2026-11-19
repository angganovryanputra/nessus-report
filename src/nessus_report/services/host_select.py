"""Host table helpers: severity counts, filters and selection by IP list."""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from nessus_report.db.models import Host
from nessus_report.engine.models import HostData

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def severity_counts(hd: HostData) -> dict[str, int]:
    """Findings per severity: critical ("4"), high ("3") and medium ("2")."""
    counts = {"4": 0, "3": 0, "2": 0}
    for f in hd.findings:
        key = str(f.severity)
        if key in counts:
            counts[key] += 1
    return counts


def _parse_line(line: str) -> list[Network]:
    if "-" in line and "/" not in line:
        a, _, b = line.partition("-")
        start, end = ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())
        if start.version != end.version or start > end:
            raise ValueError(line)
        return list(ipaddress.summarize_address_range(start, end))
    if "/" in line:
        return [ipaddress.ip_network(line, strict=False)]
    return [ipaddress.ip_network(ipaddress.ip_address(line))]


def parse_ip_spec(text: str) -> tuple[list[Network], list[str]]:
    """Networks from lines of IP, ``a-b`` range or CIDR, plus the lines that could not be read."""
    nets: list[Network] = []
    bad: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            nets.extend(_parse_line(line))
        except ValueError:
            bad.append(line)
    return nets, bad


def match_hosts(hosts: Iterable[Host], networks: Iterable[Network]) -> set[int]:
    nets = list(networks)
    matched: set[int] = set()
    for h in hosts:
        try:
            addr = ipaddress.ip_address((h.ip or "").strip())
        except ValueError:
            continue
        if any(addr.version == n.version and addr in n for n in nets):
            matched.add(h.id)
    return matched


def filter_hosts(hosts: list[Host], q: str, min_sev: int | None, valid: str | None) -> list[Host]:
    needle = (q or "").strip().lower()
    out = []
    for h in hosts:
        if needle and not any(needle in (v or "").lower() for v in (h.ip, h.fqdn, h.server_name)):
            continue
        if min_sev in (3, 4):
            c = h.sev_counts
            if not c or not any((c.get(str(s)) or 0) > 0 for s in range(min_sev, 5)):
                continue
        if valid == "ok" and not h.validation_ok:
            continue
        if valid == "failed" and h.validation_ok:
            continue
        out.append(h)
    return out
