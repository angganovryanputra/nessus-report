from __future__ import annotations

from datetime import date, datetime
from pathlib import Path
from typing import Iterator

from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import iterparse

from .models import Finding, HostData


def _text(item, tag: str) -> str | None:
    el = item.find(tag)
    if el is None or el.text is None:
        return None
    t = el.text.strip()
    return t or None


def _float(item, tag: str) -> float | None:
    t = _text(item, tag)
    if t is None:
        return None
    try:
        return float(t)
    except ValueError:
        return None


def _date(item, tag: str) -> date | None:
    t = _text(item, tag)
    if t is None:
        return None
    try:
        return datetime.strptime(t, "%Y/%m/%d").date()
    except ValueError:
        return None


def _bool(item, tag: str) -> bool:
    return _text(item, tag) == "true"


def _dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(" ".join(value.split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None


class NessusParseError(ValueError):
    """Raised when a .nessus file contains structurally invalid required data."""


def _required_int(item, attr: str, host: str, lo: int | None = None, hi: int | None = None) -> int:
    raw = item.attrib.get(attr)
    pid = item.attrib.get("pluginID", "?")
    where = f"host {host!r}, pluginID {pid!r}, attribute {attr!r}"
    if raw is None:
        raise NessusParseError(f"missing required attribute: {where}")
    try:
        v = int(raw)
    except ValueError:
        raise NessusParseError(f"non-integer value {raw!r}: {where}") from None
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        raise NessusParseError(f"value {v} out of range: {where}")
    return v


def _int(value: str | None, default: int = 0) -> int:
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def _finding(item, host: str = "?") -> Finding:
    a = item.attrib
    see = _text(item, "see_also")
    return Finding(
        plugin_id=_required_int(item, "pluginID", host, lo=1),
        plugin_name=a.get("pluginName", ""),
        family=a.get("pluginFamily", ""),
        severity=_required_int(item, "severity", host, lo=0, hi=4),
        port=_int(a.get("port")),
        protocol=a.get("protocol", ""),
        svc_name=a.get("svc_name", ""),
        synopsis=_text(item, "synopsis") or "",
        description=_text(item, "description") or "",
        solution=_text(item, "solution") or "",
        plugin_output=(item.findtext("plugin_output") or "").strip(),
        see_also=[s.strip() for s in see.splitlines() if s.strip()] if see else [],
        cves=[c.text.strip() for c in item.findall("cve") if c.text and c.text.strip()],
        cvss3_base=_float(item, "cvss3_base_score"),
        cvss3_vector=_text(item, "cvss3_vector"),
        vpr=_float(item, "vpr_score"),
        epss=_float(item, "epss_score"),
        exploit_available=_bool(item, "exploit_available"),
        exploit_maturity=_text(item, "exploit_code_maturity"),
        kev_date=_date(item, "cisa-known-exploited"),
        malware=_bool(item, "exploited_by_malware"),
        metasploit=_bool(item, "exploit_framework_metasploit"),
        age_of_vuln=_text(item, "age_of_vuln"),
        vuln_pub_date=_date(item, "vuln_publication_date"),
        patch_pub_date=_date(item, "patch_publication_date"),
        plugin_pub_date=_date(item, "plugin_publication_date"),
    )


def _host(rh) -> HostData:
    name = rh.get("name", "")
    props: dict[str, str] = {}
    hp = rh.find("HostProperties")
    if hp is not None:
        for t in hp.findall("tag"):
            n = t.get("name")
            if n and t.text is not None:
                props[n] = t.text.strip()
    host = HostData(
        name=name,
        ip=props.get("host-ip") or name,
        fqdn=props.get("host-fqdn") or None,
        os=props.get("operating-system") or None,
        credentialed=props.get("Credentialed_Scan") == "true",
        scan_start=_dt(props.get("HOST_START")),
        scan_end=_dt(props.get("HOST_END")),
    )
    for item in rh.findall("ReportItem"):
        f = _finding(item, name)
        host.raw_counts[f.severity] = host.raw_counts.get(f.severity, 0) + 1
        (host.services if f.severity == 0 else host.findings).append(f)
    return host


def _iterparse(path: Path, events: tuple[str, ...]):
    """``defusedxml`` iterparse that reports malformed XML as :class:`NessusParseError`.

    defusedxml's own errors (e.g. ``EntitiesForbidden``) are not ParseErrors and pass
    through unchanged.
    """
    it = iterparse(str(path), events=events)
    while True:
        try:
            item = next(it)
        except StopIteration:
            return
        except ParseError as e:
            raise NessusParseError(f"malformed XML: {e}") from None
        yield item


def iter_hosts(path: Path) -> Iterator[HostData]:
    """Stream HostData from a .nessus file with bounded memory."""
    report = None
    for event, elem in _iterparse(path, ("start", "end")):
        if event == "start":
            if elem.tag == "Report":
                report = elem
            continue
        if elem.tag == "ReportHost":
            host = _host(elem)
            elem.clear()
            # Detach the cleared host so it does not accumulate under Report.
            if report is not None:
                del report[:]
            yield host


def report_name(path: Path) -> str | None:
    for _event, elem in _iterparse(path, ("start",)):
        if elem.tag == "Report":
            return elem.get("name")
    return None
