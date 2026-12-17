from __future__ import annotations

import ipaddress
import math
import re
from datetime import UTC, date, datetime
from pathlib import Path
from typing import BinaryIO, Iterator
from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import iterparse

from .models import Finding, HostData, ServiceItem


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
        v = float(t)
    except ValueError:
        return None
    return v if math.isfinite(v) else None


def _bounded_float(item, tag: str, lo: float = 0.0, hi: float = 10.0) -> float | None:
    v = _float(item, tag)
    return None if v is None else max(lo, min(hi, v))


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


def _dt(value: str | None, epoch: str | None = None) -> datetime | None:
    """Nessus ``HOST_START``/``HOST_END`` text, else the ``*_TIMESTAMP`` epoch (as naive UTC)."""
    if value:
        try:
            return datetime.strptime(" ".join(value.split()), "%a %b %d %H:%M:%S %Y")
        except ValueError:
            pass
    if epoch:
        try:
            return datetime.fromtimestamp(int(epoch.strip()), UTC).replace(tzinfo=None)
        except (ValueError, OverflowError, OSError):
            return None
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _apply_props(host: HostData, props: dict[str, str]) -> None:
    """Fill a HostData from its ``HostProperties`` tags (shared by both parse paths)."""
    host.ip = props.get("host-ip") or host.name
    fqdn = props.get("host-fqdn") or ""
    if not fqdn:
        # Nessus records reverse DNS separately when no FQDN was resolved.
        rdns = props.get("host-rdns") or ""
        fqdn = rdns if rdns and not _is_ip(rdns) and rdns != host.ip else ""
    host.fqdn = fqdn or None
    host.os = props.get("operating-system") or None
    host.credentialed = props.get("Credentialed_Scan") == "true"
    host.scan_start = _dt(props.get("HOST_START"), props.get("HOST_START_TIMESTAMP"))
    host.scan_end = _dt(props.get("HOST_END"), props.get("HOST_END_TIMESTAMP"))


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
        cvss3_base=_bounded_float(item, "cvss3_base_score", 0.0, 10.0),
        cvss3_vector=_text(item, "cvss3_vector"),
        cvss4_base=_bounded_float(item, "cvss4_base_score", 0.0, 10.0),
        cvss4_vector=_text(item, "cvss4_vector"),
        cvss2_base=_bounded_float(item, "cvss_base_score", 0.0, 10.0),
        vpr=_bounded_float(item, "vpr_score", 0.0, 10.0),
        epss=_bounded_float(item, "epss_score", 0.0, 1.0),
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
    host = HostData(name=name, ip=name)
    _apply_props(host, props)
    for item in rh.findall("ReportItem"):
        f = _finding(item, name)
        host.raw_counts[f.severity] = host.raw_counts.get(f.severity, 0) + 1
        (host.services if f.severity == 0 else host.findings).append(f)
    return host


# Characters XML 1.0 forbids. Nessus copies raw plugin output (terminal escape codes,
# banners with NUL/BEL bytes) into the export, and one such byte or character reference
# would otherwise make the whole file unreadable.
_BAD_BYTES = bytes(b for b in range(0x20) if b not in (0x09, 0x0A, 0x0D))
_BAD_CHARREF = re.compile(
    rb"&#(?:[xX]0*(?:[0-8bBcCeEfF]|1[0-9a-fA-F])|0*(?:[0-8]|1[1245-9]|2[0-9]|3[01]));")
_CHARREF_TAIL = 12  # longest char reference we may need to carry across chunks


class _XmlSanitizer:
    """Binary file wrapper that drops XML 1.0-illegal control characters on read.

    The bytes 0x00-0x1F never occur inside a multi-byte UTF-8 sequence, so deleting them
    is safe for UTF-8 (what Nessus writes). Files with a UTF-16 BOM are passed through.
    """

    def __init__(self, fh: BinaryIO) -> None:
        self._fh = fh
        self._carry = b""
        self._passthrough = fh.peek(2)[:2] in (b"\xff\xfe", b"\xfe\xff")

    def read(self, n: int = -1) -> bytes:
        while True:
            data = self._fh.read(n)
            if self._passthrough:
                return data
            eof = not data
            data = self._carry + data
            self._carry = b""
            if not eof:
                amp = data.rfind(b"&#", max(0, len(data) - _CHARREF_TAIL))
                if amp != -1 and b";" not in data[amp:]:
                    data, self._carry = data[:amp], data[amp:]
            data = data.translate(None, _BAD_BYTES)
            if b"&#" in data:
                data = _BAD_CHARREF.sub(b"", data)
            if data or eof:
                return data  # an empty read before EOF would end the parse early


def _starts_with(path: Path, magic: bytes) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(len(magic)) == magic
    except OSError:
        return False


def _iterparse(path: Path, events: tuple[str, ...]):
    """``defusedxml`` iterparse that reports malformed XML as :class:`NessusParseError`.

    Illegal control characters are removed first (see :class:`_XmlSanitizer`), and a file
    whose root element is not ``NessusClientData_v2`` is rejected with a clear message.
    defusedxml's own errors (e.g. ``EntitiesForbidden``) are not ParseErrors and pass
    through unchanged.
    """
    want = set(events) | {"start"}
    with path.open("rb") as fh:
        it = iterparse(_XmlSanitizer(fh), events=tuple(sorted(want)))
        first = True
        while True:
            try:
                event, elem = next(it)
            except StopIteration:
                return
            except ParseError as e:
                hint = ""
                if first:
                    hint = (" (this is a ZIP archive; extract the .nessus file first)"
                            if _starts_with(path, b"PK\x03\x04")
                            else " (the file is not a Nessus .nessus XML export)")
                raise NessusParseError(f"malformed XML: {e}{hint}") from None
            if first:
                first = False
                if elem.tag != "NessusClientData_v2":
                    hint = (" (Nessus v1 format; export the scan again as .nessus v2)"
                            if elem.tag == "NessusClientData" else "")
                    raise NessusParseError(
                        f"not a Nessus .nessus (v2) export: root element is <{elem.tag}>{hint}")
            if event in events:
                yield event, elem


def iter_hosts(path: Path) -> Iterator[HostData]:
    """Stream HostData from a .nessus file with constant memory per ReportItem."""
    root = None
    report = None
    cur_rh = None
    cur_host: HostData | None = None
    for event, elem in _iterparse(path, ("start", "end")):
        if event == "start":
            if root is None:
                root = elem
            if elem.tag == "Report":
                report = elem
            elif elem.tag == "ReportHost":
                cur_rh = elem
                name = elem.get("name", "")
                cur_host = HostData(name=name, ip=name)
            continue

        if elem.tag == "Policy":
            elem.clear()
            if root is not None:
                del root[:]
        elif elem.tag == "HostProperties" and cur_host is not None:
            props: dict[str, str] = {}
            for t in elem.findall("tag"):
                n = t.get("name")
                if n and t.text is not None:
                    props[n] = t.text.strip()
            _apply_props(cur_host, props)
            elem.clear()
            if cur_rh is not None:
                del cur_rh[:]
        elif elem.tag == "ReportItem" and cur_host is not None:
            sev = _required_int(elem, "severity", cur_host.name, lo=0, hi=4)
            _required_int(elem, "pluginID", cur_host.name, lo=1)
            cur_host.raw_counts[sev] = cur_host.raw_counts.get(sev, 0) + 1
            if sev == 0:
                a = elem.attrib
                cur_host.services.append(ServiceItem(
                    port=_int(a.get("port")),
                    protocol=a.get("protocol", ""),
                    svc_name=a.get("svc_name", ""),
                ))
            else:
                cur_host.findings.append(_finding(elem, cur_host.name))
            elem.clear()
            if cur_rh is not None:
                del cur_rh[:]
        elif elem.tag == "ReportHost" and cur_host is not None:
            yield cur_host
            cur_host = None
            cur_rh = None
            elem.clear()
            # Detach the cleared host so it does not accumulate under Report.
            if report is not None:
                del report[:]


def report_name(path: Path) -> str | None:
    for _event, elem in _iterparse(path, ("start",)):
        if elem.tag == "Report":
            return elem.get("name")
    return None
