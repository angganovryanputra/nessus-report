from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import date, datetime
from typing import Any

_DATE_FIELDS = ("kev_date", "vuln_pub_date", "patch_pub_date", "plugin_pub_date")


@dataclass(frozen=True, slots=True)
class ServiceItem:
    """Compact representation of a severity-0 ReportItem (port/protocol/service only)."""

    port: int
    protocol: str
    svc_name: str


@dataclass(frozen=True, slots=True)
class Finding:
    plugin_id: int
    plugin_name: str
    family: str
    severity: int
    port: int
    protocol: str
    svc_name: str
    synopsis: str = ""
    description: str = ""
    solution: str = ""
    plugin_output: str = ""
    see_also: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    cvss3_base: float | None = None
    cvss3_vector: str | None = None
    vpr: float | None = None
    epss: float | None = None
    exploit_available: bool = False
    exploit_maturity: str | None = None
    kev_date: date | None = None
    malware: bool = False
    metasploit: bool = False
    age_of_vuln: str | None = None
    vuln_pub_date: date | None = None
    patch_pub_date: date | None = None
    plugin_pub_date: date | None = None
    cvss4_base: float | None = None
    cvss4_vector: str | None = None
    cvss2_base: float | None = None

    @property
    def best_cvss(self) -> tuple[float | None, str]:
        """(score, label) preferring CVSS v3, then v4, then v2 (older plugins/scanners)."""
        if self.cvss3_base is not None:
            return self.cvss3_base, "CVSS v3"
        if self.cvss4_base is not None:
            return self.cvss4_base, "CVSS v4"
        if self.cvss2_base is not None:
            return self.cvss2_base, "CVSS v2"
        return None, "CVSS v3"

    @property
    def best_cvss_vector(self) -> str | None:
        if self.cvss3_base is not None or self.cvss3_vector:
            return self.cvss3_vector
        return self.cvss4_vector

    @property
    def match_key(self) -> tuple[int, int, str]:
        return (self.plugin_id, self.port, self.protocol)

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "plugin_name": self.plugin_name,
            "family": self.family,
            "severity": self.severity,
            "port": self.port,
            "protocol": self.protocol,
            "svc_name": self.svc_name,
            "synopsis": self.synopsis,
            "description": self.description,
            "solution": self.solution,
            "plugin_output": self.plugin_output,
            "see_also": list(self.see_also),
            "cves": list(self.cves),
            "cvss3_base": self.cvss3_base,
            "cvss3_vector": self.cvss3_vector,
            "vpr": self.vpr,
            "epss": self.epss,
            "exploit_available": self.exploit_available,
            "exploit_maturity": self.exploit_maturity,
            "kev_date": self.kev_date.isoformat() if self.kev_date is not None else None,
            "malware": self.malware,
            "metasploit": self.metasploit,
            "age_of_vuln": self.age_of_vuln,
            "vuln_pub_date": self.vuln_pub_date.isoformat() if self.vuln_pub_date is not None else None,
            "patch_pub_date": self.patch_pub_date.isoformat() if self.patch_pub_date is not None else None,
            "plugin_pub_date": self.plugin_pub_date.isoformat() if self.plugin_pub_date is not None else None,
            "cvss4_base": self.cvss4_base,
            "cvss4_vector": self.cvss4_vector,
            "cvss2_base": self.cvss2_base,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Finding:
        kw = {f.name: d[f.name] for f in fields(cls) if f.name in d}
        for k in _DATE_FIELDS:
            if kw.get(k) is not None:
                kw[k] = date.fromisoformat(kw[k])
        kw["see_also"] = list(kw.get("see_also", []))
        kw["cves"] = list(kw.get("cves", []))
        return cls(**kw)


@dataclass(slots=True)
class HostData:
    name: str
    ip: str
    fqdn: str | None = None
    os: str | None = None
    credentialed: bool = False
    scan_start: datetime | None = None
    scan_end: datetime | None = None
    findings: list[Finding] = field(default_factory=list)
    services: list[ServiceItem | Finding] = field(default_factory=list)
    raw_counts: dict[int, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        has_finding_svcs = any(isinstance(s, Finding) for s in self.services)
        out: dict[str, Any] = {
            "name": self.name,
            "ip": self.ip,
            "fqdn": self.fqdn,
            "os": self.os,
            "credentialed": self.credentialed,
            "scan_start": self.scan_start.isoformat() if self.scan_start else None,
            "scan_end": self.scan_end.isoformat() if self.scan_end else None,
            "findings": [f.to_dict() for f in self.findings],
            # JSON object keys are strings; from_dict restores ints.
            "raw_counts": {str(k): v for k, v in self.raw_counts.items()},
        }
        if has_finding_svcs:
            out["services"] = [
                s.to_dict() if isinstance(s, Finding)
                else {"port": s.port, "protocol": s.protocol, "svc_name": s.svc_name}
                for s in self.services
            ]
        else:
            out["svcs"] = [[s.port, s.protocol, s.svc_name] for s in self.services]
        return out

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> HostData:
        if "svcs" in d:
            svcs: list[ServiceItem | Finding] = [
                ServiceItem(int(p), str(pr), str(sn)) for p, pr, sn in d["svcs"]
            ]
        else:
            # Legacy or test Finding dicts stored under "services"
            svcs = [
                Finding.from_dict(x) if "plugin_id" in x
                else ServiceItem(int(x.get("port", 0)), str(x.get("protocol", "")), str(x.get("svc_name", "")))
                for x in d.get("services", [])
            ]
        return cls(
            name=d["name"],
            ip=d["ip"],
            fqdn=d.get("fqdn"),
            os=d.get("os"),
            credentialed=d.get("credentialed", False),
            scan_start=datetime.fromisoformat(d["scan_start"]) if d.get("scan_start") else None,
            scan_end=datetime.fromisoformat(d["scan_end"]) if d.get("scan_end") else None,
            findings=[Finding.from_dict(x) for x in d.get("findings", [])],
            services=svcs,
            raw_counts={int(k): v for k, v in d.get("raw_counts", {}).items()},
        )
