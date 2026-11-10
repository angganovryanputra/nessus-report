from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from datetime import date, datetime
from typing import Any

_DATE_FIELDS = ("kev_date", "vuln_pub_date", "patch_pub_date", "plugin_pub_date")


@dataclass(frozen=True)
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

    @property
    def match_key(self) -> tuple[int, int, str]:
        return (self.plugin_id, self.port, self.protocol)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for k in _DATE_FIELDS:
            if d[k] is not None:
                d[k] = d[k].isoformat()
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Finding:
        kw = {f.name: d[f.name] for f in fields(cls) if f.name in d}
        for k in _DATE_FIELDS:
            if kw.get(k) is not None:
                kw[k] = date.fromisoformat(kw[k])
        kw["see_also"] = list(kw.get("see_also", []))
        kw["cves"] = list(kw.get("cves", []))
        return cls(**kw)


@dataclass
class HostData:
    name: str
    ip: str
    fqdn: str | None = None
    os: str | None = None
    credentialed: bool = False
    scan_start: datetime | None = None
    scan_end: datetime | None = None
    findings: list[Finding] = field(default_factory=list)
    services: list[Finding] = field(default_factory=list)
    raw_counts: dict[int, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ip": self.ip,
            "fqdn": self.fqdn,
            "os": self.os,
            "credentialed": self.credentialed,
            "scan_start": self.scan_start.isoformat() if self.scan_start else None,
            "scan_end": self.scan_end.isoformat() if self.scan_end else None,
            "findings": [f.to_dict() for f in self.findings],
            "services": [f.to_dict() for f in self.services],
            # JSON object keys are strings; from_dict restores ints.
            "raw_counts": {str(k): v for k, v in self.raw_counts.items()},
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> HostData:
        return cls(
            name=d["name"],
            ip=d["ip"],
            fqdn=d.get("fqdn"),
            os=d.get("os"),
            credentialed=d.get("credentialed", False),
            scan_start=datetime.fromisoformat(d["scan_start"]) if d.get("scan_start") else None,
            scan_end=datetime.fromisoformat(d["scan_end"]) if d.get("scan_end") else None,
            findings=[Finding.from_dict(x) for x in d.get("findings", [])],
            services=[Finding.from_dict(x) for x in d.get("services", [])],
            raw_counts={int(k): v for k, v in d.get("raw_counts", {}).items()},
        )
