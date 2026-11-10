from pathlib import Path
from typing import Callable
from xml.sax.saxutils import escape, quoteattr

import pytest

_ATTR_KEYS = ("plugin_id", "plugin_name", "family", "severity", "port", "protocol", "svc_name")


def nessus_xml(hosts: list[dict]) -> str:
    out = ['<?xml version="1.0" ?>', '<NessusClientData_v2><Report name="test">']
    for h in hosts:
        out.append(f"<ReportHost name={quoteattr(h['name'])}><HostProperties>")
        for k, v in h.get("props", {}).items():
            out.append(f"<tag name={quoteattr(k)}>{escape(str(v))}</tag>")
        out.append("</HostProperties>")
        for it in h.get("items", []):
            attrs = {
                "port": it.get("port", 0),
                "svc_name": it.get("svc_name", "general"),
                "protocol": it.get("protocol", "tcp"),
                "severity": it["severity"],
                "pluginID": it["plugin_id"],
                "pluginName": it["plugin_name"],
                "pluginFamily": it["family"],
            }
            a = " ".join(f"{k}={quoteattr(str(v))}" for k, v in attrs.items())
            out.append(f"<ReportItem {a}>")
            for k, v in it.items():
                if k in _ATTR_KEYS:
                    continue
                for val in (v if isinstance(v, list) else [v]):
                    out.append(f"<{k}>{escape(str(val))}</{k}>")
            out.append("</ReportItem>")
        out.append("</ReportHost>")
    out.append("</Report></NessusClientData_v2>")
    return "\n".join(out)


@pytest.fixture
def write_nessus(tmp_path) -> Callable[[list[dict]], Path]:
    def _write(hosts: list[dict]) -> Path:
        p = tmp_path / "scan.nessus"
        p.write_text(nessus_xml(hosts), encoding="utf-8")
        return p
    return _write
