import json
import os
from datetime import date
from pathlib import Path
from typing import Callable
from xml.sax.saxutils import escape, quoteattr

import pytest
from pydantic_settings import SettingsConfigDict

from nessus_report.config import Settings

# Isolate all test Settings() instantiations from any local developer .env file in CWD.
Settings.model_config = SettingsConfigDict(env_file=None, env_prefix="", extra="ignore")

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


def _int_keys(d: dict) -> dict:
    return {int(k): v for k, v in d.items()}


@pytest.fixture(scope="session")
def golden() -> dict:
    """Golden expectations for the private reference scan.

    The fixture path comes from NESSUS_GOLDEN_FIXTURE; the expected values from the
    JSON at NESSUS_GOLDEN_EXPECTED (default: the fixture path with its suffix
    replaced by ``.expected.json``, e.g. ``scan.nessus`` -> ``scan.expected.json``). Both files
    hold client data and live outside the repo. Tests skip when either is missing.
    """
    fixture = os.environ.get("NESSUS_GOLDEN_FIXTURE")
    if not fixture or not Path(fixture).is_file():
        pytest.skip("NESSUS_GOLDEN_FIXTURE not set or missing")
    expected = (os.environ.get("NESSUS_GOLDEN_EXPECTED")
                or str(Path(fixture).with_suffix(".expected.json")))
    if not Path(expected).is_file():
        pytest.skip("golden expected JSON not found (NESSUS_GOLDEN_EXPECTED)")
    g = json.loads(Path(expected).read_text(encoding="utf-8"))
    g["fixture"] = Path(fixture)
    g["host"]["raw_counts"] = _int_keys(g["host"]["raw_counts"])
    g["host"]["scan_date"] = date.fromisoformat(g["host"]["scan_date"])
    g["groups"]["max_severity_dist"] = _int_keys(g["groups"]["max_severity_dist"])
    g["summary"]["severity_counts"] = _int_keys(g["summary"]["severity_counts"])
    g["summary"]["cvss_bins"] = _int_keys(g["summary"]["cvss_bins"])
    return g


@pytest.fixture(scope="session")
def golden_host(golden):
    """The reference host parsed from the golden fixture (parsed once per session)."""
    from nessus_report.engine.parser import iter_hosts

    ip = golden["host"]["ip"]
    return next(h for h in iter_hosts(golden["fixture"]) if h.ip == ip)
