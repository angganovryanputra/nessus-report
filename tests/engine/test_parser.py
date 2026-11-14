from datetime import date, datetime

import defusedxml
import pytest

from nessus_report.engine.models import HostData
from nessus_report.engine.parser import NessusParseError, iter_hosts, report_name


def _item(pid=1, sev=2, **kw):
    d = {"plugin_id": pid, "plugin_name": f"P{pid}", "family": "F", "severity": sev}
    d.update(kw)
    return d


def _one(write_nessus, items, props=None):
    p = write_nessus([{"name": "h1", "props": props or {}, "items": items}])
    return list(iter_hosts(p))[0]


def test_parses_fields(write_nessus):
    h = _one(write_nessus, [_item(
        42, 3, port=443, protocol="tcp", svc_name="www",
        synopsis="syn", description="desc", solution="sol", plugin_output="out",
        vpr_score="9.7", epss_score="0.9492", cvss3_base_score="7.8",
        cvss3_vector="CVSS:3.0/AV:N", cve=["CVE-1", "CVE-2"],
        **{"cisa-known-exploited": "2022/07/18"},
        exploit_available="true", exploit_framework_metasploit="true",
        exploited_by_malware="true", patch_publication_date="2022/01/25",
        see_also="a\nb", exploit_code_maturity="High", age_of_vuln="30 days +",
    )])
    f = h.findings[0]
    assert (f.plugin_id, f.port, f.protocol, f.svc_name, f.severity) == (42, 443, "tcp", "www", 3)
    assert f.match_key == (42, 443, "tcp")
    assert f.vpr == 9.7 and f.epss == 0.9492 and f.cvss3_base == 7.8
    assert f.cvss3_vector == "CVSS:3.0/AV:N"
    assert f.see_also == ["a", "b"]
    assert f.cves == ["CVE-1", "CVE-2"]
    assert f.kev_date == date(2022, 7, 18)
    assert f.patch_pub_date == date(2022, 1, 25)
    assert f.exploit_available and f.metasploit and f.malware
    assert f.exploit_maturity == "High" and f.age_of_vuln == "30 days +"
    assert (f.synopsis, f.description, f.solution, f.plugin_output) == ("syn", "desc", "sol", "out")


def test_missing_optional_is_none(write_nessus):
    f = _one(write_nessus, [_item()]).findings[0]
    assert f.vpr is None and f.epss is None and f.cvss3_base is None
    assert f.kev_date is None and f.patch_pub_date is None
    assert f.exploit_available is False and f.malware is False and f.metasploit is False
    assert f.see_also == [] and f.cves == []


def test_severity_split(write_nessus):
    h = _one(write_nessus, [_item(1, 0), _item(2, 0), _item(3, 1), _item(4, 2), _item(5, 4)])
    assert len(h.services) == 2
    assert len(h.findings) == 3
    assert h.raw_counts == {0: 2, 1: 1, 2: 1, 4: 1}


def test_host_properties(write_nessus):
    h = _one(write_nessus, [], props={
        "host-ip": "10.0.0.5", "host-fqdn": "a.b.c", "operating-system": "Linux",
        "Credentialed_Scan": "true", "HOST_START": "Mon Nov  9 13:56:27 2026",
        "HOST_END": "Mon Nov  9 14:00:00 2026"})
    assert h.ip == "10.0.0.5" and h.fqdn == "a.b.c" and h.os == "Linux"
    assert h.credentialed is True
    assert h.scan_start == datetime(2026, 11, 9, 13, 56, 27)
    assert h.scan_end == datetime(2026, 11, 9, 14, 0, 0)


def test_missing_host_props(write_nessus):
    h = _one(write_nessus, [])
    assert h.ip == h.name == "h1"
    assert h.fqdn is None and h.os is None and h.scan_start is None and h.scan_end is None
    assert h.credentialed is False


@pytest.mark.parametrize("attr,bad", [
    ("severity", "High"), ("severity", "9"), ("severity", None),
    ("pluginID", "abc"), ("pluginID", None), ("pluginID", "0"),
])
def test_malformed_required_attrs_raise(tmp_path, attr, bad):
    attrs = {"port": "80", "protocol": "tcp", "severity": "2", "pluginID": "7",
             "pluginName": "n", "pluginFamily": "f"}
    if bad is None:
        del attrs[attr]
    else:
        attrs[attr] = bad
    a = " ".join(f'{k}="{v}"' for k, v in attrs.items())
    p = tmp_path / "bad.nessus"
    p.write_text(f'<NessusClientData_v2><Report name="r"><ReportHost name="hostX">'
                 f'<ReportItem {a}/></ReportHost></Report></NessusClientData_v2>')
    with pytest.raises(NessusParseError, match="hostX"):
        list(iter_hosts(p))


def test_bad_port_defaults_to_zero(tmp_path):
    p = tmp_path / "p.nessus"
    p.write_text('<NessusClientData_v2><Report name="r"><ReportHost name="h">'
                 '<ReportItem port="x" protocol="tcp" severity="1" pluginID="7" '
                 'pluginName="n" pluginFamily="f"/></ReportHost></Report></NessusClientData_v2>')
    assert list(iter_hosts(p))[0].findings[0].port == 0


def test_report_name(write_nessus):
    p = write_nessus([{"name": "h1", "items": []}])
    assert report_name(p) == "test"


def test_rejects_entity_expansion(tmp_path):
    p = tmp_path / "evil.nessus"
    p.write_text(
        '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
        '<NessusClientData_v2><Report name="&b;"><ReportHost name="x"/></Report></NessusClientData_v2>',
        encoding="utf-8")
    with pytest.raises(defusedxml.EntitiesForbidden):
        list(iter_hosts(p))


@pytest.mark.parametrize("xml", [
    "<NessusClientData_v2><Report><ReportHost",
    "<NessusClientData_v2><Report name='r'></Reprt></NessusClientData_v2>",
    "not xml at all",
])
def test_malformed_xml_is_parse_error(tmp_path, xml):
    p = tmp_path / "m.nessus"
    p.write_text(xml, encoding="utf-8")
    with pytest.raises(NessusParseError, match="malformed XML"):
        list(iter_hosts(p))


def test_report_name_malformed_is_parse_error(tmp_path):
    p = tmp_path / "m.nessus"
    p.write_text("not xml at all", encoding="utf-8")
    with pytest.raises(NessusParseError):
        report_name(p)


def test_roundtrip_dict(write_nessus):
    h = _one(write_nessus, [
        _item(1, 3, cve=["C1"], vpr_score="5.5", see_also="x\ny",
              **{"cisa-known-exploited": "2022/07/18"}, plugin_output="o"),
        _item(2, 0)],
        props={"host-ip": "1.2.3.4", "HOST_START": "Mon Nov  9 13:56:27 2026"})
    assert HostData.from_dict(h.to_dict()) == h


def test_golden_host(golden):
    exp = golden["host"]
    total, target = 0, None
    for h in iter_hosts(golden["fixture"]):
        total += 1
        if h.ip == exp["ip"]:
            target = h
    assert total == golden["total_hosts"]
    assert target is not None
    assert target.raw_counts == exp["raw_counts"]
    assert len(target.findings) == exp["findings"]
    assert len({c for f in target.findings for c in f.cves}) == exp["unique_cves"]
    assert target.fqdn == exp["fqdn"]
    assert target.credentialed is exp["credentialed"]
    assert target.scan_start.date() == exp["scan_date"]
