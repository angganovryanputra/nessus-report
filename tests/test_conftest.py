from defusedxml import ElementTree as ET

from conftest import nessus_xml


def test_builder_roundtrip():
    xml = nessus_xml([{
        "name": "10.0.0.1",
        "props": {"host-ip": "10.0.0.1"},
        "items": [{"plugin_id": 1, "plugin_name": "P", "family": "F",
                   "severity": 3, "cve": ["CVE-2021-4034"]}],
    }])
    root = ET.fromstring(xml)
    host = root.find("Report/ReportHost")
    assert host.get("name") == "10.0.0.1"
    item = host.find("ReportItem")
    assert item.get("severity") == "3"
    assert len(item.findall("cve")) == 1


def test_write_nessus(write_nessus):
    p = write_nessus([{"name": "h", "props": {}, "items": []}])
    assert p.exists() and p.suffix == ".nessus"
