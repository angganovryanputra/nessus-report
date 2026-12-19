"""Real-world .nessus quirks: illegal control characters, wrong files, newer score fields."""
from datetime import datetime

import pytest

from nessus_report.engine.parser import NessusParseError, iter_hosts

HEAD = '<?xml version="1.0" ?><NessusClientData_v2><Report name="r" xmlns:cm="http://www.nessus.org/cm">'
TAIL = "</Report></NessusClientData_v2>"


def _host(props: str = "", items: str = "", name: str = "10.0.0.1") -> str:
    return (f'<ReportHost name="{name}"><HostProperties>{props}</HostProperties>{items}</ReportHost>')


def _item(body: str = "", sev: int = 2, pid: int = 100) -> str:
    return (f'<ReportItem port="443" svc_name="www" protocol="tcp" severity="{sev}" pluginID="{pid}" '
            f'pluginName="P{pid}" pluginFamily="General">{body}</ReportItem>')


def _write(tmp_path, xml: str | bytes, name: str = "s.nessus"):
    p = tmp_path / name
    p.write_bytes(xml.encode("utf-8") if isinstance(xml, str) else xml)
    return p


def test_raw_control_characters_are_dropped(tmp_path):
    out = "colour \x1b[31mred\x1b[0m bell\x07 nul\x00 end"
    p = _write(tmp_path, HEAD + _host(items=_item(f"<plugin_output>{out}</plugin_output>")) + TAIL)
    f = list(iter_hosts(p))[0].findings[0]
    assert f.plugin_output == "colour [31mred[0m bell nul end"


@pytest.mark.parametrize("ref", ["&#x1b;", "&#X1B;", "&#27;", "&#0;", "&#x0000b;"])
def test_illegal_character_references_are_dropped(tmp_path, ref):
    p = _write(tmp_path, HEAD + _host(items=_item(f"<plugin_output>a{ref}b &#10;c &amp;#x1b;</plugin_output>")) + TAIL)
    f = list(iter_hosts(p))[0].findings[0]
    assert f.plugin_output == "ab \nc &#x1b;"


def test_illegal_reference_split_across_read_chunks(tmp_path):
    # Put the reference right on a 16 KiB boundary so it straddles two reads.
    filler = "x" * (16384 - len(HEAD) - 300)
    xml = HEAD + _host(items=_item(f"<description>{filler}</description><plugin_output>"
                                   + "y" * 120 + "&#x1b;z</plugin_output>")) + TAIL
    for shift in range(0, 40):
        p = _write(tmp_path, xml.replace(filler, filler + "x" * shift))
        assert list(iter_hosts(p))[0].findings[0].plugin_output.endswith("yz")


def test_compliance_namespace_items_parse(tmp_path):
    item = _item("<cm:compliance-result>FAILED</cm:compliance-result><description>d</description>", sev=3)
    h = list(iter_hosts(_write(tmp_path, HEAD + _host(items=item) + TAIL)))[0]
    assert h.findings[0].severity == 3 and h.findings[0].description == "d"


@pytest.mark.parametrize("xml, msg", [
    ("<?xml version='1.0'?><html><body/></html>", "root element is <html>"),
    ("<NessusClientData><Report/></NessusClientData>", "Nessus v1 format"),
])
def test_non_nessus_v2_files_are_rejected(tmp_path, xml, msg):
    with pytest.raises(NessusParseError, match=msg):
        list(iter_hosts(_write(tmp_path, xml)))


def test_zip_upload_gets_a_hint(tmp_path):
    with pytest.raises(NessusParseError, match="ZIP archive"):
        list(iter_hosts(_write(tmp_path, b"PK\x03\x04\x14\x00garbage")))


def test_cvss_v4_and_v2_fallbacks(tmp_path):
    items = (_item("<cvss4_base_score>8.7</cvss4_base_score><cvss4_vector>CVSS:4.0/AV:N</cvss4_vector>"
                   "<cvss_base_score>7.5</cvss_base_score>", pid=1)
             + _item("<cvss_base_score>5.0</cvss_base_score>", pid=2)
             + _item("<cvss3_base_score>9.8</cvss3_base_score><cvss4_base_score>9.3</cvss4_base_score>", pid=3)
             + _item("", pid=4))
    fs = {f.plugin_id: f for f in list(iter_hosts(_write(tmp_path, HEAD + _host(items=items) + TAIL)))[0].findings}
    assert fs[1].best_cvss == (8.7, "CVSS v4") and fs[1].best_cvss_vector == "CVSS:4.0/AV:N"
    assert fs[2].best_cvss == (5.0, "CVSS v2")
    assert fs[3].best_cvss == (9.8, "CVSS v3")
    assert fs[4].best_cvss == (None, "CVSS v3")


def test_timestamp_and_rdns_fallbacks(tmp_path):
    props = ('<tag name="host-ip">10.0.0.1</tag><tag name="HOST_START_TIMESTAMP">1796112000</tag>'
             '<tag name="host-rdns">db01.corp.local</tag>')
    h = list(iter_hosts(_write(tmp_path, HEAD + _host(props) + TAIL)))[0]
    assert h.scan_start == datetime(2026, 12, 1, 8, 0)
    assert h.fqdn == "db01.corp.local"


def test_rdns_that_is_an_ip_is_not_a_name(tmp_path):
    props = '<tag name="host-ip">10.0.0.1</tag><tag name="host-rdns">10.0.0.1</tag>'
    assert list(iter_hosts(_write(tmp_path, HEAD + _host(props) + TAIL)))[0].fqdn is None


def test_old_stored_findings_without_new_fields_still_load():
    from nessus_report.engine.models import Finding

    f = Finding.from_dict({"plugin_id": 1, "plugin_name": "n", "family": "f", "severity": 2,
                           "port": 0, "protocol": "tcp", "svc_name": "g", "cvss3_base": 4.0})
    assert f.cvss4_base is None and f.best_cvss == (4.0, "CVSS v3")
