from datetime import date

import pytest

from nessus_report.engine.grouping import FindingGroup, group_findings, package_key
from nessus_report.engine.models import Finding


def F(pid, name=None, sev=2, **kw):
    return Finding(plugin_id=pid, plugin_name=name or f"P{pid}", family="F",
                   severity=sev, port=0, protocol="tcp", svc_name="general", **kw)


@pytest.mark.parametrize("name,expected", [
    ("Oracle Linux 8 : polkit (ELSA-2022-0267)", "polkit"),
    ("Oracle Linux 7 / 8 : Unbreakable Enterprise kernel (ELSA-2026-500573)", "Unbreakable Enterprise kernel"),
    ("Ubuntu 20.04 LTS : OpenSSL vulnerabilities (USN-6188-1)", "OpenSSL vulnerabilities"),
    ("SSL Certificate Cannot Be Trusted", None),
    ("KB5034441: Windows 10 Security Update", None),
])
def test_package_key(name, expected):
    assert package_key(name) == expected


def test_every_finding_in_exactly_one_group():
    fs = [
        F(1, "Oracle Linux 8 : polkit (ELSA-2022-0267)"),
        F(2, "Oracle Linux 8 : polkit (ELSA-2023-0001)"),
        F(3, "Ubuntu 20.04 LTS : OpenSSL vulnerabilities (USN-6188-1)"),
        F(4, "SSL Certificate Cannot Be Trusted"),
        F(5, "KB5034441: Windows 10 Security Update"),
        F(6, "Weird : thing (UNKNOWN-1)"),
    ]
    groups = group_findings(fs)
    assert sum(len(g.findings) for g in groups) == 6
    ids = [id(f) for g in groups for f in g.findings]
    assert len(ids) == len(set(ids)) and set(ids) == {id(f) for f in fs}
    keys = {g.key for g in groups}
    assert "pkg:polkit" in keys and "plugin:4" in keys and "plugin:6" in keys
    g4 = next(g for g in groups if g.key == "plugin:4")
    assert g4.title == "SSL Certificate Cannot Be Trusted" and not g4.is_package


def test_sort_order():
    a = F(1, "Oracle Linux 8 : a (ELSA-1)", vpr=5.0)
    b = F(2, "Plain", sev=4)
    groups = group_findings([b, a])
    assert [g.key for g in groups] == ["pkg:a", "plugin:2"]


def test_latest_advisory():
    old = F(10, "Oracle Linux 8 : x (ELSA-1)", patch_pub_date=date(2024, 6, 20))
    new = F(9, "Oracle Linux 8 : x (ELSA-2)", patch_pub_date=date(2026, 11, 2))
    g = group_findings([old, new])[0]
    assert g.latest is new


def test_latest_tie_and_none():
    a = F(1, "Oracle Linux 8 : x (ELSA-1)")
    b = F(2, "Oracle Linux 8 : x (ELSA-2)")
    assert group_findings([a, b])[0].latest is b


def test_aggregates():
    a = F(1, "Oracle Linux 8 : x (ELSA-1)", sev=4, vpr=9.0, cves=["C1", "C2"], kev_date=date(2022, 1, 1),
          metasploit=True, exploit_available=True)
    b = F(2, "Oracle Linux 8 : x (ELSA-2)", sev=3, vpr=6.0, cves=["C2", "C3"], malware=True)
    g = group_findings([a, b])[0]
    assert g.max_severity == 4 and g.max_vpr == 9.0
    assert g.unique_cves == {"C1", "C2", "C3"}
    assert (g.kev_count, g.metasploit_count, g.malware_count, g.exploit_count) == (1, 1, 1, 1)
    assert g.severity_counts == {4: 1, 3: 1}
    assert g.is_package and g.title == "x"


def test_golden(golden_host, golden):
    exp = golden["groups"]
    host = golden_host
    groups = group_findings(host.findings)
    assert sum(len(g.findings) for g in groups) == len(host.findings)
    assert len(groups) == exp["count"]
    assert groups[0].key == exp["first_key"] and groups[0].max_vpr == exp["first_max_vpr"]
    kexp = exp["kernel"]
    kernel = [g for g in groups if g.key == kexp["key"]]
    assert len(kernel) == 1
    k = kernel[0]
    assert len(k.findings) == kexp["findings"]
    assert len(k.unique_cves) == kexp["unique_cves"]
    assert k.kev_count == kexp["kev"] and k.metasploit_count == kexp["metasploit"]
    dist = {}
    for g in groups:
        dist[g.max_severity] = dist.get(g.max_severity, 0) + 1
    assert dist == exp["max_severity_dist"]
