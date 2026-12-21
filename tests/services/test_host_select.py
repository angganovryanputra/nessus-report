import ipaddress
from types import SimpleNamespace

from nessus_report.db.models import Host
from nessus_report.services.host_select import (
    filter_hosts,
    match_hosts,
    parse_ip_spec,
    severity_counts,
)

SPEC = "10.0.0.1\n\n10.0.0.5-10.0.0.7\n10.0.1.0/30\nfe80::1\nnot-an-ip\n10.0.0.9-10.0.0.8"


def _h(i, ip, fqdn=None, server=None, counts=None, ok=True):
    return Host(id=i, ip=ip, fqdn=fqdn, server_name=server, sev_counts=counts, validation_ok=ok)


def test_parse_ip_spec_mixed():
    nets, bad = parse_ip_spec(SPEC)
    assert bad == ["not-an-ip", "10.0.0.9-10.0.0.8"]
    assert any(ipaddress.ip_address("10.0.0.6") in n for n in nets)
    assert any(ipaddress.ip_address("fe80::1") in n for n in nets)
    assert any(ipaddress.ip_address("10.0.1.3") in n for n in nets)


def test_parse_ip_spec_mixed_version_range_is_bad():
    nets, bad = parse_ip_spec("10.0.0.1-fe80::1\n10.0.0.1/33")
    assert nets == [] and bad == ["10.0.0.1-fe80::1", "10.0.0.1/33"]


def test_match_hosts_ignores_hostname_ips():
    nets, _ = parse_ip_spec(SPEC)
    hosts = [_h(1, "web01"), _h(2, "10.0.0.6"), _h(3, "10.0.0.8"), _h(4, "fe80::1")]
    assert match_hosts(hosts, nets) == {2, 4}


def test_filter_hosts_q_case_insensitive_on_fqdn_and_server_name():
    hosts = [_h(1, "10.0.0.1", fqdn="Web.Example.com"), _h(2, "10.0.0.2", server="DB-01"),
             _h(3, "10.0.0.3")]
    assert [h.id for h in filter_hosts(hosts, "web", None, None)] == [1]
    assert [h.id for h in filter_hosts(hosts, "db-0", None, None)] == [2]
    assert [h.id for h in filter_hosts(hosts, "10.0.0.3", None, None)] == [3]
    assert len(filter_hosts(hosts, "", None, None)) == 3


def test_filter_hosts_min_sev_uses_counts_and_skips_unknown():
    hosts = [_h(1, "a", counts={"4": 1, "3": 0, "2": 0}), _h(2, "b", counts={"4": 0, "3": 2, "2": 0}),
             _h(3, "c", counts={"4": 0, "3": 0, "2": 5}), _h(4, "d", counts=None)]
    assert [h.id for h in filter_hosts(hosts, "", 4, None)] == [1]
    assert [h.id for h in filter_hosts(hosts, "", 3, None)] == [1, 2]


def test_filter_hosts_valid():
    hosts = [_h(1, "a", ok=True), _h(2, "b", ok=False)]
    assert [h.id for h in filter_hosts(hosts, "", None, "ok")] == [1]
    assert [h.id for h in filter_hosts(hosts, "", None, "failed")] == [2]
    assert len(filter_hosts(hosts, "", None, "bogus")) == 2


def test_severity_counts():
    hd = SimpleNamespace(findings=[SimpleNamespace(severity=v) for v in (4, 3, 3, 0)])
    assert severity_counts(hd) == {"4": 1, "3": 2, "2": 0}
