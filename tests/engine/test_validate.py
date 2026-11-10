import os
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest

from nessus_report.engine.analytics import build_summary
from nessus_report.engine.grouping import FindingGroup
from nessus_report.engine.models import Finding, HostData
from nessus_report.engine.parser import iter_hosts
from nessus_report.engine.validate import ValidationResult, reconcile

GOLDEN = os.environ.get("NESSUS_GOLDEN_FIXTURE")


def F(pid, sev=2):
    return Finding(plugin_id=pid, plugin_name=f"P{pid}", family="F", severity=sev,
                   port=0, protocol="tcp", svc_name="general")


def make_host():
    fs = [F(1, 4), F(2, 4), F(3, 2), F(4, 1)]
    sv = [F(9, 0)]
    return HostData(name="h", ip="1.1.1.1", scan_start=datetime(2026, 11, 9),
                    findings=fs, services=sv, raw_counts={0: 1, 1: 1, 2: 1, 4: 2})


def test_ok_synthetic_missing_key_is_zero():
    h = make_host()
    r = reconcile(h, build_summary(h))
    assert r == ValidationResult(ok=True, errors=[])


def test_tampered_raw_counts():
    h = make_host()
    s = build_summary(h)
    bad = replace(h, raw_counts={**h.raw_counts, 4: 3})
    r = reconcile(bad, s)
    assert not r.ok
    assert any("severity 4: xml=3, parsed=2" in e for e in r.errors)


def test_tampered_services_count():
    h = make_host()
    r = reconcile(replace(h, raw_counts={**h.raw_counts, 0: 5}), build_summary(h))
    assert not r.ok and any("severity 0" in e for e in r.errors)


def test_dropped_finding_from_group_names_key():
    h = make_host()
    s = build_summary(h)
    g = s.groups[0]
    g2 = FindingGroup(g.key, g.title, g.is_package, g.findings[:-1])
    bad = replace(s, groups=[g2] + s.groups[1:])
    r = reconcile(h, bad)
    assert not r.ok
    assert any("not in any group" in e and g.key in e for e in r.errors)
    assert any("group sizes" in e for e in r.errors)


def test_duplicate_in_group_names_key():
    h = make_host()
    s = build_summary(h)
    g = s.groups[0]
    g2 = FindingGroup(g.key, g.title, g.is_package, g.findings + [g.findings[0]])
    r = reconcile(h, replace(s, groups=[g2] + s.groups[1:]))
    assert not r.ok
    assert any(g.key in e and "more than once" in e for e in r.errors)


def test_tampered_summary_counts_and_total():
    h = make_host()
    s = build_summary(h)
    r = reconcile(h, replace(s, severity_counts={**s.severity_counts, 4: 0}, total=99))
    assert not r.ok
    assert any("summary severity 4" in e for e in r.errors)
    assert any("summary total" in e for e in r.errors)


@pytest.mark.skipif(not GOLDEN, reason="NESSUS_GOLDEN_FIXTURE not set")
def test_golden_all_hosts_reconcile():
    n = 0
    for h in iter_hosts(Path(GOLDEN)):
        r = reconcile(h, build_summary(h))
        assert r.ok, (h.ip, r.errors)
        n += 1
    assert n >= 1


@pytest.mark.skipif(not GOLDEN, reason="NESSUS_GOLDEN_FIXTURE not set")
def test_golden_host_tampered_group():
    h = next(x for x in iter_hosts(Path(GOLDEN)) if x.ip == "10.0.10.30")
    s = build_summary(h)
    assert reconcile(h, s).ok
    g = s.groups[0]
    g2 = FindingGroup(g.key, g.title, g.is_package, g.findings[1:])
    r = reconcile(h, replace(s, groups=[g2] + s.groups[1:]))
    assert not r.ok
