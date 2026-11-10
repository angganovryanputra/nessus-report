import os
from datetime import date, datetime
from pathlib import Path

import pytest

from nessus_report.engine.analytics import build_summary
from nessus_report.engine.models import Finding, HostData
from nessus_report.engine.parser import iter_hosts

GOLDEN = os.environ.get("NESSUS_GOLDEN_FIXTURE")


def F(pid, sev=2, **kw):
    kw.setdefault("port", 0)
    kw.setdefault("svc_name", "general")
    return Finding(plugin_id=pid, plugin_name=f"P{pid}", family="F", severity=sev,
                   protocol="tcp", **kw)


def host(findings, services=(), start=datetime(2026, 11, 9, 10, 0)):
    return HostData(name="h", ip="1.1.1.1", scan_start=start,
                    findings=list(findings), services=list(services))


def test_synthetic_basics():
    h = host([
        F(1, 4, vpr=9.0, cvss3_base=9.8, epss=0.5, exploit_available=True,
          age_of_vuln="730 days +", patch_pub_date=date(2026, 11, 4), exploit_maturity="High",
          cves=["CVE-1", "CVE-2"]),
        F(2, 3, vpr=None, cvss3_base=None, epss=None, age_of_vuln="0 - 7 days",
          patch_pub_date=date(2026, 11, 9), cves=["CVE-2"], exploit_maturity="Proof-of-Concept"),
        F(3, 2, epss=0.1, age_of_vuln=None, kev_date=date(2025, 1, 1)),
    ], services=[
        F(10, 0, port=443, svc_name="www"), F(11, 0, port=443, svc_name="www"),
        F(12, 0, port=22, svc_name="ssh"), F(13, 0, port=0),
    ])
    s = build_summary(h, date(2026, 11, 9))
    assert s.severity_counts == {1: 0, 2: 1, 3: 1, 4: 1}
    assert s.total == 3 and s.unique_cves == 2
    assert s.indicators == {"total": 3, "exploit": 1, "epss_gt_10": 1, "kev": 1,
                            "malware": 0, "metasploit": 0}
    assert dict(s.age_buckets)["> 2 yr"] == 1 and dict(s.age_buckets)["0–7 d"] == 1
    assert [l for l, _ in s.age_buckets][0] == "0–7 d" and len(s.age_buckets) == 7
    assert s.older_than_year == 1
    assert s.median_patch_age_days == 5  # sorted [0, 5], index 1
    assert s.cvss_bins == {9: 1}
    assert [f.plugin_id for f in s.top_priorities] == [1]
    assert s.services == [(22, "tcp", "ssh"), (443, "tcp", "www")]
    assert s.maturity == {"Unproven": 0, "PoC": 1, "Functional": 0, "High": 1}


def test_no_patch_dates_median_none():
    s = build_summary(host([F(1)]), date(2026, 11, 9))
    assert s.median_patch_age_days is None


@pytest.mark.skipif(not GOLDEN, reason="NESSUS_GOLDEN_FIXTURE not set")
def test_golden():
    h = next(x for x in iter_hosts(Path(GOLDEN)) if x.ip == "10.0.10.30")
    s = build_summary(h, h.scan_start.date())
    assert s.severity_counts == {1: 11, 2: 215, 3: 567, 4: 133}
    assert s.unique_cves == 3973
    assert s.indicators == {"total": 926, "exploit": 406, "epss_gt_10": 106,
                            "kev": 51, "malware": 31, "metasploit": 17}
    ab = dict(s.age_buckets)
    for k, v in {"7–30 d": 17, "1–2 mo": 40, "2–6 mo": 111, "6–12 mo": 91,
                 "1–2 yr": 130, "> 2 yr": 536}.items():
        assert ab[k] == v
    assert s.older_than_year == 666
    assert s.median_patch_age_days == 852
    assert {k: v for k, v in s.cvss_bins.items() if v} == {
        2: 2, 3: 9, 4: 20, 5: 101, 6: 94, 7: 374, 8: 193, 9: 126, 10: 7}
    assert s.maturity == {"Unproven": 562, "PoC": 292, "Functional": 35, "High": 36}
    assert len(s.services) == 13
    assert [len(g.findings) for g in s.top_packages][:5] == [104, 79, 32, 26, 22]
    assert len(s.top_priorities) == 6
