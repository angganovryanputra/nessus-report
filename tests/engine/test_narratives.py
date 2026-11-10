import os
from datetime import date, datetime
from pathlib import Path

import pytest

from nessus_report.engine.analytics import build_summary
from nessus_report.engine.models import Finding, HostData
from nessus_report.engine.narratives import (
    age_text, cvss_text, fmt_int, fmt_pct, indicators_text, maturity_text,
    number_word, packages_text, priorities_text, services_text,
)
from nessus_report.engine.parser import iter_hosts

GOLDEN = os.environ.get("NESSUS_GOLDEN_FIXTURE")


def F(pid, sev=2, **kw):
    return Finding(plugin_id=pid, plugin_name=kw.pop("name", f"P{pid}"), family="F",
                   severity=sev, port=0, protocol="tcp", svc_name="general", **kw)


def summ(findings):
    h = HostData(name="h", ip="1.1.1.1", scan_start=datetime(2026, 11, 9), findings=findings)
    return build_summary(h, date(2026, 11, 9))


def test_formatters():
    assert fmt_int(1123) == "1,123"
    assert fmt_pct(94.9) == "94.9%"
    assert number_word(6) == "six" and number_word(10) == "ten" and number_word(11) == "11"


def test_zero_branches():
    s = summ([F(1)])
    assert "No findings on this host are listed in the CISA KEV catalog." in indicators_text(s)
    assert packages_text(summ([])) == "No package updates are required for this host."
    assert "median" not in age_text(s)


def test_priorities_text():
    kev = date(2025, 1, 1)
    fs = [F(i, 4, vpr=9.0 - i / 10, kev_date=kev if i < 3 else None) for i in range(6)]
    assert priorities_text(summ(fs)) == (
        "The six findings with the highest Vulnerability Priority Rating (VPR). "
        "Three are listed in CISA KEV and should be remediated immediately.")
    fs = [F(i, 4, vpr=9.0 - i / 10) for i in range(6)]
    assert priorities_text(summ(fs)).endswith("None are listed in CISA KEV.")


@pytest.mark.skipif(not GOLDEN, reason="NESSUS_GOLDEN_FIXTURE not set")
def test_golden_texts():
    h = next(x for x in iter_hosts(Path(GOLDEN)) if x.ip == "10.0.10.30")
    s = build_summary(h, h.scan_start.date())
    assert indicators_text(s) == (
        "Of 926 findings, 406 have a publicly available exploit and 51 are listed in the "
        "CISA Known Exploited Vulnerabilities (KEV) catalog, indicating active exploitation "
        "in the wild. Each indicator is counted independently.")
    assert age_text(s) == (
        "666 findings (72%) were published more than one year ago. "
        "The median age of available but unapplied patches is 852 days.")
    assert cvss_text(s) == (
        "The largest share of findings falls within the 7.0–7.9 range (374 findings), "
        "and 133 findings score 9.0 or higher.")
    assert maturity_text(s) == "71 findings have an exploit rated Functional or High maturity."
    assert services_text(s) == "Nessus detected 13 open ports on this host."
    assert priorities_text(s).startswith("The six findings with the highest")


@pytest.mark.skipif(not GOLDEN, reason="NESSUS_GOLDEN_FIXTURE not set")
def test_golden_packages_text():
    h = next(x for x in iter_hosts(Path(GOLDEN)) if x.ip == "10.0.10.30")
    s = build_summary(h, h.scan_start.date())
    assert packages_text(s) == (
        "Updating the ten packages below resolves 344 of 926 findings (37%). "
        "Updating the Unbreakable Enterprise kernel alone resolves 104 findings covering 1,123 CVEs.")


def test_no_priorities():
    assert priorities_text(summ([F(1)])) == (
        "No findings on this host have a Vulnerability Priority Rating (VPR).")


def test_singular_grammar():
    s = summ([F(1, 4, vpr=9.0, cvss3_base=9.5, exploit_available=True, exploit_maturity="High",
                kev_date=date(2025, 1, 1), cves=["CVE-1"], age_of_vuln="730 days +",
                patch_pub_date=date(2026, 11, 8), name="Oracle Linux 8 : polkit (ELSA-2022-0267)")])
    assert indicators_text(s) == (
        "Of 1 finding, 1 has a publicly available exploit and 1 is listed in the CISA Known "
        "Exploited Vulnerabilities (KEV) catalog, indicating active exploitation in the wild. "
        "Each indicator is counted independently.")
    assert age_text(s) == (
        "1 finding (100%) was published more than one year ago. "
        "The median age of available but unapplied patches is 1 day.")
    assert cvss_text(s) == (
        "The largest share of findings falls within the 9.0–9.9 range (1 finding), "
        "and 1 finding scores 9.0 or higher.")
    assert maturity_text(s) == "1 finding has an exploit rated Functional or High maturity."
    assert packages_text(s) == (
        "Updating the one package below resolves 1 of 1 finding (100%). "
        "Updating the polkit alone resolves 1 finding covering 1 CVE.")
    assert priorities_text(s).endswith("One is listed in CISA KEV and should be remediated immediately.")


def test_services_count_distinct_port_proto():
    s = summ([])
    s.services = [(80, "tcp", "www"), (80, "tcp", "http"), (53, "udp", "dns")]
    assert services_text(s) == "Nessus detected 2 open ports on this host."
    s.services = [(80, "tcp", "www")]
    assert services_text(s) == "Nessus detected 1 open port on this host."
