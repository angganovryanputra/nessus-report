from datetime import date, datetime

from nessus_report.engine.models import Finding, HostData
from nessus_report.engine.retest import compare

INITIAL_DATE = date(2026, 5, 4)


def _f(pid, name, sev, port=0, **kw):
    return Finding(plugin_id=pid, plugin_name=name, family="Oracle Linux Local Security Checks",
                   severity=sev, port=port, protocol="tcp", svc_name="general", **kw)


POLKIT = _f(157122, "Oracle Linux 8 : polkit (ELSA-2022-0267)", 3, vpr=9.7,
            kev_date=date(2022, 7, 18))
KERNEL_A = _f(200001, "Oracle Linux 8 : Unbreakable Enterprise kernel (ELSA-2024-12271)", 4,
              vpr=9.6, patch_pub_date=date(2024, 5, 1))
KERNEL_B = _f(200002, "Oracle Linux 8 : Unbreakable Enterprise kernel (ELSA-2022-9709)", 3,
              vpr=9.6, patch_pub_date=date(2022, 8, 1))
SSL = _f(51192, "SSL Certificate Cannot Be Trusted", 3, port=443, vpr=5.0)
# New in the retest: one advisory published after the initial scan, one older.
NEW_AFTER = _f(400001, "Oracle Linux 8 : openssl (ELSA-2026-5555)", 4, vpr=9.0,
               vuln_pub_date=date(2026, 8, 1), plugin_pub_date=date(2026, 8, 3))
NEW_OLDER = _f(400002, "Apache HTTP Server Version Disclosure", 3, port=80,
               vuln_pub_date=date(2019, 1, 1), plugin_pub_date=date(2019, 2, 1))


def initial_host() -> HostData:
    return HostData(name="10.1.1.5", ip="10.1.1.5", scan_start=datetime(2026, 5, 4, 9, 0),
                    findings=[POLKIT, KERNEL_A, KERNEL_B, SSL])


def retest_host() -> HostData:
    # Kernel ELSA-2024-12271 still present (current evidence), ELSA-2022-9709 fixed,
    # polkit fixed, SSL unchanged.
    return HostData(name="10.1.1.5", ip="10.1.1.5", scan_start=datetime(2026, 11, 9, 13, 56),
                    findings=[KERNEL_A, SSL, NEW_AFTER, NEW_OLDER])


def _by_title(res):
    return {s.group.title: s for s in res.statuses}


def test_group_statuses():
    res = compare(initial_host(), retest_host(), INITIAL_DATE)
    st = _by_title(res)
    kernel = st["Unbreakable Enterprise kernel"]
    assert (kernel.status, kernel.fixed, kernel.total) == ("partial", 1, 2)
    assert [f.plugin_id for f in kernel.remaining] == [200001]
    polkit = st["polkit"]
    assert (polkit.status, polkit.fixed, polkit.total, polkit.remaining) == ("fixed", 1, 1, [])
    ssl = st["SSL Certificate Cannot Be Trusted"]
    assert (ssl.status, ssl.fixed, ssl.total) == ("open", 0, 1)


def test_status_order_follows_initial_report():
    from nessus_report.engine.grouping import group_findings
    res = compare(initial_host(), retest_host(), INITIAL_DATE)
    assert [s.group.key for s in res.statuses] == \
        [g.key for g in group_findings(initial_host().findings)]


def test_new_findings_split_by_publication_date():
    res = compare(initial_host(), retest_host(), INITIAL_DATE)
    reasons = {n.finding.plugin_id: n.reason for n in res.new}
    assert reasons == {400001: "published_after", 400002: "not_detected"}


def test_new_falls_back_to_plugin_pub_date_and_handles_missing_dates():
    late_plugin = _f(400003, "Some Check", 3, plugin_pub_date=date(2026, 6, 1))
    undated = _f(400004, "Other Check", 3)
    same_day = _f(400005, "Same Day Check", 3, vuln_pub_date=INITIAL_DATE)
    rt = retest_host()
    rt.findings = [late_plugin, undated, same_day]
    reasons = {n.finding.plugin_id: n.reason for n in compare(initial_host(), rt,
                                                                 INITIAL_DATE).new}
    assert reasons == {400003: "published_after", 400004: "not_detected",
                       400005: "not_detected"}


def test_counts_kev_and_remediated_pct():
    res = compare(initial_host(), retest_host(), INITIAL_DATE)
    assert res.initial_counts == {4: 1, 3: 3, 2: 0, 1: 0}
    assert res.retest_counts == {4: 2, 3: 2, 2: 0, 1: 0}
    assert (res.initial_kev, res.retest_kev) == (1, 0)
    assert res.remediated_pct == 50.0  # 2 of 4 initial findings fixed


def test_zero_initial_findings_does_not_divide_by_zero():
    empty = HostData(name="x", ip="10.1.1.5")
    res = compare(empty, retest_host(), INITIAL_DATE)
    assert res.statuses == [] and res.remediated_pct == 100.0
    assert len(res.new) == 4


def test_remediated_text_never_rounds_to_100_while_findings_remain():
    from nessus_report.engine.grouping import FindingGroup
    from nessus_report.engine.render.views_retest import _texts
    from nessus_report.engine.retest import GroupStatus, RetestResult
    g = FindingGroup("plugin:1", "x", False, [SSL] * 2000)
    st = GroupStatus(g, "partial", 1999, 2000, [SSL])
    res = RetestResult([st], [], {}, {}, 0, 0, 1999 * 100 / 2000, INITIAL_DATE)
    assert _texts(res, "4 May 2026")[0] == "99% of initial findings have been remediated."
    assert res.remediated_pct == 99.95  # the stored value stays unrounded
    low = RetestResult([GroupStatus(g, "partial", 1, 2000, [SSL])], [], {}, {}, 0, 0,
                       100 / 2000, INITIAL_DATE)
    assert _texts(low, "4 May 2026")[0] == "1% of initial findings have been remediated."
    none = RetestResult([GroupStatus(g, "open", 0, 2000, [SSL])], [], {}, {}, 0, 0, 0.0,
                        INITIAL_DATE)
    assert _texts(none, "4 May 2026")[0] == "0% of initial findings have been remediated."


def test_initial_scan_datetime_is_normalised_to_date():
    from datetime import datetime as dt
    rt = retest_host()
    same_day = _f(400005, "Same Day Check", 3, vuln_pub_date=INITIAL_DATE)
    rt.findings = [same_day, NEW_AFTER]
    res = compare(initial_host(), rt, dt(2026, 5, 4, 9, 0))
    assert {n.finding.plugin_id: n.reason for n in res.new} ==         {400005: "not_detected", 400001: "published_after"}
    assert res.initial_scan_date == INITIAL_DATE and type(res.initial_scan_date) is date


def test_duplicate_match_keys_are_paired_as_a_multiset():
    """Duplicate ReportItems (same plugin/port/protocol) on either side pair one to one."""
    dup_a = _f(51192, "SSL Certificate Cannot Be Trusted", 3, port=443, plugin_output="a")
    dup_b = _f(51192, "SSL Certificate Cannot Be Trusted", 3, port=443, plugin_output="b")
    dup_c = _f(51192, "SSL Certificate Cannot Be Trusted", 3, port=443, plugin_output="c")
    initial = HostData(name="h", ip="10.1.1.5", findings=[POLKIT, dup_a, dup_b])

    # Two initial duplicates, one left in the retest: one fixed, one remaining.
    res = compare(initial, HostData(name="h", ip="10.1.1.5", findings=[dup_c]), INITIAL_DATE)
    ssl = _by_title(res)["SSL Certificate Cannot Be Trusted"]
    assert (ssl.status, ssl.fixed, ssl.total) == ("partial", 1, 2)
    assert ssl.remaining == [dup_c]
    assert res.new == []

    # One more duplicate in the retest than initially: the extra one is new, not lost.
    res = compare(initial, HostData(name="h", ip="10.1.1.5",
                                    findings=[dup_a, dup_b, dup_c]), INITIAL_DATE)
    ssl = _by_title(res)["SSL Certificate Cannot Be Trusted"]
    assert (ssl.status, ssl.fixed, ssl.total) == ("open", 0, 2)
    assert ssl.remaining == [dup_a, dup_b]
    assert [n.finding for n in res.new] == [dup_c]
    assert res.initial_total == 3
    assert sum(s.fixed for s in res.statuses) == 1  # polkit only

    # The very same object listed twice on both sides still pairs one to one.
    res = compare(HostData(name="h", ip="1.1.1.1", findings=[SSL, SSL]),
                  HostData(name="h", ip="1.1.1.1", findings=[SSL, SSL, SSL]), INITIAL_DATE)
    assert res.statuses[0].total == 2 and res.statuses[0].fixed == 0
    assert len(res.new) == 1
