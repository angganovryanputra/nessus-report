from __future__ import annotations

from .analytics import HostSummary

_WORDS = ["one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]


def fmt_int(n: int) -> str:
    return f"{n:,}"


def fmt_pct(x: float) -> str:
    return f"{x:.1f}%"


def number_word(n: int) -> str:
    return _WORDS[n - 1] if 1 <= n <= 10 else str(n)


def _share(part: int, whole: int) -> str:
    return f"{int(part * 100 / whole + 0.5)}%" if whole else "0%"


def _plural(n: int, one: str, many: str) -> str:
    return one if n == 1 else many


def _n(n: int, one: str, many: str) -> str:
    return f"{fmt_int(n)} {_plural(n, one, many)}"


def indicators_text(s: HostSummary) -> str:
    i = s.indicators
    ex, kev = i["exploit"], i["kev"]
    t = (f"Of {_n(i['total'], 'finding', 'findings')}, {fmt_int(ex)} "
         f"{_plural(ex, 'has', 'have')} a publicly available exploit")
    if kev:
        t += (f" and {fmt_int(kev)} {_plural(kev, 'is', 'are')} listed in the CISA Known "
              "Exploited Vulnerabilities (KEV) catalog, indicating active exploitation in the wild.")
    else:
        t += ". No findings on this host are listed in the CISA KEV catalog."
    return t + " Each indicator is counted independently."


def age_text(s: HostSummary) -> str:
    n = s.older_than_year
    t = (f"{_n(n, 'finding', 'findings')} ({_share(n, s.total)}) "
         f"{_plural(n, 'was', 'were')} published more than one year ago.")
    if s.median_patch_age_days is not None:
        d = s.median_patch_age_days
        t += (" The median age of available but unapplied patches is "
              f"{_n(d, 'day', 'days')}.")
    return t


def cvss_text(s: HostSummary) -> str:
    if not s.cvss_bins:
        return "No CVSS scores are available for this host."
    top = max(s.cvss_bins, key=lambda b: (s.cvss_bins[b], b))
    rng = "10.0" if top == 10 else f"{top}.0–{top}.9"
    high = s.cvss_bins.get(9, 0) + s.cvss_bins.get(10, 0)
    return (f"The largest share of findings falls within the {rng} range "
            f"({_n(s.cvss_bins[top], 'finding', 'findings')}), and "
            f"{_n(high, 'finding', 'findings')} {_plural(high, 'scores', 'score')} 9.0 or higher.")


def priorities_text(s: HostSummary) -> str:
    n = len(s.top_priorities)
    if n == 0:
        return "No findings on this host have a Vulnerability Priority Rating (VPR)."
    k = sum(1 for f in s.top_priorities if f.kev_date is not None)
    t = (f"The {number_word(n)} {_plural(n, 'finding', 'findings')} with the highest "
         "Vulnerability Priority Rating (VPR).")
    if k == 0:
        return t + " None are listed in CISA KEV."
    verb = "is" if k == 1 else "are"
    return (t + f" {number_word(k).capitalize()} {verb} listed in CISA KEV and should be "
            "remediated immediately.")


def packages_text(s: HostSummary) -> str:
    if not s.top_packages:
        return "No package updates are required for this host."
    n = len(s.top_packages)
    resolved = sum(len(g.findings) for g in s.top_packages)
    first = s.top_packages[0]
    nf, nc = len(first.findings), len(first.unique_cves)
    return (f"Updating the {number_word(n)} {_plural(n, 'package', 'packages')} below resolves "
            f"{fmt_int(resolved)} of {_n(s.total, 'finding', 'findings')} "
            f"({_share(resolved, s.total)}). "
            f"Updating the {first.title} alone resolves {_n(nf, 'finding', 'findings')} "
            f"covering {_n(nc, 'CVE', 'CVEs')}.")


def services_text(s: HostSummary) -> str:
    n = len({(p, proto) for p, proto, _ in s.services})
    return f"Nessus detected {_n(n, 'open port', 'open ports')} on this host."


def maturity_text(s: HostSummary) -> str:
    n = s.maturity["Functional"] + s.maturity["High"]
    return (f"{_n(n, 'finding', 'findings')} {_plural(n, 'has', 'have')} an exploit "
            "rated Functional or High maturity.")
