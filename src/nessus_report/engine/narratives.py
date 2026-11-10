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


def indicators_text(s: HostSummary) -> str:
    i = s.indicators
    t = f"Of {fmt_int(i['total'])} findings, {fmt_int(i['exploit'])} have a publicly available exploit"
    if i["kev"]:
        t += (f" and {fmt_int(i['kev'])} are listed in the CISA Known Exploited Vulnerabilities "
              "(KEV) catalog, indicating active exploitation in the wild.")
    else:
        t += ". No findings on this host are listed in the CISA KEV catalog."
    return t + " Each indicator is counted independently."


def age_text(s: HostSummary) -> str:
    n = s.older_than_year
    t = f"{fmt_int(n)} findings ({_share(n, s.total)}) were published more than one year ago."
    if s.median_patch_age_days is not None:
        t += (" The median age of available but unapplied patches is "
              f"{fmt_int(s.median_patch_age_days)} days.")
    return t


def cvss_text(s: HostSummary) -> str:
    if not s.cvss_bins:
        return "No CVSS scores are available for this host."
    top = max(s.cvss_bins, key=lambda b: (s.cvss_bins[b], b))
    rng = "10.0" if top == 10 else f"{top}.0–{top}.9"
    high = s.cvss_bins.get(9, 0) + s.cvss_bins.get(10, 0)
    return (f"Most findings fall within the {rng} range ({fmt_int(s.cvss_bins[top])} findings), "
            f"and {fmt_int(high)} findings score 9.0 or higher.")


def priorities_text(s: HostSummary) -> str:
    n = len(s.top_priorities)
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
    return (f"Updating the {number_word(n)} {_plural(n, 'package', 'packages')} below resolves "
            f"{fmt_int(resolved)} of {fmt_int(s.total)} findings ({_share(resolved, s.total)}). "
            f"Updating the {first.title} alone resolves {fmt_int(len(first.findings))} findings "
            f"covering {fmt_int(len(first.unique_cves))} CVEs.")


def services_text(s: HostSummary) -> str:
    n = len(s.services)
    return f"Nessus detected {fmt_int(n)} open {_plural(n, 'port', 'ports')} on this host."


def maturity_text(s: HostSummary) -> str:
    n = s.maturity["Functional"] + s.maturity["High"]
    return f"{fmt_int(n)} findings have an exploit rated Functional or High maturity."
