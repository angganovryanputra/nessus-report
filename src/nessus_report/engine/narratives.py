from __future__ import annotations

from .analytics import HostSummary

_WORDS = ["one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]
_WORDS_ID = ["satu", "dua", "tiga", "empat", "lima", "enam", "tujuh", "delapan", "sembilan", "sepuluh"]


def fmt_int(n: int) -> str:
    return f"{n:,}"


def fmt_pct(x: float) -> str:
    return f"{x:.1f}%"


def number_word(n: int, lang: str = "en") -> str:
    words = _WORDS_ID if lang == "id" else _WORDS
    return words[n - 1] if 1 <= n <= 10 else str(n)


def _share(part: int, whole: int) -> str:
    return f"{int(part * 100 / whole + 0.5)}%" if whole else "0%"


def _plural(n: int, one: str, many: str) -> str:
    return one if n == 1 else many


def _n(n: int, one: str, many: str) -> str:
    return f"{fmt_int(n)} {_plural(n, one, many)}"


def indicators_text(s: HostSummary, lang: str = "en") -> str:
    i = s.indicators
    ex, kev = i["exploit"], i["kev"]
    if lang == "id":
        t = f"Dari {fmt_int(i['total'])} temuan, {fmt_int(ex)} memiliki public exploit yang tersedia"
        if kev:
            t += (
                f" dan {fmt_int(kev)} terdaftar pada katalog CISA Known Exploited Vulnerabilities "
                "(KEV) yang menandakan eksploitasi aktif."
            )
        else:
            t += ". Tidak ada temuan pada host ini yang terdaftar pada katalog CISA KEV."
        return t + " Setiap indikator dihitung secara independen."
    t = (f"Of {_n(i['total'], 'finding', 'findings')}, {fmt_int(ex)} "
         f"{_plural(ex, 'has', 'have')} a publicly available exploit")
    if kev:
        t += (f" and {fmt_int(kev)} {_plural(kev, 'is', 'are')} listed in the CISA Known "
              "Exploited Vulnerabilities (KEV) catalog, indicating active exploitation in the wild.")
    else:
        t += ". No findings on this host are listed in the CISA KEV catalog."
    return t + " Each indicator is counted independently."


def age_text(s: HostSummary, lang: str = "en") -> str:
    n = s.older_than_year
    if lang == "id":
        t = f"{fmt_int(n)} temuan ({_share(n, s.total)}) dipublikasikan lebih dari satu tahun yang lalu."
        if s.median_patch_age_days is not None:
            t += f" Usia median patch yang tersedia namun belum terpasang adalah {fmt_int(s.median_patch_age_days)} hari."
        return t
    t = (f"{_n(n, 'finding', 'findings')} ({_share(n, s.total)}) "
         f"{_plural(n, 'was', 'were')} published more than one year ago.")
    if s.median_patch_age_days is not None:
        d = s.median_patch_age_days
        t += (" The median age of available but unapplied patches is "
              f"{_n(d, 'day', 'days')}.")
    return t


def cvss_text(s: HostSummary, lang: str = "en") -> str:
    if not s.cvss_bins:
        return (
            "Tidak ada skor CVSS yang tersedia untuk host ini."
            if lang == "id"
            else "No CVSS scores are available for this host."
        )
    top = max(s.cvss_bins, key=lambda b: (s.cvss_bins[b], b))
    rng = "10.0" if top == 10 else f"{top}.0–{top}.9"
    high = s.cvss_bins.get(9, 0) + s.cvss_bins.get(10, 0)
    if lang == "id":
        return (
            f"Porsi temuan terbanyak berada pada rentang {rng} "
            f"({fmt_int(s.cvss_bins[top])} temuan), dan {fmt_int(high)} temuan memiliki skor 9.0 atau lebih tinggi."
        )
    return (f"The largest share of findings falls within the {rng} range "
            f"({_n(s.cvss_bins[top], 'finding', 'findings')}), and "
            f"{_n(high, 'finding', 'findings')} {_plural(high, 'scores', 'score')} 9.0 or higher.")


def priorities_text(s: HostSummary, lang: str = "en", has_fallback: bool = False) -> str:
    n = len(s.top_priorities)
    if n == 0:
        if has_fallback:
            return (
                "Skor VPR tidak tersedia; temuan diurutkan berdasarkan base score CVSS v3 dan severity tertinggi."
                if lang == "id"
                else "VPR scores are unavailable; findings are ranked by highest CVSS v3 base score and severity."
            )
        return (
            "Tidak ada temuan pada host ini yang memiliki skor Vulnerability Priority Rating (VPR)."
            if lang == "id"
            else "No findings on this host have a Vulnerability Priority Rating (VPR)."
        )
    k = sum(1 for f in s.top_priorities if f.kev_date is not None)
    if lang == "id":
        t = f"Berikut adalah {number_word(n, 'id')} temuan dengan skor Vulnerability Priority Rating (VPR) tertinggi."
        if k == 0:
            return t + " Tidak ada yang terdaftar pada katalog CISA KEV."
        return t + f" Sebanyak {number_word(k, 'id')} temuan terdaftar pada katalog CISA KEV dan harus segera diremediasi."
    t = (f"The {number_word(n)} {_plural(n, 'finding', 'findings')} with the highest "
         "Vulnerability Priority Rating (VPR).")
    if k == 0:
        return t + " None are listed in CISA KEV."
    verb = "is" if k == 1 else "are"
    return (t + f" {number_word(k).capitalize()} {verb} listed in CISA KEV and should be "
            "remediated immediately.")


def packages_text(s: HostSummary, lang: str = "en", os_family: str = "other") -> str:
    if not s.top_packages:
        if s.total == 0:
            return (
                "Tidak ada pembaruan paket yang diperlukan untuk host ini."
                if lang == "id"
                else "No package updates are required for this host."
            )
        if os_family == "windows":
            return (
                "Tidak terdapat advisory paket Linux untuk host Windows ini; tinjau Detail Temuan untuk pembaruan OS Windows atau hardening konfigurasi layanan."
                if lang == "id"
                else "No Linux package advisories apply to this Windows host; review Finding Details for OS patches and service hardening."
            )
        return (
            "Temuan tidak dikelompokkan sebagai advisory paket OS; tinjau Detail Temuan untuk langkah remediasi per plugin."
            if lang == "id"
            else "Findings are not grouped under OS package advisories; review Finding Details for per-plugin remediation steps."
        )
    n = len(s.top_packages)
    resolved = sum(len(g.findings) for g in s.top_packages)
    first = s.top_packages[0]
    nf, nc = len(first.findings), len(first.unique_cves)
    if lang == "id":
        return (
            f"Pembaruan {number_word(n, 'id')} paket di bawah ini dapat menyelesaikan "
            f"{fmt_int(resolved)} dari {fmt_int(s.total)} temuan ({_share(resolved, s.total)}). "
            f"Pembaruan paket {first.title} saja menyelesaikan {fmt_int(nf)} temuan yang mencakup {fmt_int(nc)} CVE."
        )
    return (f"Updating the {number_word(n)} {_plural(n, 'package', 'packages')} below resolves "
            f"{fmt_int(resolved)} of {_n(s.total, 'finding', 'findings')} "
            f"({_share(resolved, s.total)}). "
            f"Updating the {first.title} alone resolves {_n(nf, 'finding', 'findings')} "
            f"covering {_n(nc, 'CVE', 'CVEs')}.")


def services_text(s: HostSummary, lang: str = "en") -> str:
    n = len({(p, proto) for p, proto, _ in s.services})
    if lang == "id":
        return f"Nessus mendeteksi {fmt_int(n)} port terbuka pada host ini."
    return f"Nessus detected {_n(n, 'open port', 'open ports')} on this host."


def maturity_text(s: HostSummary, lang: str = "en") -> str:
    n = s.maturity["Functional"] + s.maturity["High"]
    if lang == "id":
        return f"{fmt_int(n)} temuan memiliki exploit dengan tingkat Exploit Maturity Functional atau High."
    return (f"{_n(n, 'finding', 'findings')} {_plural(n, 'has', 'have')} an exploit "
            "rated Functional or High maturity.")


def executive_posture_narrative(
    s: HostSummary,
    credentialed: bool,
    grade: str,
    lang: str = "en",
) -> str:
    """Concise 2-3 sentence executive synthesis for the Summary Posture card."""
    sc = s.severity_counts
    crit, high, med, low = sc.get(4, 0), sc.get(3, 0), sc.get(2, 0), sc.get(1, 0)
    kev = s.indicators.get("kev", 0)
    top_pkg = s.top_packages[0].title if s.top_packages else None
    if lang == "id":
        if s.total == 0:
            base = "Pemindaian tidak menemukan kerentanan tingkat Low hingga Critical pada host ini."
        else:
            base = (
                f"Host ini berada pada tingkat {grade} dengan {fmt_int(s.total)} temuan "
                f"({fmt_int(crit)} Critical, {fmt_int(high)} High, {fmt_int(med)} Medium, "
                f"{fmt_int(low)} Low) yang mencakup {fmt_int(s.unique_cves)} CVE unik."
            )
            if kev:
                base += f" Sebanyak {fmt_int(kev)} temuan tercatat pada katalog CISA KEV dan memerlukan remediasi segera."
            if top_pkg:
                base += f" Prioritas remediasi paling berdampak adalah pembaruan paket {top_pkg}."
        if not credentialed:
            base += " Catatan: Pemindaian dilakukan secara uncredentialed sehingga status patch OS lokal tidak dapat diverifikasi."
        return base

    if s.total == 0:
        base = "No Low through Critical vulnerabilities were detected on this host during the scan."
    else:
        base = (
            f"This host carries a {grade} posture with {_n(s.total, 'finding', 'findings')} "
            f"({fmt_int(crit)} Critical, {fmt_int(high)} High, {fmt_int(med)} Medium, "
            f"{fmt_int(low)} Low) spanning {_n(s.unique_cves, 'unique CVE', 'unique CVEs')}."
        )
        if kev:
            base += (
                f" {fmt_int(kev)} {_plural(kev, 'finding is', 'findings are')} listed in CISA KEV "
                "and require immediate patching."
            )
        if top_pkg:
            base += f" Highest remediation leverage comes from updating {top_pkg}."
    if not credentialed:
        base += " Note: the scan ran uncredentialed, so local OS patch status could not be verified."
    return base
