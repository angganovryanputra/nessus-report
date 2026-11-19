from datetime import date

import pytest

from nessus_report.services.clients import format_doc_number, validate_doc_pattern

MSG = "Use only {year}, {ticket}, {ip} and {seq} in the document number pattern."


def test_format_doc_number():
    assert format_doc_number("EXC/{year}/{ticket}/{ip}/{seq}", "T-9", "10.0.0.1",
                             date(2026, 11, 19), 7) == "EXC/2026/T-9/10.0.0.1/007"
    assert format_doc_number(None, "T-9", "10.0.0.1", date(2026, 11, 19), 1) == "T-9"
    assert format_doc_number("  ", "T-9", "10.0.0.1", date(2026, 11, 19), 1) == "T-9"


@pytest.mark.parametrize("pattern", ["{client}", "{year:04}", "{", "{ticket!r}", "{}"])
def test_pattern_rejects_unknown_placeholder(pattern):
    assert validate_doc_pattern(pattern) == MSG


def test_pattern_accepts_known():
    assert validate_doc_pattern("VA-{year}-{seq}") is None
