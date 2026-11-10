from __future__ import annotations

import re

_PAIR = re.compile(
    r"Remote package installed\s*:\s*(?P<cur>\S+)[ \t]*\r?\n\s*Should be\s*:\s*(?P<fix>\S+)"
)


def parse_should_be(plugin_output: str) -> list[tuple[str, str]]:
    return [(m["cur"], m["fix"]) for m in _PAIR.finditer(plugin_output or "")]


def rpm_name(nevra: str) -> str:
    parts = nevra.split("-")
    return "-".join(parts[:-2]) if len(parts) > 2 else nevra
