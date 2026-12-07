from __future__ import annotations

import re

_PAIR = re.compile(
    r"Remote package installed\s*:\s*(?P<cur>\S+)[ \t]*\r?\n\s*Should be\s*:\s*(?P<fix>\S+)"
)


_DEBIAN_VER = re.compile(r"^([A-Za-z0-9.+:~-]+?)_(?:[0-9]+:)?[0-9][^\s]*$")


def parse_should_be(plugin_output: str) -> list[tuple[str, str]]:
    return [(m["cur"], m["fix"]) for m in _PAIR.finditer(plugin_output or "")]


def pkg_name(raw: str) -> str:
    """Extract base package name from RPM NEVRA or Debian/Ubuntu versioned strings."""
    m = _DEBIAN_VER.match(raw)
    if m and "-" in raw.split("_", 1)[1]:
        return m.group(1)
    parts = raw.split("-")
    return "-".join(parts[:-2]) if len(parts) > 2 else raw


def rpm_name(nevra: str) -> str:
    return pkg_name(nevra)


def is_kernel_package(name: str) -> bool:
    return name.startswith(("kernel", "linux-image", "linux-headers"))
