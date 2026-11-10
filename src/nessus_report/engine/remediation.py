from __future__ import annotations

from typing import Literal

Family = Literal["rhel", "debian", "windows", "other"]

_RHEL = ("oracle", "red hat", "redhat", "centos", "rocky", "alma", "fedora")
_DEBIAN = ("ubuntu", "debian")


def os_family(os: str | None) -> Family:
    s = (os or "").lower()
    if "windows" in s:
        return "windows"
    if any(k in s for k in _RHEL):
        return "rhel"
    if any(k in s for k in _DEBIAN):
        return "debian"
    return "other"


def remediation_command(family: str, packages: list[str], kernel: bool) -> str | None:
    pkgs = " ".join(packages)
    if family == "rhel":
        cmd = f"sudo dnf update {pkgs}"
    elif family == "debian":
        cmd = f"sudo apt-get install --only-upgrade {pkgs}"
    else:
        return None
    return cmd + " && sudo reboot" if kernel else cmd
