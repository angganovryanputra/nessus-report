from __future__ import annotations

import shlex
from typing import Literal

Family = Literal["rhel", "debian", "suse", "windows", "other"]

_RHEL = ("oracle", "red hat", "redhat", "centos", "rocky", "alma", "fedora")
_DEBIAN = ("ubuntu", "debian")
_SUSE = ("suse", "opensuse", "sles")


def os_family(os: str | None) -> Family:
    s = (os or "").lower()
    if not s:
        return "other"
    if any(k in s for k in _RHEL):
        return "rhel"
    if any(k in s for k in _DEBIAN):
        return "debian"
    if any(k in s for k in _SUSE):
        return "suse"
    if "windows" in s:
        return "windows"
    return "other"


def remediation_command(family: str, packages: list[str], kernel: bool) -> str | None:
    clean = [shlex.quote(p) for p in packages if p]
    pkgs = " ".join(clean)
    if not pkgs:
        return None
    if family == "rhel":
        cmd = f"sudo dnf update {pkgs}"
    elif family == "debian":
        cmd = f"sudo apt-get install --only-upgrade {pkgs}"
    elif family == "suse":
        cmd = f"sudo zypper up {pkgs}"
    else:
        return None
    return cmd + " && sudo reboot" if kernel else cmd
