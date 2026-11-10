from nessus_report.engine.remediation import os_family, remediation_command


def test_os_family():
    assert os_family("Oracle Linux 8") == "rhel"
    assert os_family("Red Hat Enterprise Linux 7") == "rhel"
    assert os_family("CentOS Linux 7") == "rhel"
    assert os_family("Rocky Linux 9") == "rhel"
    assert os_family("Ubuntu 20.04") == "debian"
    assert os_family("Debian 11") == "debian"
    assert os_family("Microsoft Windows Server 2019") == "windows"
    assert os_family(None) == "other"
    assert os_family("FreeBSD") == "other"


def test_commands():
    assert remediation_command("rhel", ["polkit", "polkit-libs"], False) == "sudo dnf update polkit polkit-libs"
    assert remediation_command("rhel", ["kernel-uek"], True) == "sudo dnf update kernel-uek && sudo reboot"
    assert remediation_command("debian", ["openssl"], False) == "sudo apt-get install --only-upgrade openssl"
    assert remediation_command("debian", ["linux-image"], True).endswith(" && sudo reboot")
    assert remediation_command("windows", ["x"], False) is None
    assert remediation_command("other", ["x"], False) is None
