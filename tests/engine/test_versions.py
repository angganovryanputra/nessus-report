from nessus_report.engine.versions import parse_should_be, rpm_name

POLKIT = """
Remote package installed : polkit-0.115-11.0.1.el8
Should be                : polkit-0.115-13.0.1.el8_5.1

  Remote package installed : polkit-libs-0.115-11.0.1.el8
  Should be                : polkit-libs-0.115-13.0.1.el8_5.1
"""


def test_parse_should_be():
    assert parse_should_be(POLKIT) == [
        ("polkit-0.115-11.0.1.el8", "polkit-0.115-13.0.1.el8_5.1"),
        ("polkit-libs-0.115-11.0.1.el8", "polkit-libs-0.115-13.0.1.el8_5.1"),
    ]


def test_parse_empty():
    assert parse_should_be("") == []
    assert parse_should_be("nothing here") == []


def test_rpm_name():
    assert rpm_name("polkit-libs-0.115-11.0.1.el8") == "polkit-libs"
    assert rpm_name("kernel-uek-5.4.17-2102.201.3.el8uek") == "kernel-uek"
