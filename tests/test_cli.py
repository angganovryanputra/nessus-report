from pathlib import Path

import pytest
import typer
from pypdf import PdfReader
from typer.testing import CliRunner

from nessus_report import cli
from nessus_report.cli import app

runner = CliRunner()


def _host(ip):
    return {"name": ip, "props": {"host-ip": ip, "operating-system": "Oracle Linux 8.4",
                                   "HOST_START": "Mon Nov  9 13:56:00 2026"},
            "items": [{"plugin_id": 1, "plugin_name": "Oracle Linux 8 : polkit (ELSA-1)",
                       "family": "Oracle Linux Local Security Checks", "severity": 3,
                       "solution": "Update polkit."}]}


def _text(p: Path, page=0) -> str:
    return PdfReader(str(p)).pages[page].extract_text()


def test_generate_two_hosts(write_nessus, tmp_path):
    f = write_nessus([_host("10.0.0.1"), _host("10.0.0.2")])
    out = tmp_path / "out"
    res = runner.invoke(app, ["generate", str(f), "--out", str(out), "--client-name", "ACME"])
    assert res.exit_code == 0, res.output
    pdfs = sorted(out.glob("*.pdf"))
    assert len(pdfs) == 2
    for p in pdfs:
        assert p.read_bytes().startswith(b"%PDF")
        t = _text(p)
        flat = " ".join(t.split())  # the cover title wraps over two lines
        assert p.stem in t and "Vulnerability Assessment Report" in flat
    assert res.output.count("OK ") == 2


def test_names_csv_and_hosts_filter(write_nessus, tmp_path):
    f = write_nessus([_host("10.0.0.1"), _host("10.0.0.2")])
    names = tmp_path / "n.csv"
    names.write_text("ip,name\n10.0.0.2,web 01\n", encoding="utf-8")
    out = tmp_path / "out"
    res = runner.invoke(app, ["generate", str(f), "--out", str(out), "--hosts", "10.0.0.2",
                              "--names", str(names)])
    assert res.exit_code == 0, res.output
    assert [p.name for p in out.glob("*.pdf")] == ["10.0.0.2_web-01.pdf"]


def test_failed_validation_no_pdf_exit_1(write_nessus, tmp_path, monkeypatch):
    from nessus_report.engine.validate import ValidationResult
    monkeypatch.setattr(cli, "reconcile", lambda h, s: ValidationResult(False, ["boom"]))
    f = write_nessus([_host("10.0.0.1")])
    out = tmp_path / "out"
    res = runner.invoke(app, ["generate", str(f), "--out", str(out)])
    assert res.exit_code == 1
    assert "FAIL 10.0.0.1" in res.output and "boom" in res.output
    assert not list(out.glob("*.pdf"))


def test_parse_error_exit_2(tmp_path):
    bad = tmp_path / "bad.nessus"
    bad.write_text('<NessusClientData_v2><Report name="t"><ReportHost name="1.1.1.1">'
                   '<ReportItem port="0" svc_name="g" protocol="tcp" severity="x" pluginID="1" '
                   'pluginName="n" pluginFamily="f"/></ReportHost></Report></NessusClientData_v2>')
    res = runner.invoke(app, ["generate", str(bad), "--out", str(tmp_path / "o")])
    assert res.exit_code == 2
    assert "Traceback" not in res.output


def test_logo_to_data_uri(tmp_path):
    from PIL import Image

    png = tmp_path / "l.png"
    Image.new("RGBA", (40, 20), (10, 20, 30, 255)).save(png)
    uri = cli.logo_data_uri(png)
    assert uri.startswith("data:image/png;base64,")
    bad = tmp_path / "l.svg"
    bad.write_text("<svg/>")
    with pytest.raises(typer.BadParameter):
        cli.logo_data_uri(bad)
    fake = tmp_path / "fake.png"
    fake.write_bytes(b"\x89PNG\r\n\x1a\nxx")  # PNG magic but not a decodable image
    with pytest.raises(typer.BadParameter):
        cli.logo_data_uri(fake)


def test_golden_host(tmp_path, golden):
    ip = golden["host"]["ip"]
    res = runner.invoke(app, ["generate", str(golden["fixture"]), "--out", str(tmp_path),
                              "--hosts", ip])
    assert res.exit_code == 0, res.output
    (pdf,) = tmp_path.glob(f"{ip}*.pdf")
    text = "\n".join(p.extract_text() for p in PdfReader(str(pdf)).pages)
    for needle in golden["pdf_needles"]:
        assert needle in text


def test_footer_on_body_not_cover(write_nessus, tmp_path):
    f = write_nessus([_host("10.0.0.1")])
    out = tmp_path / "o"
    res = runner.invoke(app, ["generate", str(f), "--out", str(out), "--classification", "Secret"])
    assert res.exit_code == 0, res.output
    (pdf,) = out.glob("*.pdf")
    # the cover design itself prints the classification line; the page footer must be absent
    assert "Page 1 of" not in _text(pdf, 0) and "Page" not in _text(pdf, 0).split("only")[-1]
    t2 = _text(pdf, 1)
    assert "Secret \u2014 intended recipient only" in t2 and "Page 1 of" in t2


def test_generate_accepts_brand_color_and_rejects_invalid(write_nessus, tmp_path):
    f = write_nessus([_host("10.0.0.1")])
    ok = runner.invoke(app, ["generate", str(f), "--out", str(tmp_path / "o"), "--client-name", "ACME",
                             "--cover", "H", "--brand-color", "#224466"])
    assert ok.exit_code == 0, ok.output
    bad = runner.invoke(app, ["generate", str(f), "--out", str(tmp_path / "o2"), "--brand-color", "invalid"])
    assert bad.exit_code != 0
    assert not list((tmp_path / "o2").glob("*.pdf"))
