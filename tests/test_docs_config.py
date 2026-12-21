"""Docs must match the code: settings coverage, help sections, README links and anchors."""

import html
import re
from pathlib import Path

from nessus_report.config import Settings

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
TEMPLATES = ROOT / "src" / "nessus_report" / "web" / "templates"


def _env_keys() -> set[str]:
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    return set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]*)=", text, re.M))


def test_every_setting_is_in_env_example():
    missing = [n.upper() for n in Settings.model_fields if n.upper() not in _env_keys()]
    assert not missing, missing


def test_every_setting_is_in_readme():
    missing = [n.upper() for n in Settings.model_fields if f"`{n.upper()}`" not in README]
    assert not missing, missing


def test_help_pages_have_updates_section():
    for name in ("help_en.html", "help_id.html"):
        text = (TEMPLATES / name).read_text(encoding="utf-8")
        assert 'id="updates"' in text, name
        assert 'href="#updates"' in text, name


def test_readme_links_point_to_existing_files():
    targets = re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", README)
    local = [t for t in targets if not re.match(r"[a-z]+://", t) and not t.startswith("mailto:")]
    assert local
    missing = [t for t in local if not (ROOT / t).exists()]
    assert not missing, missing


def _slug(heading: str) -> str:
    text = html.unescape(heading).strip().lower()
    text = re.sub(r"`", "", text)
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def test_readme_contents_anchors_match_headings():
    body = README.split("## Contents", 1)[1].split("\n## ", 1)[0]
    anchors = re.findall(r"\]\(#([^)]+)\)", body)
    assert len(anchors) >= 15
    slugs = {_slug(m) for m in re.findall(r"^#{2,3} (.+)$", README, re.M)}
    missing = [a for a in anchors if a not in slugs]
    assert not missing, missing
