"""Static checks on the deployment files (compose, .env.example)."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
APP = SERVICES["nessus-report"]
UPDATER = SERVICES["updater"]
SOCK = "/var/run/docker.sock"

ENV_KEYS = [
    "IMAGE_TAG",
    "UPDATE_CHECK",
    "UPDATE_REPO",
    "UPDATER_URL",
    "UPDATER_TOKEN",
    "GITHUB_TOKEN",
]


def _mounts(service: dict) -> list[str]:
    return [str(v) for v in service.get("volumes", [])]


def test_app_seeds_static_default_accounts():
    from nessus_report.services.users import STATIC_DEFAULT_PASSWORDS

    env = APP["environment"]
    assert env["DEFAULT_ADMIN_USER"] == "${DEFAULT_ADMIN_USER:-admin}"
    assert env["DEFAULT_OPERATOR_USER"] == "${DEFAULT_OPERATOR_USER:-operator}"
    # An empty value in .env falls back to the static default (":-" treats empty as unset).
    assert env["DEFAULT_ADMIN_PASSWORD"] == "${DEFAULT_ADMIN_PASSWORD:-%s}" % STATIC_DEFAULT_PASSWORDS["admin"]
    assert env["DEFAULT_OPERATOR_PASSWORD"] == (
        "${DEFAULT_OPERATOR_PASSWORD:-%s}" % STATIC_DEFAULT_PASSWORDS["operator"])


def test_app_pulls_from_ghcr():
    assert APP["image"].startswith("ghcr.io/angganovryanputra/nessus-report:")


def test_app_has_no_build():
    assert "build" not in APP


def test_app_has_no_docker_socket():
    assert not any("docker.sock" in m for m in _mounts(APP))


def test_app_has_enable_label():
    labels = APP["labels"]
    if isinstance(labels, list):
        labels = dict(item.split("=", 1) for item in labels)
    assert str(labels["com.centurylinklabs.watchtower.enable"]).lower() == "true"


def test_updater_mounts_docker_socket():
    assert any(m.startswith(f"{SOCK}:") for m in _mounts(UPDATER))


def test_updater_publishes_no_ports():
    assert "ports" not in UPDATER


def test_updater_image_is_pinned():
    assert not UPDATER["image"].endswith(":latest")
    assert ":" in UPDATER["image"]


def test_env_example_has_new_keys():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    keys = {ln.split("=", 1)[0] for ln in text.splitlines() if "=" in ln and not ln.startswith("#")}
    for key in ENV_KEYS:
        assert key in keys, key


def test_dev_overlay_builds_locally():
    dev = yaml.safe_load((ROOT / "docker-compose.dev.yml").read_text(encoding="utf-8"))
    app = dev["services"]["nessus-report"]
    assert app["build"] == "."
    assert app["image"] == "nessus-report:dev"


def test_updater_requires_token_and_is_label_scoped():
    env = UPDATER["environment"]
    assert str(env["WATCHTOWER_HTTP_API_TOKEN"]).startswith("${UPDATER_TOKEN:?")
    assert env["WATCHTOWER_HTTP_API_ENDPOINTS"] == "update"
    assert str(env["WATCHTOWER_LABEL_ENABLE"]).lower() == "true"
