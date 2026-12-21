"""Read the OCI labels of an image tag on GHCR (the registry the app is pulled from).

Three calls: an anonymous (or PAT-authenticated) pull token, the manifest of the tag (an
index is narrowed to linux/amd64, skipping buildx attestation entries), then the image config
blob, whose ``Labels`` carry the build's revision, version and creation date. The blob is
served through a redirect to a CDN; httpx drops the Authorization header on that cross-origin
redirect, so the registry token never leaves ghcr.io.

``image_labels`` raises ``RegistryError`` with a short message that is safe to show. Tokens
are never put into an error message or a log line.
"""
from __future__ import annotations

from dataclasses import dataclass

import httpx

REGISTRY = "https://ghcr.io"
USER_AGENT = "nessus-report-updater"
TIMEOUT = 5.0
ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))
REVISION = "org.opencontainers.image.revision"
VERSION = "org.opencontainers.image.version"
CREATED = "org.opencontainers.image.created"

CHECK_FAILED = "Cannot check for updates right now."
PRIVATE_IMAGE = ("GHCR refused access to the image. If it is private, set GITHUB_TOKEN to a token "
                 "with read:packages.")
TOKEN_REJECTED = "GHCR rejected GITHUB_TOKEN. It needs the read:packages scope."
NOT_FOUND = "The image tag was not found on GHCR."
NO_AMD64 = "The image has no linux/amd64 build."
NO_LABELS = "The image on GHCR has no revision label."


class RegistryError(Exception):
    """The labels could not be read. ``str(e)`` is safe to show."""


@dataclass(frozen=True)
class ImageLabels:
    revision: str
    version: str | None = None
    created: str | None = None


def _get(client: httpx.Client, url: str, headers: dict[str, str], *, authed: bool,
         **kw) -> httpx.Response:
    resp = client.get(url, headers={"User-Agent": USER_AGENT, **headers}, timeout=TIMEOUT, **kw)
    if resp.status_code in (401, 403):
        raise RegistryError(TOKEN_REJECTED if authed else PRIVATE_IMAGE)
    if resp.status_code == 404:
        raise RegistryError(NOT_FOUND)
    resp.raise_for_status()
    return resp


def _json_object(resp: httpx.Response) -> dict:
    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    return data


def _pull_token(client: httpx.Client, repo: str, github_token: str) -> str:
    auth = httpx.BasicAuth("token", github_token) if github_token else None
    resp = _get(client, f"{REGISTRY}/token", {}, authed=bool(github_token),
                params={"scope": f"repository:{repo}:pull", "service": "ghcr.io"}, auth=auth)
    return str(_json_object(resp)["token"])


def _amd64_digest(index: dict) -> str:
    for entry in index.get("manifests") or []:
        platform = entry.get("platform") or {}
        if platform.get("os") == "linux" and platform.get("architecture") == "amd64":
            return str(entry["digest"])
    raise RegistryError(NO_AMD64)


def image_labels(client: httpx.Client, repo: str, tag: str, github_token: str = "") -> ImageLabels:
    """Labels of ``ghcr.io/<repo>:<tag>`` (linux/amd64). Raises ``RegistryError``."""
    try:
        token = _pull_token(client, repo, github_token)
        auth = {"Authorization": f"Bearer {token}", "Accept": ACCEPT}
        base = f"{REGISTRY}/v2/{repo}"
        manifest = _json_object(_get(client, f"{base}/manifests/{tag}", auth, authed=bool(github_token)))
        if "manifests" in manifest:  # an index / manifest list
            digest = _amd64_digest(manifest)
            manifest = _json_object(_get(client, f"{base}/manifests/{digest}", auth,
                                         authed=bool(github_token)))
        config_digest = str(manifest["config"]["digest"])
        config = _json_object(_get(client, f"{base}/blobs/{config_digest}",
                                   {"Authorization": f"Bearer {token}"},
                                   authed=bool(github_token), follow_redirects=True))
        labels = (config.get("config") or {}).get("Labels") or {}
        revision = labels.get(REVISION)
        if not revision:
            raise RegistryError(NO_LABELS)
        return ImageLabels(revision=str(revision), version=labels.get(VERSION) or None,
                           created=labels.get(CREATED) or None)
    except RegistryError:
        raise
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        raise RegistryError(CHECK_FAILED) from None
