"""A programmable fake of the GHCR endpoints used by the update check (no real network)."""
from __future__ import annotations

import base64

import httpx

REPO = "angganovryanputra/nessus-report"
CDN = "pkg-containers.githubusercontent.com"
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


class FakeGhcr:
    """Serves token -> manifest (index or single) -> config blob (via a CDN redirect)."""

    def __init__(self, revision: str, version: str = "1.3.0", *, index: bool = True,
                 token_status: int = 200, labels: dict | None = None):
        self.revision = revision
        self.version = version
        self.index = index
        self.token_status = token_status
        self.labels = labels
        self.calls: list[httpx.Request] = []

    def handles(self, request: httpx.Request) -> bool:
        return request.url.host in ("ghcr.io", CDN)

    def basic_auth(self, request: httpx.Request) -> tuple[str, str] | None:
        value = request.headers.get("authorization", "")
        if not value.startswith("Basic "):
            return None
        user, _, password = base64.b64decode(value[6:]).decode().partition(":")
        return user, password

    def _labels(self) -> dict:
        if self.labels is not None:
            return self.labels
        return {"org.opencontainers.image.revision": self.revision,
                "org.opencontainers.image.version": self.version,
                "org.opencontainers.image.created": "2026-03-03T00:00:00Z"}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path
        if request.url.host == CDN:
            return httpx.Response(200, json={"architecture": "amd64", "os": "linux",
                                             "config": {"Labels": self._labels()}})
        if path == "/token":
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"errors": [{"code": "DENIED"}]})
            return httpx.Response(200, json={"token": "REGISTRY-BEARER"})
        if request.headers.get("authorization") != "Bearer REGISTRY-BEARER":
            return httpx.Response(401)
        prefix = f"/v2/{REPO}/"
        if path.startswith(prefix + "manifests/sha256:amd64"):
            return self._manifest()
        if path.startswith(prefix + "manifests/"):
            if not self.index:
                return self._manifest()
            return httpx.Response(200, headers={"content-type": INDEX}, json={
                "schemaVersion": 2, "mediaType": INDEX,
                "manifests": [
                    {"mediaType": MANIFEST, "digest": "sha256:attest",
                     "platform": {"os": "unknown", "architecture": "unknown"}},
                    {"mediaType": MANIFEST, "digest": "sha256:arm64",
                     "platform": {"os": "linux", "architecture": "arm64"}},
                    {"mediaType": MANIFEST, "digest": "sha256:amd64",
                     "platform": {"os": "linux", "architecture": "amd64"}},
                ]})
        if path == prefix + "blobs/sha256:config":
            return httpx.Response(307, headers={"location": f"https://{CDN}/ghcr1/blobs/sha256:config"})
        return httpx.Response(404)

    def _manifest(self) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": MANIFEST}, json={
            "schemaVersion": 2, "mediaType": MANIFEST,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": "sha256:config", "size": 100},
            "layers": []})

    def paths(self) -> list[str]:
        return [f"{r.url.host}{r.url.path}" for r in self.calls]
