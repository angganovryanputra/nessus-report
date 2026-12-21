"""Check GHCR for a newer image and ask the updater sidecar to apply it.

Network access goes through an injected ``httpx.Client`` so tests never touch the network.

* ``check_latest`` compares the running commit with the revision label of the image that
  ``ghcr.io/<UPDATE_REPO>:<IMAGE_TAG>`` serves right now (see ``registry``), so "update
  available" only appears once that image is actually pullable. It never raises. Problems
  come back in ``UpdateStatus.error`` (short and safe to show). Results, successes and
  failures alike, are cached for 10 minutes per (repo, IMAGE_TAG) so the page neither
  hammers the registry nor stalls when offline. ``clear_cache`` empties it.
* ``trigger_update`` returns ``"started"`` when the updater cut the connection (it stops this
  very container mid-request), ``"no_change"`` when it answered 2xx while we are still alive
  (nothing newer was pulled), and raises ``UpdateError(message)`` otherwise. Neither function
  logs the tokens.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Literal

import httpx

from nessus_report.config import Settings
from nessus_report.services import registry
from nessus_report.version import BuildInfo, get_build_info

CACHE_TTL = 600.0
CHECK_FAILED = registry.CHECK_FAILED
TriggerResult = Literal["started", "no_change"]

_cache: dict[tuple[str, str], tuple[float, _Remote]] = {}
_cache_lock = threading.Lock()


class UpdateError(Exception):
    """The updater could not be asked to update. ``str(e)`` is safe to show."""


@dataclass(frozen=True)
class _Remote:
    sha: str | None = None  # org.opencontainers.image.revision of the served image
    date: str | None = None  # org.opencontainers.image.created
    version: str | None = None  # org.opencontainers.image.version
    error: str | None = None


@dataclass(frozen=True)
class UpdateStatus:
    current: str  # full commit SHA of the running build, or "dev"
    latest_sha: str | None
    latest_date: str | None
    behind: bool | None  # None = unknown
    error: str | None
    state: str  # ok | disabled | pinned | dev
    channel: str
    version: str = ""
    latest_version: str | None = None
    note: str | None = None  # why the state is not "ok"


def channel_kind(image_tag: str) -> str:
    tag = (image_tag or "").strip()
    return tag if tag in ("latest", "stable") else "pinned"


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()


def _fetch(settings: Settings, client: httpx.Client) -> _Remote:
    try:
        # GHCR repository names are lowercase.
        labels = registry.image_labels(client, settings.update_repo.strip().lower(),
                                       settings.image_tag.strip(), settings.github_token)
    except registry.RegistryError as e:
        return _Remote(error=str(e))
    return _Remote(sha=labels.revision, date=labels.created, version=labels.version)


def _remote(settings: Settings, client: httpx.Client) -> _Remote:
    key = (settings.update_repo, settings.image_tag)
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
    remote = _fetch(settings, client)
    with _cache_lock:
        _cache[key] = (time.monotonic(), remote)
    return remote


def cached_latest_sha(settings: Settings) -> str | None:
    """Latest known commit from the cache, without any network call (for audit detail)."""
    with _cache_lock:
        hit = _cache.get((settings.update_repo, settings.image_tag))
    return hit[1].sha if hit else None


def pin_reason(settings: Settings) -> str:
    return f"Pinned to IMAGE_TAG={settings.image_tag}; change .env to update."


def check_latest(settings: Settings, client: httpx.Client,
                 build: BuildInfo | None = None) -> UpdateStatus:
    build = build or get_build_info()
    kind = channel_kind(settings.image_tag)
    base = {"current": build.commit, "version": build.version, "channel": settings.image_tag}
    none = {"latest_sha": None, "latest_date": None, "behind": None, "error": None}
    if not settings.update_check:
        return UpdateStatus(**base, **none, state="disabled",
                            note="Update checks are turned off (UPDATE_CHECK=false).")
    if kind == "pinned":
        return UpdateStatus(**base, **none, state="pinned", note=pin_reason(settings))
    if build.commit == "dev":
        return UpdateStatus(**base, **none, state="dev", note="Development build.")
    return _from_remote(build, base, none, _remote(settings, client))


def _from_remote(build: BuildInfo, base, none, remote: _Remote) -> UpdateStatus:
    if remote.error:
        return UpdateStatus(**base, **{**none, "error": remote.error}, state="ok")
    return UpdateStatus(**base, latest_sha=remote.sha, latest_date=remote.date,
                        behind=remote.sha != build.commit, error=None, state="ok",
                        latest_version=remote.version)


def peek_status(settings: Settings, build: BuildInfo | None = None) -> UpdateStatus:
    """Like ``check_latest`` but never touches the network: a cached result is used when
    there is one, otherwise ``behind`` stays None (unknown)."""
    build = build or get_build_info()
    kind = channel_kind(settings.image_tag)
    base = {"current": build.commit, "version": build.version, "channel": settings.image_tag}
    none = {"latest_sha": None, "latest_date": None, "behind": None, "error": None}
    if not settings.update_check:
        return UpdateStatus(**base, **none, state="disabled",
                            note="Update checks are turned off (UPDATE_CHECK=false).")
    if kind == "pinned":
        return UpdateStatus(**base, **none, state="pinned", note=pin_reason(settings))
    if build.commit == "dev":
        return UpdateStatus(**base, **none, state="dev", note="Development build.")
    with _cache_lock:
        hit = _cache.get((settings.update_repo, settings.image_tag))
    if hit is None or hit[1].error:
        return UpdateStatus(**base, **none, state="ok")
    return _from_remote(build, base, none, hit[1])


def trigger_update(settings: Settings, client: httpx.Client) -> TriggerResult:
    if not settings.updater_token:
        raise UpdateError("Updater token is not set.")
    url = f"{settings.updater_url.rstrip('/')}/v1/update"
    try:
        resp = client.post(
            url,
            headers={"Authorization": f"Bearer {settings.updater_token}"},
            timeout=httpx.Timeout(5.0, connect=3.0),
        )
    except (httpx.ConnectError, httpx.ConnectTimeout):
        raise UpdateError("The updater is unreachable.") from None
    except (httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ReadError):
        # The updater blocks until done and stops this container mid-request.
        return "started"
    except httpx.HTTPError:
        raise UpdateError("The updater request failed.") from None
    if resp.status_code in (401, 403):
        raise UpdateError("The updater rejected the token.")
    if not resp.is_success:
        raise UpdateError(f"The updater answered with HTTP {resp.status_code}.")
    # A real update would have stopped this container before the answer arrived.
    return "no_change"
