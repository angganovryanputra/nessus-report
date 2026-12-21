"""Check GitHub for a newer build and ask the updater sidecar to apply it.

Network access goes through an injected ``httpx.Client`` so tests never touch the network.

* ``check_latest`` never raises. Problems come back in ``UpdateStatus.error`` (short and
  safe to show). Remote results, successes and failures alike, are cached for 10 minutes
  per (repo, IMAGE_TAG) so the page neither hammers GitHub's 60 requests/hour limit nor
  stalls when offline. ``clear_cache`` empties it.
* ``trigger_update`` returns ``None`` when the update was started (including when the
  updater cut the connection because it is restarting this very container). It raises
  ``UpdateError(message)`` otherwise. Neither function logs the tokens.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

import httpx

from nessus_report.config import Settings
from nessus_report.version import BuildInfo, get_build_info

CACHE_TTL = 600.0
CHECK_FAILED = "Cannot check for updates right now."

_cache: dict[tuple[str, str], tuple[float, _Remote]] = {}
_cache_lock = threading.Lock()


class UpdateError(Exception):
    """The updater could not be asked to update. ``str(e)`` is safe to show."""


@dataclass(frozen=True)
class _Remote:
    sha: str | None = None
    date: str | None = None
    label: str | None = None  # release tag on the stable channel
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
    latest_label: str | None = None
    note: str | None = None  # why the state is not "ok"


def channel_kind(image_tag: str) -> str:
    tag = (image_tag or "").strip()
    return tag if tag in ("latest", "stable") else "pinned"


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()


def _headers(settings: Settings) -> dict[str, str]:
    h = {"Accept": "application/vnd.github+json", "User-Agent": "nessus-report-updater"}
    if settings.github_token:
        h["Authorization"] = f"Bearer {settings.github_token}"
    return h


def _fetch(settings: Settings, client: httpx.Client, kind: str) -> _Remote:
    path = "commits/main" if kind == "latest" else "releases/latest"
    url = f"https://api.github.com/repos/{settings.update_repo}/{path}"
    try:
        resp = client.get(url, headers=_headers(settings), timeout=5.0)
        resp.raise_for_status()
        data = resp.json()
        if kind == "latest":
            return _Remote(sha=str(data["sha"]), date=(data["commit"]["committer"] or {}).get("date"))
        tag = str(data["tag_name"])
        return _Remote(label=tag, date=data.get("published_at"))
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        return _Remote(error=CHECK_FAILED)


def _remote(settings: Settings, client: httpx.Client, kind: str) -> _Remote:
    key = (settings.update_repo, settings.image_tag)
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
    remote = _fetch(settings, client, kind)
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
    return _from_remote(settings, kind, build, base, none, _remote(settings, client, kind))


def _from_remote(settings, kind, build, base, none, remote: _Remote) -> UpdateStatus:
    if remote.error:
        return UpdateStatus(**base, **{**none, "error": remote.error}, state="ok")
    if kind == "latest":
        behind = remote.sha != build.commit
    else:
        behind = (remote.label or "").lstrip("v") != build.version.lstrip("v")
    return UpdateStatus(**base, latest_sha=remote.sha, latest_date=remote.date, behind=behind,
                        error=None, state="ok", latest_label=remote.label)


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
    return _from_remote(settings, kind, build, base, none, hit[1])


def trigger_update(settings: Settings, client: httpx.Client) -> None:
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
        return
    except httpx.HTTPError:
        raise UpdateError("The updater request failed.") from None
    if resp.status_code in (401, 403):
        raise UpdateError("The updater rejected the token.")
    if not resp.is_success:
        raise UpdateError(f"The updater answered with HTTP {resp.status_code}.")
