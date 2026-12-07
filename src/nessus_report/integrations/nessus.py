from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx

CHUNK = 1024 * 1024
_RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})
_MAX_RETRIES = 3
_RETRY_BACKOFF = 0.05


class NessusError(Exception):
    """Nessus API call failed. Messages never contain credentials."""

    def __init__(self, message: str = "", status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class NessusExportError(NessusError):
    """A scan export errored or timed out."""


class NessusAuthError(NessusError):
    """Nessus rejected the supplied username/password."""


@dataclass(frozen=True)
class FolderInfo:
    id: int
    name: str


@dataclass(frozen=True)
class RunInfo:
    history_id: int
    status: str
    finished: datetime


@dataclass(frozen=True)
class ScanInfo:
    id: int
    name: str
    status: str
    folder_id: int
    last_modified: datetime


def _request_json(
    client: httpx.Client,
    method: str,
    path: str,
    stop_event: threading.Event | None = None,
    **kw,
) -> dict:
    last_exc: Exception | None = None
    for attempt in range(_MAX_RETRIES):
        if stop_event is not None and stop_event.is_set():
            raise NessusError(f"Nessus {method} {path} cancelled")
        try:
            resp = client.request(method, path, **kw)
            resp.raise_for_status()
            data = resp.json()
            last_exc = None
            break
        except httpx.HTTPStatusError as e:
            last_exc = NessusError(
                f"Nessus {method} {path} returned HTTP {e.response.status_code}",
                status_code=e.response.status_code,
            )
            if e.response.status_code not in _RETRYABLE_STATUSES or attempt == _MAX_RETRIES - 1:
                raise last_exc from None
        except httpx.TransportError as e:
            last_exc = NessusError(f"Nessus {method} {path} failed: {type(e).__name__}")
            if attempt == _MAX_RETRIES - 1:
                raise last_exc from None
        except (httpx.HTTPError, ValueError) as e:
            raise NessusError(f"Nessus {method} {path} failed: {type(e).__name__}") from None
        if attempt < _MAX_RETRIES - 1:
            delay = _RETRY_BACKOFF * (attempt + 1)
            if stop_event is not None:
                if stop_event.wait(delay):
                    raise NessusError(f"Nessus {method} {path} cancelled")
            else:
                time.sleep(delay)
    if last_exc is not None:
        raise last_exc
    if not isinstance(data, dict):
        raise NessusError(f"Nessus {method} {path} returned unexpected data")
    return data


class NessusClient:
    def __init__(
        self,
        base_url: str,
        access_key: str,
        secret_key: str,
        verify: bool = False,
        transport: httpx.BaseTransport | None = None,
        max_bytes: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> None:
        self._max_bytes = max_bytes
        self._stop_event = stop_event
        try:
            self._client = httpx.Client(
                base_url=base_url.rstrip("/"),
                headers={"X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}"},
                verify=verify,
                transport=transport,
                timeout=httpx.Timeout(30.0, read=300.0),
            )
        except httpx.InvalidURL:
            raise NessusError("Nessus address is not valid.") from None

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "NessusClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _json(self, method: str, path: str, **kw) -> dict:
        return _request_json(self._client, method, path, stop_event=self._stop_event, **kw)

    def list_scans(self) -> list[ScanInfo]:
        data = self._json("GET", "/scans")
        out = []
        try:
            for s in data.get("scans") or []:
                out.append(ScanInfo(
                    id=int(s["id"]),
                    name=s.get("name") or "",
                    status=s.get("status") or "",
                    folder_id=int(s.get("folder_id") or 0),
                    last_modified=datetime.fromtimestamp(
                        int(s.get("last_modification_date") or 0), tz=timezone.utc
                    ),
                ))
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError):
            raise NessusError("Nessus returned a malformed scan list") from None
        return out

    def list_folders(self) -> list[FolderInfo]:
        data = self._json("GET", "/folders")
        try:
            return [FolderInfo(id=int(f["id"]), name=f.get("name") or "")
                    for f in data.get("folders") or []]
        except (KeyError, TypeError, ValueError, AttributeError):
            raise NessusError("Nessus returned a malformed folder list") from None

    def scan_history(self, scan_id: int) -> list[RunInfo]:
        data = self._json("GET", f"/scans/{scan_id}")
        try:
            runs = [
                RunInfo(
                    history_id=int(h["history_id"]),
                    status=h.get("status") or "",
                    finished=datetime.fromtimestamp(
                        int(h.get("last_modification_date") or 0), tz=timezone.utc
                    ),
                )
                for h in data.get("history") or []
            ]
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError):
            raise NessusError("Nessus returned a malformed scan history") from None
        runs.sort(key=lambda r: r.finished, reverse=True)
        return runs

    def export_nessus(
        self,
        scan_id: int,
        dest: Path,
        poll: float = 5.0,
        timeout: float = 1800,
        history_id: int | None = None,
    ) -> Path:
        dest = Path(dest)
        try:
            return self._export(scan_id, dest, poll, timeout, history_id)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise

    def _export(
        self, scan_id: int, dest: Path, poll: float, timeout: float, history_id: int | None = None
    ) -> Path:
        params = {"history_id": history_id} if history_id is not None else None
        data = self._json(
            "POST", f"/scans/{scan_id}/export", json={"format": "nessus"}, params=params
        )
        file_id = data.get("file")
        if file_id is None:
            raise NessusExportError(f"Export of scan {scan_id} was not accepted")
        deadline = time.monotonic() + timeout
        while True:
            st = self._json("GET", f"/scans/{scan_id}/export/{file_id}/status")
            status = st.get("status")
            if status == "ready":
                break
            if status == "error" or "error" in st:
                raise NessusExportError(f"Nessus export of scan {scan_id} failed")
            if time.monotonic() >= deadline:
                raise NessusExportError(f"Nessus export of scan {scan_id} timed out")
            if self._stop_event is not None:
                if self._stop_event.wait(poll):
                    raise NessusExportError(f"Nessus export of scan {scan_id} cancelled")
            else:
                time.sleep(poll)
        dest.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        try:
            with self._client.stream("GET", f"/scans/{scan_id}/export/{file_id}/download") as r:
                r.raise_for_status()
                with open(dest, "wb") as fh:
                    for chunk in r.iter_bytes(CHUNK):
                        if self._stop_event is not None and self._stop_event.is_set():
                            raise NessusExportError(f"Nessus download of scan {scan_id} cancelled")
                        written += len(chunk)
                        if self._max_bytes is not None and written > self._max_bytes:
                            raise NessusExportError(
                                f"Nessus export of scan {scan_id} exceeded maximum upload size"
                            )
                        fh.write(chunk)
        except httpx.HTTPStatusError as e:
            raise NessusExportError(
                f"Nessus download of scan {scan_id} returned HTTP {e.response.status_code}"
            ) from None
        except httpx.HTTPError as e:
            raise NessusExportError(
                f"Nessus download of scan {scan_id} failed: {type(e).__name__}"
            ) from None
        return dest


def generate_api_keys(
    base_url: str,
    username: str,
    password: str,
    verify: bool = False,
    transport: httpx.BaseTransport | None = None,
) -> tuple[str, str]:
    """Log in with username/password, mint API keys, log out. Never leaks secrets."""
    try:
        http = httpx.Client(
            base_url=base_url.rstrip("/"),
            verify=verify,
            transport=transport,
            timeout=httpx.Timeout(30.0),
        )
    except httpx.InvalidURL:
        raise NessusError("Nessus address is not valid.") from None
    with http as client:
        try:
            data = _request_json(
                client, "POST", "/session", json={"username": username, "password": password}
            )
        except NessusError as e:
            if e.status_code in (401, 403):
                raise NessusAuthError("Nessus rejected the username or password.") from None
            raise
        token = data.get("token")
        if not token:
            raise NessusError("Nessus did not return a session token.")
        headers = {"X-Cookie": f"token={token}"}
        try:
            keys = _request_json(client, "PUT", "/session/keys", headers=headers)
            access, secret = keys.get("accessKey"), keys.get("secretKey")
            if not access or not secret:
                raise NessusError("Nessus did not return API keys.")
            return str(access), str(secret)
        finally:
            try:
                client.request("DELETE", "/session", headers=headers)
            except Exception:
                pass
