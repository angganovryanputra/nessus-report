from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx

CHUNK = 1024 * 1024


class NessusError(Exception):
    """Nessus API call failed. Messages never contain credentials."""


class NessusExportError(NessusError):
    """A scan export errored or timed out."""


@dataclass(frozen=True)
class ScanInfo:
    id: int
    name: str
    status: str
    folder_id: int
    last_modified: datetime


class NessusClient:
    def __init__(
        self,
        base_url: str,
        access_key: str,
        secret_key: str,
        verify: bool = False,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}"},
            verify=verify,
            transport=transport,
            timeout=httpx.Timeout(30.0, read=300.0),
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "NessusClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _json(self, method: str, path: str, **kw) -> dict:
        try:
            resp = self._client.request(method, path, **kw)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as e:
            raise NessusError(f"Nessus {method} {path} returned HTTP {e.response.status_code}") from None
        except (httpx.HTTPError, ValueError) as e:
            raise NessusError(f"Nessus {method} {path} failed: {type(e).__name__}") from None
        if not isinstance(data, dict):
            raise NessusError(f"Nessus {method} {path} returned unexpected data")
        return data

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

    def export_nessus(
        self, scan_id: int, dest: Path, poll: float = 5.0, timeout: float = 1800
    ) -> Path:
        dest = Path(dest)
        try:
            return self._export(scan_id, dest, poll, timeout)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise

    def _export(self, scan_id: int, dest: Path, poll: float, timeout: float) -> Path:
        data = self._json("POST", f"/scans/{scan_id}/export", json={"format": "nessus"})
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
            time.sleep(poll)
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with self._client.stream("GET", f"/scans/{scan_id}/export/{file_id}/download") as r:
                r.raise_for_status()
                with open(dest, "wb") as fh:
                    for chunk in r.iter_bytes(CHUNK):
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
