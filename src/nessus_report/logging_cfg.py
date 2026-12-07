"""Structured logging configuration (text or single-line JSON with request_id)."""
from __future__ import annotations

import contextvars
import json
import logging
import sys
from datetime import datetime, timezone

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")
_CONFIGURED_KEY: tuple[str, str] | None = None


class _RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_var.get()
        return True


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, str] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "request_id": getattr(record, "request_id", "-"),
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str = "INFO", fmt: str = "text") -> None:
    """Attach structured formatting and request_id filter idempotently."""
    global _CONFIGURED_KEY
    lvl_name = (level or "INFO").strip().upper()
    fmt_name = (fmt or "text").strip().lower()
    if fmt_name not in ("text", "json"):
        fmt_name = "text"
    lvl = getattr(logging, lvl_name, logging.INFO)
    key = (lvl_name, fmt_name)
    if _CONFIGURED_KEY == key:
        return

    pkg_logger = logging.getLogger("nessus_report")
    pkg_logger.setLevel(lvl)
    # Preserve pytest caplog handlers while ensuring direct runs have structured console output.
    root = logging.getLogger()
    if not any(isinstance(h, logging.StreamHandler) and getattr(h, "_nr_managed", False) for h in root.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler._nr_managed = True  # type: ignore[attr-defined]
        handler.addFilter(_RequestIdFilter())
        if fmt_name == "json":
            handler.setFormatter(_JsonFormatter())
        else:
            handler.setFormatter(logging.Formatter(
                "%(asctime)s %(levelname)s [%(name)s] [req=%(request_id)s] %(message)s"
            ))
        if not root.handlers:
            root.setLevel(lvl)
            root.addHandler(handler)
        else:
            pkg_logger.addHandler(handler)
            pkg_logger.propagate = True
    else:
        for h in root.handlers:
            if getattr(h, "_nr_managed", False):
                if fmt_name == "json":
                    h.setFormatter(_JsonFormatter())
                else:
                    h.setFormatter(logging.Formatter(
                        "%(asctime)s %(levelname)s [%(name)s] [req=%(request_id)s] %(message)s"
                    ))
    _CONFIGURED_KEY = key
