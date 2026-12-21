"""Build metadata baked into the container image (APP_VERSION / GIT_SHA / BUILD_DATE)."""
from __future__ import annotations

import os
from functools import lru_cache
from importlib import metadata
from typing import NamedTuple


class BuildInfo(NamedTuple):
    version: str
    commit: str
    built_at: str


def _env(name: str) -> str:
    return os.environ.get(name, "").strip()


@lru_cache(maxsize=1)
def get_build_info() -> BuildInfo:
    version = _env("APP_VERSION")
    if not version:
        try:
            version = metadata.version("nessus-report")
        except metadata.PackageNotFoundError:
            version = "0.0.0"
    return BuildInfo(version=version, commit=_env("GIT_SHA") or "dev", built_at=_env("BUILD_DATE"))
