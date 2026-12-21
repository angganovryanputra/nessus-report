"""Online backup: a consistent SQLite snapshot plus branding assets, written as a ZIP."""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import zipfile
from pathlib import Path

_BACKUP_LOCK = threading.Lock()


class BackupError(Exception):
    """The snapshot could not be made (for example it failed the integrity check)."""


def write_backup(data_dir: Path, dest: Path) -> Path:
    """Write ``app.db`` (online snapshot, quick_check verified) and ``assets/*`` to ``dest``.

    Raises ``BackupError`` on an integrity failure. Any partial ``dest`` is removed on
    failure. The caller must check that ``data_dir/app.db`` exists first.
    """
    data_dir = Path(data_dir)
    db_path = data_dir / "app.db"
    tmp_root = data_dir / "tmp"
    tmp_root.mkdir(parents=True, exist_ok=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with _BACKUP_LOCK:
        try:
            with tempfile.TemporaryDirectory(dir=tmp_root) as tmp_dir:
                snap_path = Path(tmp_dir) / "app.db"
                src = sqlite3.connect(str(db_path), timeout=30.0)
                dst = sqlite3.connect(str(snap_path), timeout=30.0)
                try:
                    src.backup(dst, pages=500)
                    row = dst.execute("PRAGMA quick_check").fetchone()
                    if not row or row[0] != "ok":
                        raise BackupError("Database snapshot failed integrity check.")
                finally:
                    dst.close()
                    src.close()
                with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
                    zf.write(snap_path, arcname="app.db")
                    assets_dir = data_dir / "assets"
                    if assets_dir.is_dir():
                        for p in sorted(assets_dir.iterdir()):
                            if p.is_file() and not p.is_symlink() and not p.name.endswith(".tmp"):
                                zf.write(p, arcname=f"assets/{p.name}")
        except BaseException:
            try:
                dest.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    return dest
