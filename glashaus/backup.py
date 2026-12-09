"""Nightly backups of the SQLite database.

Uses SQLite's online backup API, so a consistent copy is taken while the app keeps running.
Copies go to ``GLASHAUS_BACKUP_DIR`` as ``glashaus-YYYY-MM-DD.db``; only the newest
``GLASHAUS_BACKUP_KEEP`` are kept. For PostgreSQL use ``pg_dump`` instead: this module does
nothing there. Copy the backup directory off the host (e.g. to Nextcloud) as well: a backup on
the same disk does not survive the disk.
"""

import logging
import sqlite3
from datetime import date
from pathlib import Path

from sqlalchemy.engine import make_url

log = logging.getLogger(__name__)
PREFIX = "glashaus-"


def sqlite_path(database_url: str) -> Path | None:
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
        return None
    return Path(url.database)


def backup(database_url: str, target_dir: str, keep: int, today: date | None = None) -> Path | None:
    """Write today's copy (replacing an earlier one from the same day) and prune old ones."""
    source = sqlite_path(database_url)
    if source is None or not target_dir:
        return None
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{PREFIX}{(today or date.today()).isoformat()}.db"
    partial = target.with_suffix(".db.partial")
    src = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    try:
        dst = sqlite3.connect(partial)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    partial.replace(target)
    copies = sorted(directory.glob(f"{PREFIX}*.db"))
    for old in copies[: max(len(copies) - max(keep, 1), 0)]:
        old.unlink()
    log.info("Backup written to %s", target)
    return target
