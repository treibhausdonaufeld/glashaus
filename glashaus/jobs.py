"""Background jobs, run inside the single Glashaus process.

Once a day (at ``GLASHAUS_DAILY_JOB_HOUR``, server time): expire stale pending entries,
run the automatic levy, sign and publish a checkpoint, then back up the database. Every step
is idempotent, so a restart or a second run on the same day does no harm.
"""

import asyncio
import logging
from datetime import date, datetime

from glashaus.backup import backup
from glashaus.checkpoints import create_checkpoint, publish
from glashaus.config import Settings
from glashaus.db import session_scope
from glashaus.keys import load_master_key
from glashaus.ledger.house import auto_levies
from glashaus.ledger.pending import expire_due

log = logging.getLogger(__name__)


def run_daily(settings: Settings) -> dict:
    master_key = load_master_key(settings.master_key)
    summary: dict = {}
    with session_scope() as session:
        summary["expired"] = expire_due(session)
    with session_scope() as session:
        summary["levies"] = [txn.id for txn in auto_levies(session, master_key)]
    with session_scope() as session:
        checkpoint = create_checkpoint(session, master_key)
        summary["checkpoint"] = checkpoint.seq if checkpoint else None
        if checkpoint is not None:
            summary["published"] = publish(
                checkpoint, settings.checkpoint_apprise_url, settings.base_url
            )
    path = backup(settings.database_url, settings.backup_dir, settings.backup_keep)
    summary["backup"] = str(path) if path else None
    log.info("Daily jobs: %s", summary)
    return summary


async def scheduler(settings: Settings) -> None:
    """Check every few minutes whether today's run is due."""
    last_run: date | None = None
    while True:
        now = datetime.now()
        if now.hour >= settings.daily_job_hour and last_run != now.date():
            try:
                await asyncio.to_thread(run_daily, settings)
            except Exception:
                log.exception("Daily jobs failed")
            last_run = now.date()
        await asyncio.sleep(300)
