"""Signed checkpoints of the chain head, published outside Glashaus.

A checkpoint is Glashaus' signed statement "entry N has hash H". Once it sits in a Matrix
room (or any other place Glashaus' admins cannot edit), history before N can no longer be
rewritten unnoticed: ``glashaus-verify`` compares the export with the published value.
"""

import logging
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus.keys import ensure_system_key, sign_with_system_key
from glashaus.ledger.service import iso_z
from glashaus.models import ChainHead, Checkpoint
from glashaus.verify import checkpoint_message

log = logging.getLogger(__name__)


def latest_checkpoint(session: Session) -> Checkpoint | None:
    return session.scalars(select(Checkpoint).order_by(Checkpoint.seq.desc())).first()


def list_checkpoints(session: Session, limit: int = 30) -> list[Checkpoint]:
    return list(session.scalars(select(Checkpoint).order_by(Checkpoint.seq.desc()).limit(limit)))


def create_checkpoint(session: Session, master_key: bytes) -> Checkpoint | None:
    """Sign the current chain head. None if there is nothing new since the last checkpoint."""
    head = session.get(ChainHead, 1)
    if head is None or head.seq == 0:
        return None
    latest = latest_checkpoint(session)
    if latest is not None and latest.seq >= head.seq:
        return None
    key = ensure_system_key(session, master_key)
    created_at = iso_z(datetime.now(UTC))
    signature = sign_with_system_key(
        key, master_key, checkpoint_message(head.seq, head.entry_hash, created_at)
    )
    checkpoint = Checkpoint(
        seq=head.seq,
        entry_hash=head.entry_hash,
        created_at=created_at,
        key_id=key.id,
        signature=signature,
    )
    session.add(checkpoint)
    session.flush()
    return checkpoint


def checkpoint_text(checkpoint: Checkpoint, base_url: str = "") -> str:
    """The message posted to Matrix. The first line is what glashaus-verify accepts."""
    lines = [
        f"{checkpoint.seq}:{checkpoint.entry_hash}",
        "",
        f"Glashaus-Kassabuch, Stand {checkpoint.created_at}: Eintrag {checkpoint.seq}.",
        f"Signatur (Glashaus-Schlüssel {checkpoint.key_id}): {checkpoint.signature}",
        "Prüfen: glashaus-verify export.json --checkpoint "
        f"{checkpoint.seq}:{checkpoint.entry_hash}",
    ]
    if base_url:
        lines.append(f"{base_url.rstrip('/')}/pruefen")
    return "\n".join(lines)


def publish(checkpoint: Checkpoint, apprise_url: str, base_url: str = "") -> bool:
    """Post the checkpoint via Apprise. Records the outcome on the row."""
    if not apprise_url:
        return False
    try:
        import apprise

        notifier = apprise.Apprise()
        if not notifier.add(apprise_url):
            raise ValueError("Apprise does not understand the configured URL")
        ok = notifier.notify(
            title=f"Glashaus-Checkpoint {checkpoint.seq}",
            body=checkpoint_text(checkpoint, base_url),
        )
        if not ok:
            raise RuntimeError("Apprise could not deliver the message")
    except Exception as exc:  # noqa: BLE001 - any delivery failure is stored and shown
        log.warning("Publishing checkpoint %s failed: %s", checkpoint.seq, exc)
        checkpoint.publish_error = str(exc)[:500]
        return False
    checkpoint.published_at = datetime.now(UTC)
    checkpoint.publish_error = None
    return True
