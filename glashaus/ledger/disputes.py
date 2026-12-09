"""Disputes: a member objects to a transaction that touched their account.

The initiator (or the Kassa-Team) can accept: the transaction is reversed automatically.
Only the Kassa-Team can reject. The member who opened it can withdraw it.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus.ledger.service import LedgerError, Signer, reverse_transaction
from glashaus.models import Account, Dispute, DisputeStatus, Txn, TxnKind


def _parse(created_at: str) -> datetime:
    return datetime.fromisoformat(created_at.replace("Z", "+00:00"))


def is_reversed(session: Session, txn: Txn) -> bool:
    return session.scalars(select(Txn.id).where(Txn.reverses_id == txn.id)).first() is not None


def open_disputes(session: Session, txn: Txn | None = None) -> list[Dispute]:
    query = select(Dispute).where(Dispute.status == DisputeStatus.OPEN)
    if txn is not None:
        query = query.where(Dispute.txn_id == txn.id)
    return list(session.scalars(query.order_by(Dispute.created_at)))


def disputes_for(session: Session, txn: Txn) -> list[Dispute]:
    return list(
        session.scalars(
            select(Dispute).where(Dispute.txn_id == txn.id).order_by(Dispute.created_at)
        )
    )


def why_not_disputable(
    session: Session, txn: Txn, actor: Account, dispute_days: int, now: datetime | None = None
) -> str | None:
    """None if the actor may dispute this transaction, else the reason in German."""
    now = now or datetime.now(UTC)
    if txn.kind == TxnKind.REVERSAL:
        return "Ein Storno kann nicht beeinsprucht werden."
    if actor.id == txn.initiator_id:
        return "Eigene Buchungen kannst du nicht beeinspruchen."
    if actor.id not in {p.account_id for p in txn.postings}:
        return "Nur betroffene Mitglieder können Einspruch erheben."
    if is_reversed(session, txn):
        return "Diese Buchung ist schon storniert."
    if now - _parse(txn.created_at) > timedelta(days=dispute_days):
        return f"Einspruch ist nur {dispute_days} Tage lang möglich."
    for dispute in open_disputes(session, txn):
        if dispute.opened_by_id == actor.id:
            return "Du hast schon Einspruch erhoben."
    return None


def open_dispute(
    session: Session, *, txn: Txn, actor: Account, reason: str, dispute_days: int
) -> Dispute:
    problem = why_not_disputable(session, txn, actor, dispute_days)
    if problem:
        raise LedgerError(problem)
    reason = reason.strip()
    if not reason:
        raise LedgerError("Bitte einen Grund angeben.")
    dispute = Dispute(txn_id=txn.id, opened_by_id=actor.id, reason=reason)
    session.add(dispute)
    session.flush()
    return dispute


def _require_open(dispute: Dispute) -> None:
    if dispute.status != DisputeStatus.OPEN:
        raise LedgerError("Dieser Einspruch ist schon erledigt.")


def _close(session: Session, dispute: Dispute, status, actor: Account, note: str) -> None:
    dispute.status = status
    dispute.resolved_at = datetime.now(UTC)
    dispute.resolved_by_id = actor.id
    dispute.resolution_note = note.strip() or None
    session.flush()


def accept_dispute(
    session: Session,
    dispute: Dispute,
    *,
    actor: Account,
    is_admin: bool,
    signer: Signer,
    note: str = "",
) -> Txn:
    """Agree with the objection: the transaction is reversed. Other open disputes close too."""
    _require_open(dispute)
    txn = session.scalars(select(Txn).where(Txn.id == dispute.txn_id)).one()
    if actor.id != txn.initiator_id and not is_admin:
        raise LedgerError("Nur wer gebucht hat oder das Kassa-Team kann zustimmen.")
    reversal = reverse_transaction(
        session,
        txn,
        initiator=actor,
        signer=signer,
        reason=f"Storno nach Einspruch: {txn.reason}",
    )
    for other in open_disputes(session, txn):
        other.reversal_txn_id = reversal.id
        _close(session, other, DisputeStatus.ACCEPTED, actor, note)
    return reversal


def reject_dispute(
    session: Session, dispute: Dispute, *, actor: Account, is_admin: bool, note: str
) -> None:
    _require_open(dispute)
    if not is_admin:
        raise LedgerError("Nur das Kassa-Team kann einen Einspruch ablehnen.")
    if not note.strip():
        raise LedgerError("Bitte begründen, warum der Einspruch abgelehnt wird.")
    _close(session, dispute, DisputeStatus.REJECTED, actor, note)


def withdraw_dispute(session: Session, dispute: Dispute, *, actor: Account) -> None:
    _require_open(dispute)
    if actor.id != dispute.opened_by_id:
        raise LedgerError("Nur wer den Einspruch erhoben hat, kann ihn zurückziehen.")
    _close(session, dispute, DisputeStatus.WITHDRAWN, actor, "")
