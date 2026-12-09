"""Prepared transactions: payload fixed and hashed, signatures still being collected.

A prepared transaction is *not* in the chain and moves no money. It is committed unchanged
once the missing signature arrives (a debited member confirms, a passkey signs, a service
signs), or it ends as rejected, cancelled or expired. Because the payload is fixed, whoever
confirms signs exactly what the initiator signed.
"""

import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus.canonical import canonical_json, tx_hash
from glashaus.ledger.service import (
    LedgerError,
    NeedsPasskey,
    SignatureDeferred,
    Signer,
    check_accounts,
    commit,
    find_by_idempotency_key,
)
from glashaus.models import Account, PreparedStatus, PreparedTxn, Txn

OPEN_STATUSES = (PreparedStatus.AWAITING_SIGNATURE, PreparedStatus.AWAITING_CONFIRMATION)


def _aware(moment: datetime | None) -> datetime | None:
    if moment is not None and moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment


def prepare(  # noqa: PLR0913
    session: Session,
    payload: dict,
    signatures: list[dict],
    *,
    status: PreparedStatus,
    awaiting_account: Account | None = None,
    group_id: str | None = None,
    enforce_overdraft: bool = True,
    valid_for: timedelta = timedelta(days=14),
    note: str | None = None,
) -> PreparedTxn:
    """Store a payload for later signing. Idempotent on the payload's idempotency key."""
    key = payload["idempotency_key"]
    if find_by_idempotency_key(session, key) is not None:
        raise LedgerError("Diese Buchung ist schon im Kassabuch.")
    existing = session.scalars(
        select(PreparedTxn).where(PreparedTxn.idempotency_key == key)
    ).first()
    if existing is not None:
        return existing
    # Fail early on frozen accounts etc. Overdraft is checked again at commit time.
    check_accounts(session, payload, enforce_overdraft=False)
    prepared = PreparedTxn(
        id=payload["id"],
        status=status,
        payload_json=canonical_json(payload),
        tx_hash=tx_hash(payload),
        idempotency_key=key,
        initiator_id=payload["initiator"],
        signatures_json=json.dumps(signatures),
        awaiting_account_id=awaiting_account.id if awaiting_account else None,
        group_id=group_id,
        enforce_overdraft=enforce_overdraft,
        expires_at=datetime.now(UTC) + valid_for,
        note=note,
    )
    session.add(prepared)
    session.flush()
    return prepared


def payload_of(prepared: PreparedTxn) -> dict:
    return json.loads(prepared.payload_json)


def amount_for(prepared: PreparedTxn, account_id: str) -> int:
    return sum(p["amount"] for p in payload_of(prepared)["postings"] if p["account"] == account_id)


def _require_open(prepared: PreparedTxn) -> None:
    if prepared.status not in OPEN_STATUSES:
        raise LedgerError("Diese Buchung ist nicht mehr offen.")
    expires = _aware(prepared.expires_at)
    if expires is not None and expires < datetime.now(UTC):
        raise LedgerError("Diese Buchung ist abgelaufen.")


def _close(prepared: PreparedTxn, status: PreparedStatus, by: Account | None, note: str | None):
    prepared.status = status
    prepared.resolved_at = datetime.now(UTC)
    prepared.resolved_by_id = by.id if by else None
    if note:
        prepared.note = note
    prepared.awaiting_account_id = None


def add_signatures(session: Session, prepared: PreparedTxn, records: list[dict]) -> Txn:
    """Add the missing signature(s) and append the transaction to the chain."""
    _require_open(prepared)
    payload = payload_of(prepared)
    signatures = json.loads(prepared.signatures_json) + records
    txn = commit(session, payload, signatures, enforce_overdraft=prepared.enforce_overdraft)
    prepared.signatures_json = json.dumps(signatures)
    prepared.committed_txn_id = txn.id
    _close(prepared, PreparedStatus.COMMITTED, None, None)
    session.flush()
    return txn


def confirm(session: Session, prepared: PreparedTxn, actor: Account, signer: Signer) -> Txn:
    """The awaited member agrees to the debit and signs it."""
    if prepared.awaiting_account_id != actor.id:
        raise LedgerError("Diese Buchung wartet nicht auf deine Bestätigung.")
    _require_open(prepared)
    try:
        records = signer.sign(session, prepared.tx_hash, payload_of(prepared))
    except SignatureDeferred as deferred:
        raise NeedsPasskey(prepared.id, deferred.account_id, prepared.tx_hash) from None
    txn = add_signatures(session, prepared, records)
    prepared.resolved_by_id = actor.id
    return txn


def reject(session: Session, prepared: PreparedTxn, actor: Account, note: str = "") -> None:
    if prepared.awaiting_account_id != actor.id:
        raise LedgerError("Diese Buchung wartet nicht auf deine Bestätigung.")
    _require_open(prepared)
    _close(prepared, PreparedStatus.REJECTED, actor, note.strip() or None)
    session.flush()


def cancel(
    session: Session, prepared: PreparedTxn, actor: Account, is_admin: bool, note: str = ""
) -> None:
    if prepared.initiator_id != actor.id and not is_admin:
        raise LedgerError("Nur wer die Buchung angelegt hat, kann sie zurückziehen.")
    _require_open(prepared)
    _close(prepared, PreparedStatus.CANCELLED, actor, note.strip() or None)
    session.flush()


def expire_due(session: Session, now: datetime | None = None) -> int:
    now = now or datetime.now(UTC)
    count = 0
    for prepared in session.scalars(
        select(PreparedTxn).where(PreparedTxn.status.in_([s.value for s in OPEN_STATUSES]))
    ):
        expires = _aware(prepared.expires_at)
        if expires is not None and expires < now:
            _close(prepared, PreparedStatus.EXPIRED, None, None)
            count += 1
    session.flush()
    return count


def awaiting(session: Session, account: Account) -> list[PreparedTxn]:
    """Open debits that wait for this member's confirmation."""
    return list(
        session.scalars(
            select(PreparedTxn)
            .where(
                PreparedTxn.awaiting_account_id == account.id,
                PreparedTxn.status == PreparedStatus.AWAITING_CONFIRMATION,
            )
            .order_by(PreparedTxn.created_at)
        )
    )


def initiated_open(session: Session, account: Account) -> list[PreparedTxn]:
    """Open transactions this member started that still wait for someone."""
    return list(
        session.scalars(
            select(PreparedTxn)
            .where(
                PreparedTxn.initiator_id == account.id,
                PreparedTxn.status.in_([s.value for s in OPEN_STATUSES]),
            )
            .order_by(PreparedTxn.created_at)
        )
    )


def all_open(session: Session) -> list[PreparedTxn]:
    return list(
        session.scalars(
            select(PreparedTxn)
            .where(PreparedTxn.status.in_([s.value for s in OPEN_STATUSES]))
            .order_by(PreparedTxn.created_at)
        )
    )
