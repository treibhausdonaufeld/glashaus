"""The only supported way to write to the ledger.

:func:`record_transaction` guarantees what everything else relies on:

* postings sum to zero and are written atomically with their transaction;
* debited accounts stay within their overdraft limit;
* the payload is hashed and signed, and the entry is appended to the hash chain;
* a repeated ``idempotency_key`` returns the original transaction instead of posting twice.

Ported from bubble's ``bubble.ledger.services`` (claude/zero-price-item-transactions-9g8970),
extended with signatures and the hash chain.
"""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from glashaus.canonical import GENESIS_HASH, canonical_json, entry_hash, tx_hash
from glashaus.keys import ensure_server_key, sign_with_server_key
from glashaus.models import (
    Account,
    ChainHead,
    Posting,
    Signature,
    SignatureMethod,
    Txn,
    TxnKind,
    new_id,
)

PAYLOAD_VERSION = 1


class LedgerError(Exception):
    """A write that would leave the ledger inconsistent or is not allowed."""


class InsufficientFunds(LedgerError):
    """A debit would take an account below its overdraft limit."""


def iso_z(moment: datetime) -> str:
    """The one timestamp format used in signed payloads: UTC, microseconds, ``Z``.

    SQLite hands back naive datetimes; those are stored as UTC, so they are read as UTC.
    """
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Signer(Protocol):
    """Produces signature records over a transaction hash."""

    def sign(self, session: Session, tx_hash_hex: str) -> list[dict]: ...


@dataclass
class ServerKeySigner:
    """Signs with the actor's server-held Ed25519 key (created on first use)."""

    account: Account
    master_key: bytes

    def sign(self, session: Session, tx_hash_hex: str) -> list[dict]:
        key = ensure_server_key(session, self.account, self.master_key)
        sig = sign_with_server_key(key, self.master_key, bytes.fromhex(tx_hash_hex))
        return [
            {
                "method": SignatureMethod.SERVER.value,
                "signer": self.account.id,
                "key_id": key.id,
                "sig": sig,
            }
        ]


def signature_record(row: Signature) -> dict:
    """Rebuild the exact record that went into the chain from a stored signature."""
    record = {
        "method": row.method,
        "signer": row.signer_account_id or f"service:{row.signer_service}",
        "key_id": row.key_id,
        "sig": row.signature,
    }
    if row.extra_json is not None:
        record["extra"] = json.loads(row.extra_json)
    return record


def _signature_row(record: dict) -> Signature:
    signer = record["signer"]
    is_service = signer.startswith("service:")
    return Signature(
        method=record["method"],
        signer_account_id=None if is_service else signer,
        signer_service=signer.removeprefix("service:") if is_service else None,
        key_id=record["key_id"],
        signature=record["sig"],
        extra_json=canonical_json(record["extra"]) if "extra" in record else None,
    )


def balance_cents(session: Session, account_id: str) -> int:
    total = session.scalar(
        select(func.coalesce(func.sum(Posting.amount_cents), 0)).where(
            Posting.account_id == account_id
        )
    )
    return int(total or 0)


def all_balances(session: Session) -> dict[str, int]:
    rows = session.execute(
        select(Posting.account_id, func.sum(Posting.amount_cents)).group_by(Posting.account_id)
    )
    return {account_id: int(total) for account_id, total in rows}


def _lock_chain_head(session: Session) -> ChainHead:
    """Lock the chain head (row lock on PostgreSQL; SQLite is already BEGIN IMMEDIATE)."""
    head = session.scalars(select(ChainHead).where(ChainHead.id == 1).with_for_update()).first()
    if head is None:
        head = ChainHead(id=1, seq=0, entry_hash=GENESIS_HASH)
        session.add(head)
        session.flush()
    return head


def _validate_entries(entries: list[tuple[Account, int]]) -> None:
    if len(entries) < 2:
        raise LedgerError("Eine Buchung braucht mindestens zwei Posten.")
    seen: set[str] = set()
    for account, amount in entries:
        if not isinstance(amount, int) or isinstance(amount, bool):
            raise LedgerError("Beträge müssen ganze Cent sein.")
        if amount == 0:
            raise LedgerError("Ein Posten darf nicht null sein.")
        if account.id in seen:
            raise LedgerError("Jedes Konto darf nur einmal in einer Buchung vorkommen.")
        seen.add(account.id)
    if sum(amount for _account, amount in entries) != 0:
        raise LedgerError("Die Posten müssen sich zu null summieren.")


def record_transaction(  # noqa: PLR0913 - keyword-only fields of one ledger write
    session: Session,
    *,
    kind: TxnKind | str,
    entries: list[tuple[Account, int]],
    initiator: Account,
    signer: Signer,
    idempotency_key: str,
    reason: str,
    category: str,
    unit: str = "THC",
    source_system: str = "glashaus",
    source_ref: str | None = None,
    reverses: Txn | None = None,
    enforce_overdraft: bool = True,
    now: datetime | None = None,
) -> Txn:
    """Write one balanced, signed, chained transaction, or return the existing one."""
    _validate_entries(entries)
    reason = reason.strip()
    if not reason:
        raise LedgerError("Bitte einen Grund angeben.")
    if not idempotency_key:
        raise LedgerError("Ein Idempotenz-Schlüssel fehlt.")

    head = _lock_chain_head(session)

    existing = session.scalars(select(Txn).where(Txn.idempotency_key == idempotency_key)).first()
    if existing is not None:
        return existing

    for account, amount in entries:
        if account.frozen_at is not None:
            raise LedgerError(f"Das Konto „{account.display_name}“ ist eingefroren.")
        if not account.type.active:
            raise LedgerError(f"Der Kontotyp „{account.type.label}“ ist nicht aktiv.")
        limit = account.effective_overdraft_cents
        if (
            enforce_overdraft
            and amount < 0
            and limit is not None
            and balance_cents(session, account.id) + amount < limit
        ):
            raise InsufficientFunds(f"„{account.display_name}“ würde unter das Limit fallen.")

    postings = sorted(
        ({"account": account.id, "amount": amount} for account, amount in entries),
        key=lambda p: p["account"],
    )
    payload = {
        "v": PAYLOAD_VERSION,
        "id": new_id(),
        "created_at": iso_z(now or datetime.now(UTC)),
        "kind": str(kind),
        "unit": unit,
        "reason": reason,
        "category": category,
        "source_system": source_system,
        "source_ref": source_ref,
        "initiator": initiator.id,
        "idempotency_key": idempotency_key,
        "reverses": reverses.id if reverses is not None else None,
        "postings": postings,
    }
    payload_json = canonical_json(payload)
    hash_hex = tx_hash(payload)
    signatures = signer.sign(session, hash_hex)
    if not signatures:
        raise LedgerError("Eine Buchung muss signiert sein.")

    seq = head.seq + 1
    link = entry_hash(seq=seq, prev_hash=head.entry_hash, tx_hash=hash_hex, signatures=signatures)

    txn = Txn(
        seq=seq,
        id=payload["id"],
        created_at=payload["created_at"],
        kind=payload["kind"],
        unit=unit,
        reason=reason,
        category=category,
        source_system=source_system,
        source_ref=source_ref,
        initiator_id=initiator.id,
        idempotency_key=idempotency_key,
        reverses_id=payload["reverses"],
        payload_json=payload_json,
        tx_hash=hash_hex,
        prev_hash=head.entry_hash,
        entry_hash=link,
    )
    session.add(txn)
    session.flush()
    session.add_all(
        Posting(txn_seq=seq, account_id=p["account"], amount_cents=p["amount"]) for p in postings
    )
    for record in signatures:
        row = _signature_row(record)
        row.txn_seq = seq
        session.add(row)
    head.seq = seq
    head.entry_hash = link
    session.flush()
    session.refresh(txn)
    return txn


def reverse_transaction(
    session: Session,
    original: Txn,
    *,
    initiator: Account,
    signer: Signer,
    reason: str,
) -> Txn:
    """Cancel a transaction with an equal and opposite one. History stays visible."""
    if original.kind == TxnKind.REVERSAL:
        raise LedgerError("Ein Storno kann nicht storniert werden; bitte neu buchen.")
    already = session.scalars(select(Txn).where(Txn.reverses_id == original.id)).first()
    if already is not None:
        return already
    accounts = {p.account_id: p.account for p in original.postings}
    return record_transaction(
        session,
        kind=TxnKind.REVERSAL,
        entries=[(accounts[p.account_id], -p.amount_cents) for p in original.postings],
        initiator=initiator,
        signer=signer,
        idempotency_key=f"reversal:{original.id}",
        reason=reason or f"Storno: {original.reason}",
        category=original.category,
        unit=original.unit,
        source_system="glashaus",
        source_ref=original.id,
        reverses=original,
        # A correction must always be possible, even if it pushes someone below the limit.
        enforce_overdraft=False,
    )
