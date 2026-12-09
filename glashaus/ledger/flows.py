"""Business flows on top of :func:`record_transaction`, with the authorization rules.

Phase 1 rules:

* a member can only send from their own account (no debiting others yet; splits with
  disputes come in a later phase);
* Kassa-Team admins can send from system and external accounts (e.g. the house bank pays
  for cleaning, or a purchase from a shop is recorded);
* the actor always signs with their own key, so every entry names a human who did it.
"""

from decimal import Decimal, InvalidOperation

from sqlalchemy.orm import Session

from glashaus.categories import CATEGORIES
from glashaus.ledger.service import (
    LedgerError,
    ServerKeySigner,
    record_transaction,
    reverse_transaction,
)
from glashaus.models import Account, AccountCategory, Txn, TxnKind


def parse_amount(text: str | float | int) -> int:
    """Parse '12,50' / '12.5' / 12.5 into cents. Rejects more than two decimals."""
    raw = str(text).strip().replace("THC", "").replace(" ", "").replace(",", ".")
    try:
        value = Decimal(raw)
    except InvalidOperation as exc:
        raise LedgerError("Bitte einen gültigen Betrag eingeben.") from exc
    if not value.is_finite():
        raise LedgerError("Bitte einen gültigen Betrag eingeben.")
    cents = value * 100
    if cents != cents.to_integral_value():
        raise LedgerError("Höchstens zwei Nachkommastellen.")
    return int(cents)


def can_debit(actor: Account, is_admin: bool, account: Account) -> bool:
    if account.category == AccountCategory.HUMAN:
        return account.id == actor.id
    return is_admin


def transfer(  # noqa: PLR0913
    session: Session,
    *,
    actor: Account,
    is_admin: bool,
    master_key: bytes,
    from_account: Account,
    to_account: Account,
    amount_cents: int,
    reason: str,
    category: str,
    idempotency_key: str,
    kind: TxnKind = TxnKind.TRANSFER,
    unit: str = "THC",
) -> Txn:
    if actor.category != AccountCategory.HUMAN:
        raise LedgerError("Nur Menschen können Buchungen auslösen.")
    if actor.frozen_at is not None:
        raise LedgerError("Dein Konto ist eingefroren.")
    if amount_cents <= 0:
        raise LedgerError("Der Betrag muss größer als null sein.")
    if from_account.id == to_account.id:
        raise LedgerError("Absender und Empfänger müssen verschieden sein.")
    if not can_debit(actor, is_admin, from_account):
        raise LedgerError("Du darfst von diesem Konto nichts abbuchen.")
    if category not in CATEGORIES:
        raise LedgerError(f"Unbekannte Kategorie '{category}'.")
    if kind == TxnKind.EXCHANGE:
        category = "exchange"
    elif kind != TxnKind.TRANSFER:
        raise LedgerError("Hier gehen nur Überweisungen und Tausch.")

    return record_transaction(
        session,
        kind=kind,
        entries=[(from_account, -amount_cents), (to_account, amount_cents)],
        initiator=actor,
        signer=ServerKeySigner(actor, master_key),
        idempotency_key=idempotency_key,
        reason=reason,
        category=category,
        unit=unit,
    )


def reverse(
    session: Session,
    *,
    actor: Account,
    is_admin: bool,
    master_key: bytes,
    original: Txn,
    reason: str,
) -> Txn:
    if not is_admin:
        raise LedgerError("Nur das Kassa-Team kann Buchungen stornieren.")
    return reverse_transaction(
        session,
        original,
        initiator=actor,
        signer=ServerKeySigner(actor, master_key),
        reason=reason,
    )
