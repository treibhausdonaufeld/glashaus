"""Business flows on top of :func:`record_transaction`, with the authorization rules.

Rules:

* a member can only send from their own account;
* a member can split what they paid: each participant is debited their share (they can
  confirm larger debits first, and dispute any of them);
* Kassa-Team admins can send from system and external accounts (e.g. the house bank pays
  for cleaning, or a purchase from a shop is recorded);
* the actor always signs with their own key, so every entry names a human who did it.
"""

from dataclasses import dataclass, field
from datetime import timedelta
from decimal import Decimal, InvalidOperation

from sqlalchemy.orm import Session

from glashaus.canonical import tx_hash
from glashaus.categories import CATEGORIES
from glashaus.ledger.pending import prepare
from glashaus.ledger.service import (
    LedgerError,
    ServerKeySigner,
    Signer,
    build_payload,
    commit,
    find_by_idempotency_key,
    record_transaction,
    reverse_transaction,
)
from glashaus.models import Account, AccountCategory, PreparedStatus, PreparedTxn, Txn, TxnKind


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
    signer: Signer | None = None,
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
        signer=signer or ServerKeySigner(actor, master_key),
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
    signer: Signer | None = None,
) -> Txn:
    if not is_admin:
        raise LedgerError("Nur das Kassa-Team kann Buchungen stornieren.")
    return reverse_transaction(
        session,
        original,
        initiator=actor,
        signer=signer or ServerKeySigner(actor, master_key),
        reason=reason,
    )


# --- splits ------------------------------------------------------------------------------


@dataclass
class SplitResult:
    group: str
    booked: list[Txn] = field(default_factory=list)
    pending: list[PreparedTxn] = field(default_factory=list)


def equal_shares(total_cents: int, count: int) -> list[int]:
    """Split a total into ``count`` cent amounts that differ by at most one cent."""
    if count <= 0:
        raise LedgerError("Mindestens eine Person muss mitzahlen.")
    base, rest = divmod(total_cents, count)
    return [base + 1 if i < rest else base for i in range(count)]


def needs_confirmation(account: Account, amount_cents: int) -> bool:
    if account.passkey_only:
        return True
    limit = account.debit_confirm_above_cents
    return limit is not None and amount_cents > limit


def split(  # noqa: PLR0913
    session: Session,
    *,
    actor: Account,
    payer: Account,
    shares: list[tuple[Account, int]],
    reason: str,
    category: str,
    idempotency_key: str,
    signer: Signer,
    confirmation_days: int = 14,
    source_system: str = "glashaus",
    source_ref: str | None = None,
    unit: str = "THC",
) -> SplitResult:
    """Charge each participant their share and credit the payer, one transaction each.

    The payer's own share (if listed) stays with them. Participants who asked to confirm
    larger debits, or who sign only with a passkey, get a pending entry instead. Split
    debits are not stopped by the overdraft limit: the money was already spent, and the
    participant can dispute the entry instead.
    """
    if actor.frozen_at is not None:
        raise LedgerError("Dein Konto ist eingefroren.")
    if category not in CATEGORIES:
        raise LedgerError(f"Unbekannte Kategorie '{category}'.")
    seen: set[str] = set()
    for account, amount in shares:
        if account.id in seen:
            raise LedgerError("Jede Person darf nur einmal vorkommen.")
        seen.add(account.id)
        if amount < 0:
            raise LedgerError("Anteile dürfen nicht negativ sein.")
        if account.category != AccountCategory.HUMAN:
            raise LedgerError("Teilen geht nur unter Mitgliedern.")
    others = [(a, amount) for a, amount in shares if a.id != payer.id and amount > 0]
    if not others:
        raise LedgerError("Mindestens eine andere Person muss mitzahlen.")

    group = source_ref or f"split:{idempotency_key}"
    result = SplitResult(group=group)
    for participant, amount in others:
        key = f"{idempotency_key}:{participant.id}"
        existing = find_by_idempotency_key(session, key)
        if existing is not None:
            result.booked.append(existing)
            continue
        payload = build_payload(
            kind=TxnKind.SPLIT,
            entries=[(participant, -amount), (payer, amount)],
            initiator=actor,
            idempotency_key=key,
            reason=reason,
            category=category,
            unit=unit,
            source_system=source_system,
            source_ref=group,
        )
        signatures = signer.sign(session, tx_hash(payload), payload)
        if needs_confirmation(participant, amount):
            result.pending.append(
                prepare(
                    session,
                    payload,
                    signatures,
                    status=PreparedStatus.AWAITING_CONFIRMATION,
                    awaiting_account=participant,
                    group_id=group,
                    enforce_overdraft=False,
                    valid_for=timedelta(days=confirmation_days),
                )
            )
        else:
            result.booked.append(commit(session, payload, signatures, enforce_overdraft=False))
    return result
