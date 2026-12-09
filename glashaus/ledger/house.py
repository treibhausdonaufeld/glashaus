"""The house bank: payouts for house work and the levy that tops it up.

* **Payouts.** The rate for cleaning or repairs is decided outside Glashaus (in the
  Hausmeister system); Glashaus only books the amount it is given.
* **Levy.** Always split equally per member: every active (not frozen) human account pays
  the same share, rounded up to the cent. It may push members below their overdraft limit;
  the levy is a house decision, not a member's own spending.
"""

import math
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus.categories import CATEGORIES
from glashaus.ledger.service import (
    LedgerError,
    Signer,
    SystemSigner,
    balance_cents,
    find_by_idempotency_key,
    record_transaction,
)
from glashaus.models import Account, AccountCategory, AccountType, Txn, TxnKind


def house_payout(  # noqa: PLR0913
    session: Session,
    *,
    actor: Account,
    signer: Signer,
    bank: Account,
    worker: Account,
    amount_cents: int,
    reason: str,
    idempotency_key: str,
    category: str = "cleaning",
    source_system: str = "glashaus",
    source_ref: str | None = None,
) -> Txn:
    """Pay a member from a system account (normally the house bank) for house work."""
    if bank.category != AccountCategory.SYSTEM:
        raise LedgerError("Auszahlungen kommen von einem Hauskonto.")
    if worker.category != AccountCategory.HUMAN:
        raise LedgerError("Auszahlungen gehen an Mitglieder.")
    if amount_cents <= 0:
        raise LedgerError("Der Betrag muss größer als null sein.")
    if category not in CATEGORIES:
        raise LedgerError(f"Unbekannte Kategorie '{category}'.")
    try:
        return record_transaction(
            session,
            kind=TxnKind.HOUSE_PAYOUT,
            entries=[(bank, -amount_cents), (worker, amount_cents)],
            initiator=actor,
            signer=signer,
            idempotency_key=idempotency_key,
            reason=reason,
            category=category,
            source_system=source_system,
            source_ref=source_ref,
        )
    except LedgerError as exc:
        if "Limit" in str(exc):
            raise LedgerError(
                f"„{bank.display_name}“ hat zu wenig Guthaben. Zuerst eine Umlage einheben."
            ) from exc
        raise


# --- levy --------------------------------------------------------------------------------


def levy_members(session: Session) -> list[Account]:
    """Everyone who pays a levy: active human accounts."""
    return [
        account
        for account in session.scalars(
            select(Account)
            .join(AccountType)
            .where(AccountType.category == AccountCategory.HUMAN, Account.frozen_at.is_(None))
            .order_by(Account.display_name)
        )
    ]


@dataclass
class LevyPlan:
    target: Account
    balance_cents: int
    members: list[Account]
    share_cents: int

    @property
    def total_cents(self) -> int:
        return self.share_cents * len(self.members)

    @property
    def balance_after_cents(self) -> int:
        return self.balance_cents + self.total_cents


def plan_levy(session: Session, target: Account, total_cents: int | None = None) -> LevyPlan:
    """Work out each member's share. Without a total, collect up to the target balance."""
    if not target.type.levy_target:
        raise LedgerError(f"Für „{target.display_name}“ gibt es keine Umlage.")
    balance = balance_cents(session, target.id)
    if total_cents is None:
        total_cents = (target.levy_target_cents or 0) - balance
    if total_cents <= 0:
        raise LedgerError("Es gibt nichts einzuheben.")
    members = levy_members(session)
    if not members:
        raise LedgerError("Es gibt keine aktiven Mitglieder.")
    share = math.ceil(total_cents / len(members))
    return LevyPlan(target=target, balance_cents=balance, members=members, share_cents=share)


def run_levy(
    session: Session,
    plan: LevyPlan,
    *,
    initiator: Account,
    signer: Signer,
    idempotency_key: str,
    reason: str,
) -> Txn:
    entries = [(member, -plan.share_cents) for member in plan.members]
    entries.append((plan.target, plan.total_cents))
    return record_transaction(
        session,
        kind=TxnKind.LEVY,
        entries=entries,
        initiator=initiator,
        signer=signer,
        idempotency_key=idempotency_key,
        reason=reason,
        category="levy",
        enforce_overdraft=False,
    )


def levy_targets(session: Session) -> list[Account]:
    return list(
        session.scalars(
            select(Account)
            .join(AccountType)
            .where(AccountType.levy_target.is_(True), Account.frozen_at.is_(None))
            .order_by(Account.display_name)
        )
    )


def auto_levies(session: Session, master_key: bytes, now: datetime | None = None) -> list[Txn]:
    """Monthly job: top up every levy target whose balance fell below its threshold.

    At most one automatic levy per account and month (the idempotency key holds the month).
    """
    now = now or datetime.now(UTC)
    month = now.strftime("%Y-%m")
    booked = []
    for target in levy_targets(session):
        if target.levy_threshold_cents is None:
            continue
        key = f"levy:{target.id}:{month}"
        if find_by_idempotency_key(session, key) is not None:
            continue
        if balance_cents(session, target.id) >= target.levy_threshold_cents:
            continue
        try:
            plan = plan_levy(session, target)
        except LedgerError:
            continue
        booked.append(
            run_levy(
                session,
                plan,
                initiator=target,
                signer=SystemSigner(master_key),
                idempotency_key=key,
                reason=f"Automatische Umlage {month} für {target.display_name}",
            )
        )
    return booked
