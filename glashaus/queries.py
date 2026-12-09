"""Read-side queries and JSON shapes shared by the API and the UI."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus.categories import category_label, source_label
from glashaus.ledger.service import all_balances
from glashaus.models import Account, AccountType, Posting, Txn


def list_transactions(  # noqa: PLR0913
    session: Session,
    *,
    account_id: str | None = None,
    category: str | None = None,
    source: str | None = None,
    kind: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[Txn]:
    """Newest first. Dates are ISO strings (``YYYY-MM-DD`` works; ``date_to`` is inclusive)."""
    query = select(Txn).order_by(Txn.seq.desc())
    if account_id:
        query = query.where(
            Txn.seq.in_(select(Posting.txn_seq).where(Posting.account_id == account_id))
        )
    if category:
        query = query.where(Txn.category == category)
    if source:
        query = query.where(Txn.source_system == source)
    if kind:
        query = query.where(Txn.kind == kind)
    if date_from:
        query = query.where(Txn.created_at >= date_from)
    if date_to:
        query = query.where(Txn.created_at < date_to + "￿")
    return list(session.scalars(query.limit(limit).offset(offset)))


def reversed_ids(session: Session, txn_ids: list[str]) -> set[str]:
    if not txn_ids:
        return set()
    return set(session.scalars(select(Txn.reverses_id).where(Txn.reverses_id.in_(txn_ids))))


def account_dict(account: Account, balance: int | None = None, private: bool = False) -> dict:
    data = {
        "id": account.id,
        "display_name": account.display_name,
        "type": account.type_slug,
        "type_label": account.type.label,
        "category": account.category,
        "overdraft_limit_cents": account.effective_overdraft_cents,
        "frozen": account.frozen_at is not None,
    }
    if balance is not None:
        data["balance_cents"] = balance
    if account.type.levy_target:
        data["levy_threshold_cents"] = account.levy_threshold_cents
        data["levy_target_cents"] = account.levy_target_cents
    if private:
        data.update(
            user_uid=account.user_uid,
            provisioned_by=account.provisioned_by,
            email=account.email,
            debit_confirm_above_cents=account.debit_confirm_above_cents,
            passkey_only=account.passkey_only,
        )
    return data


def prepared_dict(prepared) -> dict:
    import json

    payload = json.loads(prepared.payload_json)
    return {
        "id": prepared.id,
        "status": prepared.status,
        "group": prepared.group_id,
        "awaiting_account": prepared.awaiting_account_id,
        "initiator": prepared.initiator_id,
        "created_at": prepared.created_at.isoformat() if prepared.created_at else None,
        "expires_at": prepared.expires_at.isoformat() if prepared.expires_at else None,
        "tx_hash": prepared.tx_hash,
        "committed_txn": prepared.committed_txn_id,
        "note": prepared.note,
        "payload": payload,
    }


def dispute_dict(dispute) -> dict:
    return {
        "id": dispute.id,
        "txn": dispute.txn_id,
        "opened_by": dispute.opened_by_id,
        "reason": dispute.reason,
        "status": dispute.status,
        "created_at": dispute.created_at.isoformat() if dispute.created_at else None,
        "resolved_at": dispute.resolved_at.isoformat() if dispute.resolved_at else None,
        "resolved_by": dispute.resolved_by_id,
        "resolution_note": dispute.resolution_note,
        "reversal_txn": dispute.reversal_txn_id,
    }


def account_type_dict(account_type: AccountType) -> dict:
    return {
        "slug": account_type.slug,
        "category": account_type.category,
        "label": account_type.label,
        "description": account_type.description,
        "default_overdraft_cents": account_type.default_overdraft_cents,
        "selectable": account_type.selectable,
        "levy_target": account_type.levy_target,
        "singleton": account_type.singleton,
        "active": account_type.active,
    }


def txn_dict(txn: Txn, reversed_by_ids: set[str] | None = None) -> dict:
    senders = [p for p in txn.postings if p.amount_cents < 0]
    recipients = [p for p in txn.postings if p.amount_cents > 0]
    return {
        "id": txn.id,
        "seq": txn.seq,
        "created_at": txn.created_at,
        "kind": txn.kind,
        "unit": txn.unit,
        "amount_cents": sum(p.amount_cents for p in recipients),
        "reason": txn.reason,
        "category": txn.category,
        "category_label": category_label(txn.category),
        "source_system": txn.source_system,
        "source_label": source_label(txn.source_system),
        "source_ref": txn.source_ref,
        "initiator": {"id": txn.initiator_id, "display_name": txn.initiator.display_name},
        "senders": [{"id": p.account_id, "display_name": p.account.display_name} for p in senders],
        "recipients": [
            {"id": p.account_id, "display_name": p.account.display_name} for p in recipients
        ],
        "postings": [
            {
                "account_id": p.account_id,
                "display_name": p.account.display_name,
                "amount_cents": p.amount_cents,
            }
            for p in txn.postings
        ],
        "signatures": [
            {
                "method": sig.method,
                "signer": sig.signer_account_id or f"service:{sig.signer_service}",
                "signer_name": sig.signer_account.display_name
                if sig.signer_account
                else sig.signer_service,
                "key_id": sig.key_id,
            }
            for sig in txn.signatures
        ],
        "reverses": txn.reverses_id,
        "reversed": txn.id in (reversed_by_ids or set()),
        "tx_hash": txn.tx_hash,
        "entry_hash": txn.entry_hash,
    }


def amount_for(txn: Txn, account_id: str) -> int:
    """Net effect of a transaction on one account."""
    return sum(p.amount_cents for p in txn.postings if p.account_id == account_id)


@dataclass
class AccountStats:
    balance_cents: int
    month_in_cents: int
    month_out_cents: int
    # (ISO timestamp, running balance) after each transaction, oldest first.
    history: list[tuple[str, int]]
    # category -> (in, out) over all time
    by_category: dict[str, tuple[int, int]]
    # source system -> number of transactions
    by_source: dict[str, int]


def account_stats(session: Session, account_id: str, now: datetime | None = None) -> AccountStats:
    now = now or datetime.now(UTC)
    month_start = now.strftime("%Y-%m-01")
    rows = session.execute(
        select(Txn.created_at, Txn.category, Txn.source_system, Posting.amount_cents)
        .join(Posting, Posting.txn_seq == Txn.seq)
        .where(Posting.account_id == account_id)
        .order_by(Txn.seq)
    ).all()
    running = 0
    history: list[tuple[str, int]] = []
    by_category: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    by_source: dict[str, int] = defaultdict(int)
    month_in = month_out = 0
    for created_at, category, source, amount in rows:
        running += amount
        history.append((created_at, running))
        if amount > 0:
            by_category[category][0] += amount
        else:
            by_category[category][1] += -amount
        by_source[source] += 1
        if created_at >= month_start:
            if amount > 0:
                month_in += amount
            else:
                month_out += -amount
    return AccountStats(
        balance_cents=running,
        month_in_cents=month_in,
        month_out_cents=month_out,
        history=history,
        by_category={key: (value[0], value[1]) for key, value in by_category.items()},
        by_source=dict(by_source),
    )


def accounts_with_balances(session: Session) -> list[tuple[Account, int]]:
    balances = all_balances(session)
    accounts = session.scalars(
        select(Account).join(AccountType).order_by(AccountType.category, Account.display_name)
    )
    return [(account, balances.get(account.id, 0)) for account in accounts]
