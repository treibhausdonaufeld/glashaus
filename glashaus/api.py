"""REST API under ``/api/v1`` (OpenAPI docs at ``/api/docs``).

Authentication: the browser session cookie, or ``Authorization: Bearer <Authentik JWT>``.
Writes need an ``Idempotency-Key`` header, so a retried request books only once.
Service clients for bubble and meldesystem (signed requests, scopes) come next.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from glashaus import accounts as account_service
from glashaus.auth import claims_from_bearer, login_from_claims
from glashaus.checkpoints import create_checkpoint, list_checkpoints, publish
from glashaus.config import get_settings
from glashaus.db import session_scope
from glashaus.keys import load_master_key
from glashaus.ledger import disputes as dispute_service
from glashaus.ledger import flows, house, pending
from glashaus.ledger.export import build_export, check_database
from glashaus.ledger.service import LedgerError, ServerKeySigner, SystemSigner, balance_cents
from glashaus.models import Account, AccountType, Dispute, PreparedTxn, Txn, TxnKind
from glashaus.queries import (
    account_dict,
    account_type_dict,
    accounts_with_balances,
    dispute_dict,
    list_transactions,
    prepared_dict,
    reversed_ids,
    txn_dict,
)

router = APIRouter(prefix="/api/v1", tags=["glashaus"])


@lru_cache
def master_key() -> bytes:
    return load_master_key(get_settings().master_key)


def get_db() -> Iterator[Session]:
    with session_scope() as session:
        yield session


Db = Annotated[Session, Depends(get_db)]


@dataclass
class Actor:
    account: Account
    is_admin: bool


def get_actor(request: Request, db: Db) -> Actor:
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        settings = get_settings()
        claims = claims_from_bearer(authorization[7:].strip(), settings)
        account, is_admin = login_from_claims(db, claims, settings)
        return Actor(account, is_admin)
    account_id = request.session.get("account_id") if "session" in request.scope else None
    account = db.get(Account, account_id) if account_id else None
    if account is None:
        raise HTTPException(401, "Not logged in.")
    return Actor(account, bool(request.session.get("is_admin")))


CurrentActor = Annotated[Actor, Depends(get_actor)]


def require_admin(actor: CurrentActor) -> Actor:
    if not actor.is_admin:
        raise HTTPException(403, "Kassa-Team only.")
    return actor


AdminActor = Annotated[Actor, Depends(require_admin)]


def require_consent(actor: CurrentActor) -> Actor:
    if actor.account.consented_at is None:
        raise HTTPException(403, "Please accept the transparency rules in the web UI first.")
    return actor


ConsentedActor = Annotated[Actor, Depends(require_consent)]


def _ledger_error(exc: LedgerError) -> HTTPException:
    return HTTPException(422, str(exc))


# --- read --------------------------------------------------------------------------------


@router.get("/me")
def me(actor: CurrentActor, db: Db) -> dict:
    return {
        "account": account_dict(actor.account, balance_cents(db, actor.account.id), private=True),
        "is_admin": actor.is_admin,
        "consented": actor.account.consented_at is not None,
    }


@router.get("/me/balance")
def my_balance(actor: CurrentActor, db: Db) -> dict:
    return {"account_id": actor.account.id, "balance_cents": balance_cents(db, actor.account.id)}


@router.get("/account-types")
def account_types(_actor: CurrentActor, db: Db) -> list[dict]:
    return [account_type_dict(t) for t in db.query(AccountType).order_by(AccountType.slug)]


@router.get("/accounts")
def accounts(
    actor: CurrentActor,
    db: Db,
    category: str | None = None,
    type: str | None = None,
    user_uid: str | None = None,
) -> list[dict]:
    rows = accounts_with_balances(db)
    result = []
    for account, balance in rows:
        if category and account.category != category:
            continue
        if type and account.type_slug != type:
            continue
        if user_uid and account.user_uid != user_uid:
            continue
        result.append(account_dict(account, balance, private=actor.is_admin))
    return result


def _account_or_404(db: Session, account_id: str) -> Account:
    account = db.get(Account, account_id)
    if account is None:
        raise HTTPException(404, "No such account.")
    return account


@router.get("/accounts/{account_id}")
def account_detail(account_id: str, actor: CurrentActor, db: Db) -> dict:
    account = _account_or_404(db, account_id)
    return account_dict(account, balance_cents(db, account.id), private=actor.is_admin)


@router.get("/accounts/{account_id}/balance")
def account_balance(account_id: str, _actor: CurrentActor, db: Db) -> dict:
    account = _account_or_404(db, account_id)
    return {"account_id": account.id, "balance_cents": balance_cents(db, account.id)}


@router.get("/transactions")
def transactions(  # noqa: PLR0913
    _actor: CurrentActor,
    db: Db,
    account: str | None = None,
    category: str | None = None,
    source: str | None = None,
    kind: str | None = None,
    date_from: Annotated[str | None, Query(alias="from")] = None,
    date_to: Annotated[str | None, Query(alias="to")] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[dict]:
    """All transactions are visible to every member: transparency is the point."""
    txns = list_transactions(
        db,
        account_id=account,
        category=category,
        source=source,
        kind=kind,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
        offset=offset,
    )
    reversed_set = reversed_ids(db, [t.id for t in txns])
    return [txn_dict(t, reversed_set) for t in txns]


def _txn_or_404(db: Session, txn_id: str) -> Txn:
    txn = db.query(Txn).filter(Txn.id == txn_id).first()
    if txn is None:
        raise HTTPException(404, "No such transaction.")
    return txn


@router.get("/transactions/{txn_id}")
def transaction_detail(txn_id: str, _actor: CurrentActor, db: Db) -> dict:
    txn = _txn_or_404(db, txn_id)
    return txn_dict(txn, reversed_ids(db, [txn.id]))


@router.get("/export")
def export(_actor: CurrentActor, db: Db) -> dict:
    """The full signed chain. Check it with ``glashaus-verify export.json``."""
    return build_export(db, unit=get_settings().unit)


@router.get("/chain/status")
def chain_status(_actor: CurrentActor, db: Db) -> dict:
    report = check_database(db)
    return {
        "ok": report.ok,
        "entries": report.entries_checked,
        "head_seq": report.head_seq,
        "head_hash": report.head_hash,
        "errors": [{"seq": seq, "message": message} for seq, message in report.errors],
    }


# --- write -------------------------------------------------------------------------------


class TransferIn(BaseModel):
    to_account: str
    amount_cents: int = Field(gt=0)
    reason: str = Field(min_length=1, max_length=500)
    category: str = "other"
    kind: Literal["transfer", "exchange"] = "transfer"
    # Defaults to the caller's own account. Admins may send from system/external accounts.
    from_account: str | None = None


IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=8, max_length=150)]


@router.post("/transfers", status_code=201)
def create_transfer(
    body: TransferIn, actor: ConsentedActor, db: Db, idempotency_key: IdempotencyKey
) -> dict:
    from_account = _account_or_404(db, body.from_account) if body.from_account else actor.account
    to_account = _account_or_404(db, body.to_account)
    try:
        txn = flows.transfer(
            db,
            actor=actor.account,
            is_admin=actor.is_admin,
            master_key=master_key(),
            from_account=from_account,
            to_account=to_account,
            amount_cents=body.amount_cents,
            reason=body.reason,
            category=body.category,
            kind=TxnKind(body.kind),
            idempotency_key=f"api:{actor.account.id}:{idempotency_key}",
            unit=get_settings().unit,
        )
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return txn_dict(txn)


class ReverseIn(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


@router.post("/transactions/{txn_id}/reverse", status_code=201)
def reverse_txn(txn_id: str, body: ReverseIn, actor: AdminActor, db: Db) -> dict:
    original = _txn_or_404(db, txn_id)
    try:
        txn = flows.reverse(
            db,
            actor=actor.account,
            is_admin=actor.is_admin,
            master_key=master_key(),
            original=original,
            reason=body.reason,
        )
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return txn_dict(txn)


class AccountTypeIn(BaseModel):
    slug: str = Field(min_length=2, max_length=40)
    category: Literal["system", "external"]
    label: str = Field(min_length=1, max_length=100)
    description: str = ""
    default_overdraft_cents: int | None = Field(default=None, le=0)
    selectable: bool = True
    levy_target: bool = False
    singleton: bool = False


@router.post("/account-types", status_code=201)
def create_account_type(body: AccountTypeIn, _admin: AdminActor, db: Db) -> dict:
    try:
        account_type = account_service.create_account_type(db, **body.model_dump())
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return account_type_dict(account_type)


class AccountIn(BaseModel):
    type: str
    display_name: str = Field(min_length=1, max_length=200)
    overdraft_limit_cents: int | None = Field(default=None, le=0)


@router.post("/accounts", status_code=201)
def create_account(body: AccountIn, _admin: AdminActor, db: Db) -> dict:
    """Create a system or external account. Members are created by logging in."""
    account_type = db.get(AccountType, body.type)
    if account_type is not None and account_type.category == "human":
        raise HTTPException(422, "Members are created automatically when they first log in.")
    try:
        account = account_service.create_account(
            db,
            type_slug=body.type,
            display_name=body.display_name,
            provisioned_by="manual",
            overdraft_limit_cents=body.overdraft_limit_cents,
        )
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return account_dict(account, 0, private=True)


class AccountPatch(BaseModel):
    overdraft_limit_cents: int | None = Field(default=None, le=0)
    frozen: bool | None = None


@router.patch("/accounts/{account_id}")
def update_account(account_id: str, body: AccountPatch, _admin: AdminActor, db: Db) -> dict:
    account = _account_or_404(db, account_id)
    if "overdraft_limit_cents" in body.model_fields_set:
        account.overdraft_limit_cents = body.overdraft_limit_cents
    if body.frozen is not None:
        account_service.set_frozen(db, account, body.frozen)
    db.flush()
    return account_dict(account, balance_cents(db, account.id), private=True)


class AccountSettingsPatch(BaseModel):
    levy_threshold_cents: int | None = None
    levy_target_cents: int | None = Field(default=None, ge=0)


@router.patch("/accounts/{account_id}/levy")
def update_levy_settings(
    account_id: str, body: AccountSettingsPatch, _admin: AdminActor, db: Db
) -> dict:
    """Automatic levy for a levy target: below the threshold, collect up to the target."""
    account = _account_or_404(db, account_id)
    if not account.type.levy_target:
        raise HTTPException(422, "This account type has no levy.")
    for name in body.model_fields_set:
        setattr(account, name, getattr(body, name))
    db.flush()
    return account_dict(account, balance_cents(db, account.id), private=True)


class MySettingsPatch(BaseModel):
    # Debits by others above this amount wait for confirmation; null = never.
    debit_confirm_above_cents: int | None = Field(default=None, ge=0)


@router.patch("/me")
def update_me(body: MySettingsPatch, actor: CurrentActor, db: Db) -> dict:
    if "debit_confirm_above_cents" in body.model_fields_set:
        actor.account.debit_confirm_above_cents = body.debit_confirm_above_cents
    db.flush()
    return account_dict(actor.account, balance_cents(db, actor.account.id), private=True)


# --- splits and confirmations --------------------------------------------------------------


class ShareIn(BaseModel):
    account: str
    amount_cents: int | None = Field(default=None, ge=0)


class SplitIn(BaseModel):
    """Either ``total_cents`` split equally, or an explicit ``amount_cents`` per participant.

    List the payer among the participants to keep their own share out of the charge.
    """

    participants: list[ShareIn] = Field(min_length=1, max_length=200)
    total_cents: int | None = Field(default=None, gt=0)
    reason: str = Field(min_length=1, max_length=500)
    category: str = "meal"
    source_ref: str | None = Field(default=None, max_length=150)


def _shares(db: Session, body: SplitIn) -> list[tuple[Account, int]]:
    accounts = [_account_or_404(db, p.account) for p in body.participants]
    explicit = [p.amount_cents for p in body.participants]
    if body.total_cents is not None:
        if any(a is not None for a in explicit):
            raise HTTPException(422, "Give either total_cents or per-participant amounts.")
        return list(zip(accounts, flows.equal_shares(body.total_cents, len(accounts)), strict=True))
    if any(a is None for a in explicit):
        raise HTTPException(422, "Every participant needs amount_cents (or give total_cents).")
    return list(zip(accounts, explicit, strict=True))


@router.post("/splits", status_code=201)
def create_split(
    body: SplitIn, actor: ConsentedActor, db: Db, idempotency_key: IdempotencyKey
) -> dict:
    """Charge each participant their share of what the caller paid."""
    try:
        result = flows.split(
            db,
            actor=actor.account,
            payer=actor.account,
            shares=_shares(db, body),
            reason=body.reason,
            category=body.category,
            idempotency_key=f"api:{actor.account.id}:{idempotency_key}",
            signer=ServerKeySigner(actor.account, master_key()),
            confirmation_days=get_settings().confirmation_days,
            source_ref=body.source_ref,
            unit=get_settings().unit,
        )
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return {
        "group": result.group,
        "booked": [txn_dict(t) for t in result.booked],
        "pending": [prepared_dict(p) for p in result.pending],
    }


@router.get("/pending")
def list_pending(actor: CurrentActor, db: Db) -> dict:
    """Entries waiting for me, and entries I started that wait for someone else."""
    return {
        "awaiting_me": [prepared_dict(p) for p in pending.awaiting(db, actor.account)],
        "started_by_me": [prepared_dict(p) for p in pending.initiated_open(db, actor.account)],
    }


def _prepared_or_404(db: Session, prepared_id: str) -> PreparedTxn:
    prepared = db.get(PreparedTxn, prepared_id)
    if prepared is None:
        raise HTTPException(404, "No such pending entry.")
    return prepared


class NoteIn(BaseModel):
    note: str = Field(default="", max_length=500)


@router.post("/pending/{prepared_id}/confirm")
def confirm_pending(prepared_id: str, actor: ConsentedActor, db: Db) -> dict:
    prepared = _prepared_or_404(db, prepared_id)
    try:
        txn = pending.confirm(
            db, prepared, actor.account, ServerKeySigner(actor.account, master_key())
        )
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return txn_dict(txn)


@router.post("/pending/{prepared_id}/reject")
def reject_pending(prepared_id: str, body: NoteIn, actor: CurrentActor, db: Db) -> dict:
    prepared = _prepared_or_404(db, prepared_id)
    try:
        pending.reject(db, prepared, actor.account, body.note)
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return prepared_dict(prepared)


@router.post("/pending/{prepared_id}/cancel")
def cancel_pending(prepared_id: str, body: NoteIn, actor: CurrentActor, db: Db) -> dict:
    prepared = _prepared_or_404(db, prepared_id)
    try:
        pending.cancel(db, prepared, actor.account, actor.is_admin, body.note)
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return prepared_dict(prepared)


# --- disputes ------------------------------------------------------------------------------


class DisputeIn(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


@router.post("/transactions/{txn_id}/disputes", status_code=201)
def create_dispute(txn_id: str, body: DisputeIn, actor: ConsentedActor, db: Db) -> dict:
    txn = _txn_or_404(db, txn_id)
    try:
        dispute = dispute_service.open_dispute(
            db,
            txn=txn,
            actor=actor.account,
            reason=body.reason,
            dispute_days=get_settings().dispute_days,
        )
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return dispute_dict(dispute)


@router.get("/disputes")
def list_disputes(
    _actor: CurrentActor, db: Db, status: str | None = None, txn: str | None = None
) -> list[dict]:
    query = db.query(Dispute)
    if status:
        query = query.filter(Dispute.status == status)
    if txn:
        query = query.filter(Dispute.txn_id == txn)
    return [dispute_dict(d) for d in query.order_by(Dispute.created_at.desc()).limit(500)]


def _dispute_or_404(db: Session, dispute_id: str) -> Dispute:
    dispute = db.get(Dispute, dispute_id)
    if dispute is None:
        raise HTTPException(404, "No such dispute.")
    return dispute


@router.post("/disputes/{dispute_id}/accept")
def accept_dispute(dispute_id: str, body: NoteIn, actor: ConsentedActor, db: Db) -> dict:
    """Initiator or Kassa-Team: agree, and reverse the transaction."""
    dispute = _dispute_or_404(db, dispute_id)
    try:
        dispute_service.accept_dispute(
            db,
            dispute,
            actor=actor.account,
            is_admin=actor.is_admin,
            signer=ServerKeySigner(actor.account, master_key()),
            note=body.note,
        )
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return dispute_dict(dispute)


@router.post("/disputes/{dispute_id}/reject")
def reject_dispute(dispute_id: str, body: NoteIn, actor: AdminActor, db: Db) -> dict:
    dispute = _dispute_or_404(db, dispute_id)
    try:
        dispute_service.reject_dispute(
            db, dispute, actor=actor.account, is_admin=True, note=body.note
        )
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return dispute_dict(dispute)


@router.post("/disputes/{dispute_id}/withdraw")
def withdraw_dispute(dispute_id: str, actor: CurrentActor, db: Db) -> dict:
    dispute = _dispute_or_404(db, dispute_id)
    try:
        dispute_service.withdraw_dispute(db, dispute, actor=actor.account)
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return dispute_dict(dispute)


# --- house bank ----------------------------------------------------------------------------


def _house_bank(db: Session) -> Account:
    bank = account_service.house_bank(db)
    if bank is None:
        raise HTTPException(404, "No house bank.")
    return bank


@router.get("/house")
def house_status(_actor: CurrentActor, db: Db) -> dict:
    bank = _house_bank(db)
    data = account_dict(bank, balance_cents(db, bank.id))
    data["members_paying_levy"] = len(house.levy_members(db))
    return data


class PayoutIn(BaseModel):
    worker: str
    amount_cents: int = Field(gt=0)
    reason: str = Field(min_length=1, max_length=500)
    category: Literal["cleaning", "repair", "other"] = "cleaning"
    source_ref: str | None = Field(default=None, max_length=150)


@router.post("/house/payouts", status_code=201)
def create_payout(
    body: PayoutIn, actor: AdminActor, db: Db, idempotency_key: IdempotencyKey
) -> dict:
    """Kassa-Team pays a member from the house bank. The amount comes from outside."""
    try:
        txn = house.house_payout(
            db,
            actor=actor.account,
            signer=ServerKeySigner(actor.account, master_key()),
            bank=_house_bank(db),
            worker=_account_or_404(db, body.worker),
            amount_cents=body.amount_cents,
            reason=body.reason,
            category=body.category,
            source_ref=body.source_ref,
            idempotency_key=f"api:{actor.account.id}:{idempotency_key}",
        )
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return txn_dict(txn)


class LevyIn(BaseModel):
    # Total to collect; default: up to the account's levy target.
    total_cents: int | None = Field(default=None, gt=0)
    reason: str = Field(default="Umlage", min_length=1, max_length=500)
    account: str | None = None  # default: the house bank
    dry_run: bool = False


@router.post("/levies")
def create_levy(body: LevyIn, actor: AdminActor, db: Db, idempotency_key: IdempotencyKey) -> dict:
    """Collect the same share from every active member. ``dry_run`` only shows the plan."""
    target = _account_or_404(db, body.account) if body.account else _house_bank(db)
    try:
        plan = house.plan_levy(db, target, body.total_cents)
        result = {
            "account": target.id,
            "balance_cents": plan.balance_cents,
            "members": len(plan.members),
            "share_cents": plan.share_cents,
            "total_cents": plan.total_cents,
            "balance_after_cents": plan.balance_after_cents,
        }
        if not body.dry_run:
            txn = house.run_levy(
                db,
                plan,
                initiator=actor.account,
                # Glashaus signs levies: the Kassa-Team member pays a share too.
                signer=SystemSigner(master_key()),
                idempotency_key=f"api:{actor.account.id}:{idempotency_key}",
                reason=body.reason,
            )
            result["transaction"] = txn_dict(txn)
    except LedgerError as exc:
        raise _ledger_error(exc) from exc
    return result


# --- checkpoints ---------------------------------------------------------------------------


@router.get("/checkpoints")
def checkpoints(_actor: CurrentActor, db: Db) -> list[dict]:
    from glashaus.ledger.export import checkpoint_dict

    return [
        checkpoint_dict(c)
        | {
            "published_at": c.published_at.isoformat() if c.published_at else None,
            "publish_error": c.publish_error,
        }
        for c in list_checkpoints(db)
    ]


@router.post("/checkpoints", status_code=201)
def make_checkpoint(_admin: AdminActor, db: Db) -> dict:
    """Sign the chain head now (normally done daily) and publish it if configured."""
    from glashaus.ledger.export import checkpoint_dict

    checkpoint = create_checkpoint(db, master_key())
    if checkpoint is None:
        raise HTTPException(409, "Nothing new since the last checkpoint.")
    settings = get_settings()
    publish(checkpoint, settings.checkpoint_apprise_url, settings.base_url)
    return checkpoint_dict(checkpoint)


# --- service keys --------------------------------------------------------------------------


class ServiceKeyIn(BaseModel):
    service: str = Field(min_length=2, max_length=40)
    public_key: str = Field(description="base64 raw Ed25519 public key (32 bytes)")
    scopes: str = Field(description="space separated: transfer split booking_payment house_payout")


@router.get("/service-keys")
def service_keys(_actor: CurrentActor, db: Db) -> list[dict]:
    from glashaus.ledger.service import service_key_dict
    from glashaus.models import ServiceKey

    return [service_key_dict(k) for k in db.query(ServiceKey).order_by(ServiceKey.created_at)]


@router.post("/service-keys", status_code=201)
def register_service_key(body: ServiceKeyIn, _admin: AdminActor, db: Db) -> dict:
    """Kassa-Team registers the public key of a connected system."""
    from glashaus.keys import SigningKeyError
    from glashaus.keys import register_service_key as register
    from glashaus.ledger.service import service_key_dict

    try:
        key = register(db, service=body.service, public_key_b64=body.public_key, scopes=body.scopes)
    except SigningKeyError as exc:
        raise HTTPException(422, str(exc)) from exc
    return service_key_dict(key)


@router.post("/service-keys/{key_id}/revoke")
def revoke_service_key(key_id: str, _admin: AdminActor, db: Db) -> dict:
    from datetime import UTC, datetime

    from glashaus.keys import SYSTEM_SERVICE
    from glashaus.ledger.service import service_key_dict
    from glashaus.models import ServiceKey

    key = db.get(ServiceKey, key_id)
    if key is None:
        raise HTTPException(404, "No such key.")
    if key.service == SYSTEM_SERVICE:
        raise HTTPException(422, "The Glashaus key is rotated, not revoked here.")
    if key.revoked_at is None:
        key.revoked_at = datetime.now(UTC)
    db.flush()
    return service_key_dict(key)
