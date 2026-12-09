"""REST API under ``/api/v1`` (OpenAPI docs at ``/api/docs``).

Authentication: the browser session cookie, or ``Authorization: Bearer <Authentik JWT>``.
Writes need an ``Idempotency-Key`` header, so a retried request books only once.
Service clients for bubble and meldesystem (signed requests, scopes) come in phase 3.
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
from glashaus.config import get_settings
from glashaus.db import session_scope
from glashaus.keys import load_master_key
from glashaus.ledger import flows
from glashaus.ledger.export import build_export, check_database
from glashaus.ledger.service import LedgerError, balance_cents
from glashaus.models import Account, AccountType, Txn, TxnKind
from glashaus.queries import (
    account_dict,
    account_type_dict,
    accounts_with_balances,
    list_transactions,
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
