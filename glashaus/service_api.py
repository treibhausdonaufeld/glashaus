"""API for connected systems (bubble, meldesystem), under ``/api/v1/service``.

**Request authentication.** Every request carries five headers::

    X-Glashaus-Service:   bubble
    X-Glashaus-Key:       <service key id>
    X-Glashaus-Timestamp: <unix seconds>
    X-Glashaus-Nonce:     <random, new for every request, 16-64 characters>
    X-Glashaus-Signature: base64 Ed25519 signature over
        "<METHOD>\\n<path with query>\\n<timestamp>\\n<nonce>\\n<sha256 hex of body>"

The timestamp must be within five minutes, and a nonce is accepted only once.

**Booking is two steps**, so that the ledger entry itself carries the system's signature:

1. ``POST /transactions/prepare`` — Glashaus checks the request and returns the exact
   payload(s) with their ``tx_hash``. Nothing is booked yet.
2. ``POST /transactions/commit`` — the system sends an Ed25519 signature over each
   ``tx_hash`` (the raw 32 bytes). Glashaus appends the entries to the chain. Debits of
   members who want to confirm first (or who sign only with passkeys) wait for them.

A system can cancel what it booked itself with ``kind: "reversal"`` and ``reverses`` set to
the Idempotency-Key it used for the original (scope ``reversal``).

Members are named by their Authentik subject (``user_uid``); an account is created on
first mention. The ``Idempotency-Key`` header (e.g. ``bubble:booking:42``) makes retries
safe: preparing again returns the same payloads.
"""

import base64
import hashlib
import json
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus import accounts as account_service
from glashaus.api import Db, IdempotencyKey
from glashaus.categories import CATEGORIES
from glashaus.config import get_settings
from glashaus.ledger import flows, pending
from glashaus.ledger.service import LedgerError, build_payload, find_by_idempotency_key
from glashaus.models import (
    Account,
    AccountCategory,
    PreparedStatus,
    PreparedTxn,
    ServiceKey,
    Txn,
)
from glashaus.queries import prepared_dict, txn_dict

router = APIRouter(prefix="/api/v1/service", tags=["service"])

MAX_SKEW_SECONDS = 300
_seen: OrderedDict[str, float] = OrderedDict()


def _remember(nonce: str, now: float) -> bool:
    """False if this nonce was used before (replay)."""
    while _seen and next(iter(_seen.values())) < now - 2 * MAX_SKEW_SECONDS:
        _seen.popitem(last=False)
    if nonce in _seen:
        return False
    _seen[nonce] = now
    return True


def request_message(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    digest = hashlib.sha256(body).hexdigest()
    return f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{digest}".encode()


@dataclass
class Service:
    key: ServiceKey

    @property
    def name(self) -> str:
        return self.key.service

    def require(self, scope: str) -> None:
        if scope not in self.key.scope_set:
            raise HTTPException(403, f"Service key lacks the '{scope}' scope.")


async def get_service(
    request: Request,
    db: Db,
    service: Annotated[str, Header(alias="X-Glashaus-Service")],
    key_id: Annotated[str, Header(alias="X-Glashaus-Key")],
    timestamp: Annotated[str, Header(alias="X-Glashaus-Timestamp")],
    nonce: Annotated[str, Header(alias="X-Glashaus-Nonce", min_length=16, max_length=64)],
    signature: Annotated[str, Header(alias="X-Glashaus-Signature")],
) -> Service:
    key = db.get(ServiceKey, key_id)
    if key is None or key.service != service or key.revoked_at is not None:
        raise HTTPException(401, "Unknown or revoked service key.")
    try:
        sent = int(timestamp)
    except ValueError as exc:
        raise HTTPException(401, "Bad timestamp.") from exc
    now = time.time()
    if abs(now - sent) > MAX_SKEW_SECONDS:
        raise HTTPException(401, "Timestamp too far from server time.")
    path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    message = request_message(request.method, path, timestamp, nonce, await request.body())
    try:
        Ed25519PublicKey.from_public_bytes(key.public_key).verify(
            base64.b64decode(signature), message
        )
    except (InvalidSignature, ValueError) as exc:
        raise HTTPException(401, "Bad request signature.") from exc
    if not _remember(f"{key.id}:{nonce}", now):
        raise HTTPException(401, "Replayed request.")
    return Service(key)


CurrentService = Annotated[Service, Depends(get_service)]


# --- members -----------------------------------------------------------------------------


class MemberRef(BaseModel):
    user_uid: str = Field(min_length=1, max_length=255)
    # Used when the member has never logged in to Glashaus yet.
    display_name: str | None = Field(default=None, max_length=200)
    provider: str = "authentik"


def resolve_member(db: Session, ref: MemberRef) -> Account:
    account = account_service.find_by_identity(db, ref.provider, ref.user_uid)
    if account is None:
        account = account_service.provision_user(
            db,
            provider=ref.provider,
            user_uid=ref.user_uid,
            display_name=ref.display_name or ref.user_uid,
        )
    if account.category != AccountCategory.HUMAN:
        raise HTTPException(422, "Not a member account.")
    return account


@router.get("/members/{user_uid}")
def member(user_uid: str, service: CurrentService, db: Db, provider: str = "authentik") -> dict:
    from glashaus.ledger.service import balance_cents
    from glashaus.queries import account_dict

    account = account_service.find_by_identity(db, provider, user_uid)
    if account is None:
        raise HTTPException(404, "No account for this member yet.")
    return account_dict(account, balance_cents(db, account.id))


# --- prepare / commit --------------------------------------------------------------------


class ShareRef(MemberRef):
    amount_cents: int = Field(ge=0)


class PrepareIn(BaseModel):
    kind: Literal["transfer", "booking_payment", "split", "house_payout", "reversal"]
    reason: str = Field(min_length=1, max_length=500)
    category: str = "other"
    source_ref: str | None = Field(default=None, max_length=150)
    amount_cents: int | None = Field(default=None, gt=0)
    # transfer / booking_payment: payer -> recipient. split: payer gets paid by participants.
    payer: MemberRef | None = None
    recipient: MemberRef | None = None
    participants: list[ShareRef] = Field(default_factory=list, max_length=200)
    # house_payout: the house bank pays `recipient`; `actor` is who approved it (optional).
    actor: MemberRef | None = None
    # reversal: the Idempotency-Key this system used for the transaction to cancel.
    reverses: str | None = Field(default=None, max_length=150)


def _plans(db: Session, body: PrepareIn, service: Service, key: str) -> list[dict]:
    """Payload specs: (entries, initiator, idempotency key, confirm-by account or None)."""
    if body.category not in CATEGORIES:
        raise HTTPException(422, f"Unknown category '{body.category}'.")
    if body.kind in ("transfer", "booking_payment"):
        if body.payer is None or body.recipient is None or body.amount_cents is None:
            raise HTTPException(422, "payer, recipient and amount_cents are required.")
        payer, recipient = resolve_member(db, body.payer), resolve_member(db, body.recipient)
        if payer.id == recipient.id:
            raise HTTPException(422, "Payer and recipient must differ.")
        return [
            {
                "entries": [(payer, -body.amount_cents), (recipient, body.amount_cents)],
                "initiator": payer,
                "key": key,
                "confirm_by": payer if payer.passkey_only else None,
                "enforce_overdraft": True,
            }
        ]
    if body.kind == "split":
        if body.payer is None or not body.participants:
            raise HTTPException(422, "payer and participants are required.")
        payer = resolve_member(db, body.payer)
        plans = []
        for share in body.participants:
            participant = resolve_member(db, share)
            if participant.id == payer.id or share.amount_cents == 0:
                continue
            plans.append(
                {
                    "entries": [(participant, -share.amount_cents), (payer, share.amount_cents)],
                    "initiator": payer,
                    "key": f"{key}:{participant.id}",
                    "confirm_by": participant
                    if flows.needs_confirmation(participant, share.amount_cents)
                    else None,
                    "enforce_overdraft": False,
                }
            )
        if not plans:
            raise HTTPException(422, "Nobody to charge.")
        return plans
    if body.kind == "reversal":
        original = find_by_idempotency_key(db, f"{service.name}:{body.reverses or ''}")
        if original is None:
            raise HTTPException(404, "No transaction of this system with that key.")
        if original.kind == "reversal":
            raise HTTPException(422, "A reversal cannot be reversed; book again instead.")
        if db.scalars(select(Txn.id).where(Txn.reverses_id == original.id)).first():
            raise HTTPException(409, "Already reversed.")
        return [
            {
                "entries": [(p.account, -p.amount_cents) for p in original.postings],
                "initiator": original.initiator,
                "key": key,
                "confirm_by": None,
                "enforce_overdraft": False,
                "reverses": original,
            }
        ]
    # house_payout
    if body.recipient is None or body.amount_cents is None:
        raise HTTPException(422, "recipient and amount_cents are required.")
    bank = account_service.house_bank(db)
    if bank is None:
        raise HTTPException(422, "No house bank.")
    worker = resolve_member(db, body.recipient)
    initiator = resolve_member(db, body.actor) if body.actor else bank
    return [
        {
            "entries": [(bank, -body.amount_cents), (worker, body.amount_cents)],
            "initiator": initiator,
            "key": key,
            "confirm_by": None,
            "enforce_overdraft": True,
        }
    ]


@router.post("/transactions/prepare", status_code=201)
def prepare(
    body: PrepareIn, service: CurrentService, db: Db, idempotency_key: IdempotencyKey
) -> dict:
    """Fix the payload(s) to sign. Returns ``items`` with ``id`` and ``tx_hash`` each."""
    service.require(body.kind)
    key = f"{service.name}:{idempotency_key}"
    group = body.source_ref or (f"split:{key}" if body.kind == "split" else None)
    settings = get_settings()
    items = []
    try:
        for plan in _plans(db, body, service, key):
            booked = find_by_idempotency_key(db, plan["key"])
            if booked is not None:
                items.append({"id": booked.id, "status": "committed", "txn": txn_dict(booked)})
                continue
            existing = db.scalars(
                select(PreparedTxn).where(PreparedTxn.idempotency_key == plan["key"])
            ).first()
            if existing is None:
                payload = build_payload(
                    kind=body.kind,
                    entries=plan["entries"],
                    initiator=plan["initiator"],
                    idempotency_key=plan["key"],
                    reason=body.reason,
                    category=body.category,
                    unit=settings.unit,
                    source_system=service.name,
                    source_ref=plan["reverses"].id if plan.get("reverses") else group,
                    reverses_id=plan["reverses"].id if plan.get("reverses") else None,
                )
                existing = pending.prepare(
                    db,
                    payload,
                    [],
                    status=PreparedStatus.AWAITING_SIGNATURE,
                    awaiting_account=plan["confirm_by"],
                    group_id=group,
                    enforce_overdraft=plan["enforce_overdraft"],
                    valid_for=timedelta(days=settings.confirmation_days),
                )
            items.append(prepared_dict(existing))
    except LedgerError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"items": items}


class SignatureIn(BaseModel):
    id: str
    signature: str  # base64 Ed25519 over the 32 raw bytes of tx_hash


class CommitIn(BaseModel):
    signatures: list[SignatureIn] = Field(min_length=1, max_length=200)


@router.post("/transactions/commit")
def commit(body: CommitIn, service: CurrentService, db: Db) -> dict:
    """Sign prepared entries. Entries needing a member's confirmation wait for it."""
    results = []
    for item in body.signatures:
        prepared = db.get(PreparedTxn, item.id)
        if prepared is None:
            raise HTTPException(404, f"No prepared entry {item.id}.")
        payload = json.loads(prepared.payload_json)
        if payload["source_system"] != service.name:
            raise HTTPException(403, "This entry was prepared by another system.")
        if prepared.status == PreparedStatus.COMMITTED:
            results.append({"id": prepared.id, "status": prepared.status})
            continue
        if prepared.status != PreparedStatus.AWAITING_SIGNATURE:
            raise HTTPException(409, f"Entry {item.id} is {prepared.status}.")
        record = {
            "method": "service",
            "signer": f"service:{service.name}",
            "key_id": service.key.id,
            "sig": item.signature,
        }
        try:
            if prepared.awaiting_account_id is not None:
                # Check the signature now; the member's confirmation completes it later.
                from glashaus.ledger.service import check_signatures

                check_signatures(db, payload, [record])
                prepared.signatures_json = json.dumps([record])
                prepared.status = PreparedStatus.AWAITING_CONFIRMATION
                db.flush()
                results.append(prepared_dict(prepared))
            else:
                txn = pending.add_signatures(db, prepared, [record])
                results.append({"id": prepared.id, "status": "committed", "txn": txn_dict(txn)})
        except LedgerError as exc:
            raise HTTPException(422, f"{item.id}: {exc}") from exc
    return {"items": results}


@router.get("/transactions/{prepared_id}")
def status(prepared_id: str, service: CurrentService, db: Db) -> dict:
    prepared = db.get(PreparedTxn, prepared_id)
    if prepared is None:
        raise HTTPException(404, "No such entry.")
    return prepared_dict(prepared)
