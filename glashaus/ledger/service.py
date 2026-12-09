"""The only supported way to write to the ledger.

A write has three steps:

1. :func:`build_payload` fixes *what* happens (postings, reason, ...) and validates it;
2. signatures are collected over ``tx_hash(payload)``: right away (server key, system key) or
   later (passkey in the browser, a connected service, a member confirming a debit), in which
   case the payload waits as a :class:`~glashaus.models.PreparedTxn`;
3. :func:`commit` checks the signatures with the same code the independent verifier uses,
   checks balances and limits, and appends the entry to the hash chain.

Guarantees: postings sum to zero and are written atomically; debited accounts stay within
their limit (unless the flow says otherwise, e.g. reversals and levies); every entry is signed
by someone entitled to; a repeated ``idempotency_key`` returns the original transaction.

The ledger core was ported from bubble's ``bubble.ledger.services``.
"""

import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from urllib.parse import urlparse

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from glashaus.canonical import GENESIS_HASH, canonical_json, entry_hash, tx_hash
from glashaus.keys import (
    ensure_server_key,
    ensure_system_key,
    sign_with_server_key,
    sign_with_system_key,
)
from glashaus.models import (
    Account,
    ChainHead,
    Posting,
    PreparedStatus,
    ServiceKey,
    Signature,
    SignatureMethod,
    Txn,
    TxnKind,
    UserKey,
    new_id,
)
from glashaus.verify import KeyRing, verify_signature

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


# --- signers -----------------------------------------------------------------------------


class Signer(Protocol):
    """Produces signature records over a transaction hash."""

    def sign(
        self, session: Session, tx_hash_hex: str, payload: dict | None = None
    ) -> list[dict]: ...


def debited(payload: dict | None, account_id: str) -> bool:
    """Whether money leaves this account in the payload (None: assume yes)."""
    if payload is None:
        return True
    return any(p["account"] == account_id and p["amount"] < 0 for p in payload["postings"])


class SignatureDeferred(Exception):  # noqa: N818 - control flow, not an error
    """The signature must come from the member's device (passkey)."""

    def __init__(self, account_id: str, tx_hash_hex: str):
        super().__init__(account_id, tx_hash_hex)
        self.account_id = account_id
        self.tx_hash_hex = tx_hash_hex


class NeedsPasskey(Exception):  # noqa: N818 - control flow, not an error
    """Raised by :func:`record_transaction`: the payload is stored as a prepared transaction
    and waits for a passkey assertion over ``tx_hash``. The caller must commit the session."""

    def __init__(self, prepared_id: str, account_id: str, tx_hash_hex: str):
        super().__init__(prepared_id, account_id, tx_hash_hex)
        self.prepared_id = prepared_id
        self.account_id = account_id
        self.tx_hash_hex = tx_hash_hex


@dataclass
class ServerKeySigner:
    """Signs with the account's server-held Ed25519 key (created on first use)."""

    account: Account
    master_key: bytes

    def sign(self, session: Session, tx_hash_hex: str, payload: dict | None = None) -> list[dict]:
        if self.account.passkey_only and debited(payload, self.account.id):
            raise LedgerError(f"„{self.account.display_name}“ bestätigt Buchungen nur mit Passkey.")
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


@dataclass
class SystemSigner:
    """Signs as Glashaus itself, e.g. for scheduled levies and imports."""

    master_key: bytes
    method: SignatureMethod = SignatureMethod.SERVICE

    def sign(self, session: Session, tx_hash_hex: str, payload: dict | None = None) -> list[dict]:
        key = ensure_system_key(session, self.master_key)
        sig = sign_with_system_key(key, self.master_key, bytes.fromhex(tx_hash_hex))
        return [
            {
                "method": self.method.value,
                "signer": f"service:{key.service}",
                "key_id": key.id,
                "sig": sig,
            }
        ]


@dataclass
class PersonSigner:
    """A member signing their own action.

    Money leaving the member's own account is signed on their device when they have a passkey
    (raises :class:`SignatureDeferred`); everything else uses the server key.
    """

    account: Account
    master_key: bytes

    def sign(self, session: Session, tx_hash_hex: str, payload: dict | None = None) -> list[dict]:
        if debited(payload, self.account.id) and has_passkey(session, self.account):
            raise SignatureDeferred(self.account.id, tx_hash_hex)
        return ServerKeySigner(self.account, self.master_key).sign(session, tx_hash_hex, payload)


def has_passkey(session: Session, account: Account) -> bool:
    return (
        session.scalars(
            select(UserKey.id).where(
                UserKey.account_id == account.id,
                UserKey.method == SignatureMethod.PASSKEY,
                UserKey.revoked_at.is_(None),
            )
        ).first()
        is not None
    )


# --- key ring ----------------------------------------------------------------------------


def user_key_dict(key: UserKey) -> dict:
    return {
        "id": key.id,
        "account_id": key.account_id,
        "method": key.method,
        "key_format": key.key_format,
        "public_key": base64.b64encode(key.public_key).decode(),
        "created_at": iso_z(key.created_at),
        "revoked_at": iso_z(key.revoked_at) if key.revoked_at else None,
    }


def service_key_dict(key: ServiceKey) -> dict:
    return {
        "id": key.id,
        "service": key.service,
        "key_format": "ed25519-raw",
        "public_key": base64.b64encode(key.public_key).decode(),
        "scopes": key.scopes,
        "created_at": iso_z(key.created_at),
        "revoked_at": iso_z(key.revoked_at) if key.revoked_at else None,
    }


def webauthn_settings() -> tuple[str, list[str]]:
    """Relying-party id and allowed origins, derived from the public base URL."""
    from glashaus.config import get_settings

    settings = get_settings()
    parsed = urlparse(settings.base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return parsed.hostname or "localhost", [origin, *settings.extra_origins]


def keyring_for(session: Session, records: list[dict]) -> KeyRing:
    key_ids = [r.get("key_id") for r in records]
    rp_id, origins = webauthn_settings()
    return KeyRing(
        user_keys={
            k.id: user_key_dict(k)
            for k in session.scalars(select(UserKey).where(UserKey.id.in_(key_ids)))
        },
        service_keys={
            k.id: service_key_dict(k)
            for k in session.scalars(select(ServiceKey).where(ServiceKey.id.in_(key_ids)))
        },
        rp_id=rp_id,
        origins=origins,
    )


def check_signatures(session: Session, payload: dict, records: list[dict]) -> None:
    """Raise LedgerError unless every record is valid and authorized for this payload."""
    if not records:
        raise LedgerError("Eine Buchung muss signiert sein.")
    hash_hex = tx_hash(payload)
    ring = keyring_for(session, records)
    for record in records:
        problem = verify_signature(record, payload, hash_hex, ring)
        if problem is not None:
            raise LedgerError(f"Ungültige Signatur: {problem}")
        if record["method"] == SignatureMethod.SERVER:
            signer = session.get(Account, record["signer"])
            if signer is not None and signer.passkey_only and debited(payload, signer.id):
                raise LedgerError(f"„{signer.display_name}“ bestätigt Buchungen nur mit Passkey.")


# --- stored signatures -------------------------------------------------------------------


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


def _signature_row(record: dict, seq: int) -> Signature:
    signer = record["signer"]
    is_service = signer.startswith("service:")
    return Signature(
        txn_seq=seq,
        method=record["method"],
        signer_account_id=None if is_service else signer,
        signer_service=signer.removeprefix("service:") if is_service else None,
        key_id=record["key_id"],
        signature=record["sig"],
        extra_json=canonical_json(record["extra"]) if "extra" in record else None,
    )


# --- balances ----------------------------------------------------------------------------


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


# --- payload -----------------------------------------------------------------------------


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


def build_payload(  # noqa: PLR0913 - keyword-only fields of one ledger write
    *,
    kind: TxnKind | str,
    entries: list[tuple[Account, int]],
    initiator: Account,
    idempotency_key: str,
    reason: str,
    category: str,
    unit: str = "THC",
    source_system: str = "glashaus",
    source_ref: str | None = None,
    reverses_id: str | None = None,
    now: datetime | None = None,
) -> dict:
    """Validate and fix the content of a transaction. Nothing is written yet."""
    _validate_entries(entries)
    reason = reason.strip()
    if not reason:
        raise LedgerError("Bitte einen Grund angeben.")
    if not idempotency_key:
        raise LedgerError("Ein Idempotenz-Schlüssel fehlt.")
    postings = sorted(
        ({"account": account.id, "amount": amount} for account, amount in entries),
        key=lambda p: p["account"],
    )
    return {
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
        "reverses": reverses_id,
        "postings": postings,
    }


# --- commit ------------------------------------------------------------------------------


def _lock_chain_head(session: Session) -> ChainHead:
    """Lock the chain head (row lock on PostgreSQL; SQLite is already BEGIN IMMEDIATE)."""
    head = session.scalars(select(ChainHead).where(ChainHead.id == 1).with_for_update()).first()
    if head is None:
        head = ChainHead(id=1, seq=0, entry_hash=GENESIS_HASH)
        session.add(head)
        session.flush()
    return head


def check_accounts(session: Session, payload: dict, *, enforce_overdraft: bool) -> None:
    for posting in payload["postings"]:
        account = session.get(Account, posting["account"])
        if account is None:
            raise LedgerError("Unbekanntes Konto.")
        amount = posting["amount"]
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


def find_by_idempotency_key(session: Session, key: str) -> Txn | None:
    return session.scalars(select(Txn).where(Txn.idempotency_key == key)).first()


def commit(
    session: Session, payload: dict, signatures: list[dict], *, enforce_overdraft: bool = True
) -> Txn:
    """Append a signed payload to the chain, or return the transaction already booked."""
    head = _lock_chain_head(session)
    existing = find_by_idempotency_key(session, payload["idempotency_key"])
    if existing is not None:
        return existing
    if payload.get("v") != PAYLOAD_VERSION:
        raise LedgerError("Unbekannte Payload-Version.")

    check_accounts(session, payload, enforce_overdraft=enforce_overdraft)
    check_signatures(session, payload, signatures)

    hash_hex = tx_hash(payload)
    seq = head.seq + 1
    link = entry_hash(seq=seq, prev_hash=head.entry_hash, tx_hash=hash_hex, signatures=signatures)
    txn = Txn(
        seq=seq,
        id=payload["id"],
        created_at=payload["created_at"],
        kind=payload["kind"],
        unit=payload["unit"],
        reason=payload["reason"],
        category=payload["category"],
        source_system=payload["source_system"],
        source_ref=payload["source_ref"],
        initiator_id=payload["initiator"],
        idempotency_key=payload["idempotency_key"],
        reverses_id=payload["reverses"],
        payload_json=canonical_json(payload),
        tx_hash=hash_hex,
        prev_hash=head.entry_hash,
        entry_hash=link,
    )
    session.add(txn)
    session.flush()
    session.add_all(
        Posting(txn_seq=seq, account_id=p["account"], amount_cents=p["amount"])
        for p in payload["postings"]
    )
    session.add_all(_signature_row(record, seq) for record in signatures)
    head.seq = seq
    head.entry_hash = link
    session.flush()
    session.refresh(txn)
    return txn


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
    """Build, sign right away and commit. For signatures collected later see PreparedTxn."""
    existing = find_by_idempotency_key(session, idempotency_key)
    if existing is not None:
        return existing
    payload = build_payload(
        kind=kind,
        entries=entries,
        initiator=initiator,
        idempotency_key=idempotency_key,
        reason=reason,
        category=category,
        unit=unit,
        source_system=source_system,
        source_ref=source_ref,
        reverses_id=reverses.id if reverses is not None else None,
        now=now,
    )
    hash_hex = tx_hash(payload)
    try:
        signatures = signer.sign(session, hash_hex, payload)
    except SignatureDeferred as deferred:
        from glashaus.ledger.pending import prepare

        # Check limits now, so the member is not asked to sign something that cannot be booked.
        check_accounts(session, payload, enforce_overdraft=enforce_overdraft)
        prepared = prepare(
            session,
            payload,
            [],
            status=PreparedStatus.AWAITING_SIGNATURE,
            enforce_overdraft=enforce_overdraft,
            valid_for=timedelta(minutes=10),
        )
        raise NeedsPasskey(prepared.id, deferred.account_id, hash_hex) from None
    return commit(session, payload, signatures, enforce_overdraft=enforce_overdraft)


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
