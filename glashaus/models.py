"""Database models.

The ledger is double-entry and append-only:

* every :class:`Txn` carries two or more :class:`Posting` rows whose amounts sum to zero;
* ``txn``, ``posting`` and ``signature`` rows are never updated or deleted (database triggers
  enforce this); corrections are reversal transactions;
* balances are derived by summing postings, never stored;
* each transaction is hashed, signed and linked into a hash chain (see
  :mod:`glashaus.ledger.service`).

Amounts are integer cents of the unit (THC, 1 THC = 1 €).
"""

import enum
import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def new_id() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class AccountCategory(enum.StrEnum):
    """The fixed part of an account type. Everything else is configurable data."""

    HUMAN = "human"  # a person who logs in
    SYSTEM = "system"  # a non-human account run by the house (house bank, later funds)
    EXTERNAL = "external"  # a counterparty outside the community (shop, landlord, ...)


class SignatureMethod(enum.StrEnum):
    SERVER = "server"  # per-user Ed25519 key held encrypted by the server
    PASSKEY = "passkey"  # WebAuthn assertion from the user's device (phase 2)
    SERVICE = "service"  # a source system (bubble, meldesystem) on behalf of a user (phase 3)
    IMPORTED = "imported"  # legacy history imported from another ledger (phase 3)


class TxnKind(enum.StrEnum):
    TRANSFER = "transfer"
    EXCHANGE = "exchange"  # € paid off-platform, THC sent in return
    SPLIT = "split"
    HOUSE_PAYOUT = "house_payout"
    LEVY = "levy"
    BOOKING_PAYMENT = "booking_payment"
    REVERSAL = "reversal"
    IMPORT = "import"


class AccountType(Base):
    """A kind of account. Adding a new one (e.g. ``foodcoop``) is a row, not a migration."""

    __tablename__ = "account_type"

    slug: Mapped[str] = mapped_column(String(40), primary_key=True)
    category: Mapped[str] = mapped_column(String(20))
    label: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(Text, default="")
    # Lowest balance allowed, in cents (<= 0). NULL means unlimited (e.g. external accounts).
    default_overdraft_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Shown in the recipient picker of the send form.
    selectable: Mapped[bool] = mapped_column(Boolean, default=True)
    # May be topped up by a levy on all members (phase 2).
    levy_target: Mapped[bool] = mapped_column(Boolean, default=False)
    # Only one account of this type may exist (e.g. the house bank).
    singleton: Mapped[bool] = mapped_column(Boolean, default=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        CheckConstraint(
            "category IN ('human', 'system', 'external')", name="account_type_category_valid"
        ),
        CheckConstraint(
            "default_overdraft_cents IS NULL OR default_overdraft_cents <= 0",
            name="account_type_overdraft_not_positive",
        ),
    )


class Account(Base):
    __tablename__ = "account"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    type_slug: Mapped[str] = mapped_column(ForeignKey("account_type.slug"))
    # Subject id at the identity provider (OIDC ``sub``). NULL for system/external accounts.
    user_uid: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Origin of the account: "authentik" (OIDC login), "manual", "system", "import:bubble", ...
    provisioned_by: Mapped[str] = mapped_column(String(64))
    display_name: Mapped[str] = mapped_column(String(200))
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Overrides the type's default. NULL = use the type default.
    overdraft_limit_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # When the member agreed that all their transactions are visible to everyone.
    consented_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    frozen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Debits by others above this amount wait for the member's confirmation. NULL = never.
    debit_confirm_above_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Only passkey signatures may move money out of this account (not the server key).
    passkey_only: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    # For levy targets (e.g. the house bank): collect from all members when the balance drops
    # below the threshold, up to the target. NULL threshold = no automatic levy.
    levy_threshold_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    levy_target_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # UI preference: "auto" (follow the device), "light" or "dark".
    ui_theme: Mapped[str] = mapped_column(String(10), default="auto", server_default="auto")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    type: Mapped[AccountType] = relationship(lazy="joined")

    __table_args__ = (
        UniqueConstraint("provisioned_by", "user_uid", name="account_identity_unique"),
        CheckConstraint(
            "overdraft_limit_cents IS NULL OR overdraft_limit_cents <= 0",
            name="account_overdraft_not_positive",
        ),
    )

    @property
    def category(self) -> str:
        return self.type.category

    @property
    def effective_overdraft_cents(self) -> int | None:
        """Lowest allowed balance in cents, or None if unlimited."""
        if self.overdraft_limit_cents is not None:
            return self.overdraft_limit_cents
        return self.type.default_overdraft_cents


class KeyFormat(enum.StrEnum):
    ED25519_RAW = "ed25519-raw"  # 32 raw bytes
    SPKI_DER = "spki-der"  # DER SubjectPublicKeyInfo (passkeys: EC P-256, Ed25519 or RSA)


class UserKey(Base):
    """A public key that can sign for an account. Keys are revoked, never deleted."""

    __tablename__ = "user_key"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    account_id: Mapped[str] = mapped_column(ForeignKey("account.id"))
    method: Mapped[str] = mapped_column(String(20))
    public_key: Mapped[bytes] = mapped_column(LargeBinary)
    key_format: Mapped[str] = mapped_column(
        String(20), default=KeyFormat.ED25519_RAW, server_default="ed25519-raw"
    )
    # AES-GCM encrypted private key, only for method "server".
    encrypted_private_key: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    # Passkeys only.
    credential_id: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    sign_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    label: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("user_key_account_idx", "account_id", "method"),
        Index("user_key_credential_idx", "credential_id", unique=True),
    )


class ServiceKey(Base):
    """Key of a connected system (bubble, meldesystem) or of Glashaus itself ("glashaus").

    Services sign transactions on behalf of a member who acted in that system. Only the
    internal "glashaus" key has a server-held private part (for levies, checkpoints, imports).
    """

    __tablename__ = "service_key"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    service: Mapped[str] = mapped_column(String(40), index=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary)
    encrypted_private_key: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    # Space-separated permissions, e.g. "transfer split booking_payment".
    scopes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def scope_set(self) -> set[str]:
        return set(self.scopes.split())


class PreparedStatus(enum.StrEnum):
    AWAITING_SIGNATURE = "awaiting_signature"  # e.g. waiting for a passkey or a service
    AWAITING_CONFIRMATION = "awaiting_confirmation"  # a debited member must confirm
    COMMITTED = "committed"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


class PreparedTxn(Base):
    """A transaction whose payload is fixed and hashed but which is not in the chain yet.

    Signatures are collected against ``tx_hash``; once complete, the transaction is committed
    unchanged. Used for passkey signing, service prepare/commit and debits that need the
    debited member's confirmation.
    """

    __tablename__ = "prepared_txn"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)  # = payload id
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(30), index=True)
    payload_json: Mapped[str] = mapped_column(Text)
    tx_hash: Mapped[str] = mapped_column(String(64))
    idempotency_key: Mapped[str] = mapped_column(String(200), unique=True)
    initiator_id: Mapped[str] = mapped_column(ForeignKey("account.id"))
    # Signature records collected so far (JSON list).
    signatures_json: Mapped[str] = mapped_column(Text, default="[]")
    # Account that still has to confirm (AWAITING_CONFIRMATION).
    awaiting_account_id: Mapped[str | None] = mapped_column(
        ForeignKey("account.id"), nullable=True, index=True
    )
    # Splits: all parts share a group id.
    group_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    enforce_overdraft: Mapped[bool] = mapped_column(Boolean, default=True)
    committed_txn_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by_id: Mapped[str | None] = mapped_column(ForeignKey("account.id"), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)

    initiator: Mapped[Account] = relationship(foreign_keys=[initiator_id], lazy="joined")


class DisputeStatus(enum.StrEnum):
    OPEN = "open"
    ACCEPTED = "accepted"  # reversed
    REJECTED = "rejected"
    WITHDRAWN = "withdrawn"


class Dispute(Base):
    """A member objects to a transaction that touched their account."""

    __tablename__ = "dispute"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    txn_id: Mapped[str] = mapped_column(ForeignKey("txn.id"), index=True)
    opened_by_id: Mapped[str] = mapped_column(ForeignKey("account.id"))
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default=DisputeStatus.OPEN, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by_id: Mapped[str | None] = mapped_column(ForeignKey("account.id"), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    reversal_txn_id: Mapped[str | None] = mapped_column(String(36), nullable=True)

    opened_by: Mapped[Account] = relationship(foreign_keys=[opened_by_id], lazy="joined")
    resolved_by: Mapped[Account | None] = relationship(foreign_keys=[resolved_by_id], lazy="joined")


class Checkpoint(Base):
    """A signed statement of the chain head, published outside Glashaus (e.g. Matrix)."""

    __tablename__ = "checkpoint"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    entry_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[str] = mapped_column(String(32))
    key_id: Mapped[str] = mapped_column(String(36))
    signature: Mapped[str] = mapped_column(Text)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    publish_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class ChainHead(Base):
    """Single row pointing at the latest chain entry. Locked while appending."""

    __tablename__ = "chain_head"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    seq: Mapped[int] = mapped_column(Integer, default=0)
    entry_hash: Mapped[str] = mapped_column(String(64))


class Txn(Base):
    """One immutable, balanced, signed movement of THC."""

    __tablename__ = "txn"

    # Position in the hash chain. Assigned on append; 1, 2, 3, ...
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    id: Mapped[str] = mapped_column(String(36), unique=True)
    # ISO 8601 UTC, exactly as in the signed payload.
    created_at: Mapped[str] = mapped_column(String(32), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    unit: Mapped[str] = mapped_column(String(8))
    reason: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(40))
    source_system: Mapped[str] = mapped_column(String(40))
    source_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    initiator_id: Mapped[str] = mapped_column(ForeignKey("account.id"))
    idempotency_key: Mapped[str] = mapped_column(String(200), unique=True)
    reverses_id: Mapped[str | None] = mapped_column(
        ForeignKey("txn.id"), nullable=True, unique=True
    )
    # Canonical JSON of what was signed, and its SHA-256.
    payload_json: Mapped[str] = mapped_column(Text)
    tx_hash: Mapped[str] = mapped_column(String(64))
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True)

    postings: Mapped[list["Posting"]] = relationship(
        back_populates="txn", order_by="Posting.id", lazy="selectin"
    )
    signatures: Mapped[list["Signature"]] = relationship(
        back_populates="txn", order_by="Signature.id", lazy="selectin"
    )
    initiator: Mapped[Account] = relationship(lazy="joined")


class Posting(Base):
    """One account's signed share of a transaction: negative leaves, positive arrives."""

    __tablename__ = "posting"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    txn_seq: Mapped[int] = mapped_column(ForeignKey("txn.seq"))
    account_id: Mapped[str] = mapped_column(ForeignKey("account.id"))
    amount_cents: Mapped[int] = mapped_column(Integer)

    txn: Mapped[Txn] = relationship(back_populates="postings")
    account: Mapped[Account] = relationship(lazy="joined")

    __table_args__ = (
        CheckConstraint("amount_cents <> 0", name="posting_not_zero"),
        Index("posting_account_idx", "account_id", "txn_seq"),
    )


class Signature(Base):
    __tablename__ = "signature"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    txn_seq: Mapped[int] = mapped_column(ForeignKey("txn.seq"))
    method: Mapped[str] = mapped_column(String(20))
    # Who signed: an account (server/passkey) or a service name (service/imported).
    signer_account_id: Mapped[str | None] = mapped_column(ForeignKey("account.id"), nullable=True)
    signer_service: Mapped[str | None] = mapped_column(String(40), nullable=True)
    key_id: Mapped[str] = mapped_column(String(36))
    # Base64 signature over the transaction hash.
    signature: Mapped[str] = mapped_column(Text)
    # Method-specific extras as canonical JSON (e.g. WebAuthn authenticatorData).
    extra_json: Mapped[str | None] = mapped_column(Text, nullable=True)

    txn: Mapped[Txn] = relationship(back_populates="signatures")
    signer_account: Mapped[Account | None] = relationship(lazy="joined")


# Tables whose rows may never change once written.
APPEND_ONLY_TABLES = ("txn", "posting", "signature")
