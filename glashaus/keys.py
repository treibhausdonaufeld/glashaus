"""Server-held signing keys.

Every account that initiates transactions gets an Ed25519 key pair. The private key is
encrypted with AES-GCM under ``GLASHAUS_MASTER_KEY`` (the account id is the associated data,
so a key blob cannot be moved to another account). Public keys are kept forever, so old
signatures stay verifiable after a key is revoked or rotated.

What a server signature proves: Glashaus attests that the logged-in user did this. Someone
holding the master key could forge new entries; rewriting existing ones is caught by the hash
chain. Passkeys (phase 2) remove that trust in the server for users who opt in.
"""

import base64
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus.models import Account, ServiceKey, SignatureMethod, UserKey

_NONCE_BYTES = 12


class SigningKeyError(Exception):
    """The master key is missing or wrong, or a key cannot sign."""


def load_master_key(encoded: str) -> bytes:
    if not encoded:
        raise SigningKeyError("GLASHAUS_MASTER_KEY is not set.")
    try:
        key = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except ValueError as exc:
        raise SigningKeyError("GLASHAUS_MASTER_KEY is not valid base64.") from exc
    if len(key) != 32:
        raise SigningKeyError("GLASHAUS_MASTER_KEY must decode to exactly 32 bytes.")
    return key


def generate_master_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


def _public_bytes(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _encrypt(master_key: bytes, account_id: str, raw: bytes) -> bytes:
    nonce = os.urandom(_NONCE_BYTES)
    return nonce + AESGCM(master_key).encrypt(nonce, raw, account_id.encode())


def _decrypt(master_key: bytes, account_id: str, blob: bytes) -> bytes:
    nonce, ciphertext = blob[:_NONCE_BYTES], blob[_NONCE_BYTES:]
    return AESGCM(master_key).decrypt(nonce, ciphertext, account_id.encode())


def active_server_key(session: Session, account: Account) -> UserKey | None:
    return session.scalars(
        select(UserKey)
        .where(
            UserKey.account_id == account.id,
            UserKey.method == SignatureMethod.SERVER,
            UserKey.revoked_at.is_(None),
        )
        .order_by(UserKey.created_at.desc())
    ).first()


def ensure_server_key(session: Session, account: Account, master_key: bytes) -> UserKey:
    """Return the account's active server key, creating one on first use."""
    existing = active_server_key(session, account)
    if existing is not None:
        return existing
    private = Ed25519PrivateKey.generate()
    raw = private.private_bytes_raw()
    key = UserKey(
        account_id=account.id,
        method=SignatureMethod.SERVER,
        public_key=_public_bytes(private),
        encrypted_private_key=_encrypt(master_key, account.id, raw),
    )
    session.add(key)
    session.flush()
    return key


def sign_with_server_key(key: UserKey, master_key: bytes, message: bytes) -> str:
    if key.encrypted_private_key is None:
        raise SigningKeyError("This key has no server-held private part.")
    raw = _decrypt(master_key, key.account_id, key.encrypted_private_key)
    private = Ed25519PrivateKey.from_private_bytes(raw)
    return base64.b64encode(private.sign(message)).decode()


# --- Service keys -------------------------------------------------------------------------

SYSTEM_SERVICE = "glashaus"
# Transaction kinds a connected system may sign (its key's scopes are a subset).
SERVICE_SCOPES = ("transfer", "split", "booking_payment", "house_payout", "reversal")


def active_service_keys(session: Session, service: str) -> list[ServiceKey]:
    return list(
        session.scalars(
            select(ServiceKey)
            .where(ServiceKey.service == service, ServiceKey.revoked_at.is_(None))
            .order_by(ServiceKey.created_at.desc())
        )
    )


def ensure_system_key(session: Session, master_key: bytes) -> ServiceKey:
    """The key Glashaus itself signs with (scheduled levies, checkpoints, imports)."""
    existing = active_service_keys(session, SYSTEM_SERVICE)
    if existing:
        return existing[0]
    private = Ed25519PrivateKey.generate()
    key = ServiceKey(
        service=SYSTEM_SERVICE,
        public_key=_public_bytes(private),
        encrypted_private_key=_encrypt(
            master_key, f"service:{SYSTEM_SERVICE}", private.private_bytes_raw()
        ),
        scopes="levy checkpoint import house_payout",
    )
    session.add(key)
    session.flush()
    return key


def sign_with_system_key(key: ServiceKey, master_key: bytes, message: bytes) -> str:
    if key.encrypted_private_key is None:
        raise SigningKeyError("This service key has no server-held private part.")
    raw = _decrypt(master_key, f"service:{key.service}", key.encrypted_private_key)
    return base64.b64encode(Ed25519PrivateKey.from_private_bytes(raw).sign(message)).decode()


def register_service_key(
    session: Session, *, service: str, public_key_b64: str, scopes: str
) -> ServiceKey:
    """Register the public Ed25519 key of a connected system (bubble, meldesystem)."""
    service = service.strip().lower()
    if not service.isidentifier() or service == SYSTEM_SERVICE:
        raise SigningKeyError("Invalid service name.")
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
        Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise SigningKeyError("The public key must be a base64 raw Ed25519 key.") from exc
    scope_list = scopes.split()
    unknown = sorted(set(scope_list) - set(SERVICE_SCOPES))
    if not scope_list or unknown:
        raise SigningKeyError(f"Scopes must be some of {', '.join(SERVICE_SCOPES)}.")
    key = ServiceKey(service=service, public_key=raw, scopes=" ".join(sorted(set(scope_list))))
    session.add(key)
    session.flush()
    return key
