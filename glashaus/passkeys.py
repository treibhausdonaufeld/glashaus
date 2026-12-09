"""Passkeys (WebAuthn): register a member's device key and turn assertions into signatures.

No attestation is required ("none"): the browser hands over the credential's public key as
SPKI DER (``getPublicKey()``), which is what the verifier needs. Signing a transaction is a
WebAuthn assertion whose challenge is the 32-byte ``tx_hash``; the stored record keeps
``authenticatorData`` and ``clientDataJSON`` so anyone can check it offline.
"""

import base64
import hashlib
import json
import secrets
from datetime import UTC, datetime

from cryptography.hazmat.primitives.serialization import load_der_public_key
from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus.ledger.service import LedgerError, webauthn_settings
from glashaus.models import Account, KeyFormat, SignatureMethod, UserKey
from glashaus.verify import b64url_decode, b64url_encode

# COSE algorithm ids the browser may pick: ES256, EdDSA, RS256.
ALGORITHMS = (-7, -8, -257)


class PasskeyError(LedgerError):
    pass


def new_challenge() -> bytes:
    return secrets.token_bytes(32)


def active_passkeys(session: Session, account: Account) -> list[UserKey]:
    return list(
        session.scalars(
            select(UserKey)
            .where(
                UserKey.account_id == account.id,
                UserKey.method == SignatureMethod.PASSKEY,
                UserKey.revoked_at.is_(None),
            )
            .order_by(UserKey.created_at)
        )
    )


def creation_options(session: Session, account: Account, challenge: bytes) -> dict:
    """Options for ``navigator.credentials.create`` (binary fields as base64url)."""
    rp_id, _origins = webauthn_settings()
    return {
        "challenge": b64url_encode(challenge),
        "rp": {"id": rp_id, "name": "Glashaus"},
        "user": {
            "id": b64url_encode(account.id.encode()),
            "name": account.email or account.display_name,
            "displayName": account.display_name,
        },
        "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in ALGORITHMS],
        "authenticatorSelection": {"residentKey": "preferred", "userVerification": "preferred"},
        "attestation": "none",
        "timeout": 120000,
        "excludeCredentials": [
            {"type": "public-key", "id": b64url_encode(k.credential_id)}
            for k in active_passkeys(session, account)
            if k.credential_id
        ],
    }


def _check_client_data(raw: bytes, expected_type: str, challenge: bytes) -> None:
    _rp_id, origins = webauthn_settings()
    try:
        client = json.loads(raw)
    except ValueError as exc:
        raise PasskeyError("Ungültige Antwort des Browsers.") from exc
    if client.get("type") != expected_type:
        raise PasskeyError("Falscher WebAuthn-Vorgang.")
    if client.get("challenge") != b64url_encode(challenge):
        raise PasskeyError("Die Antwort passt nicht zur Anfrage.")
    if client.get("origin") not in origins:
        raise PasskeyError(f"Passkey von einer fremden Adresse ({client.get('origin')}).")


def _check_authenticator_data(data: bytes) -> None:
    rp_id, _origins = webauthn_settings()
    if len(data) < 37 or data[:32] != hashlib.sha256(rp_id.encode()).digest():
        raise PasskeyError("Der Passkey gehört zu einer anderen Seite.")
    if not data[32] & 0x01:
        raise PasskeyError("Der Passkey wurde nicht bestätigt.")


def register(
    session: Session, account: Account, challenge: bytes, response: dict, label: str = ""
) -> UserKey:
    """Store a new passkey from the browser's ``create()`` result."""
    if response.get("error"):
        raise PasskeyError(f"Passkey wurde nicht angelegt: {response['error']}")
    try:
        client_data = b64url_decode(response["clientDataJSON"])
        authenticator_data = b64url_decode(response["authenticatorData"])
        public_der = b64url_decode(response["publicKey"])
        credential_id = b64url_decode(response["id"])
    except (KeyError, TypeError, ValueError) as exc:
        raise PasskeyError(
            "Dieser Browser liefert den Schlüssel nicht mit. Bitte einen aktuellen Browser "
            "verwenden."
        ) from exc
    _check_client_data(client_data, "webauthn.create", challenge)
    _check_authenticator_data(authenticator_data)
    try:
        load_der_public_key(public_der)
    except ValueError as exc:
        raise PasskeyError("Unbekannter Schlüsseltyp.") from exc
    if session.scalars(select(UserKey).where(UserKey.credential_id == credential_id)).first():
        raise PasskeyError("Dieser Passkey ist schon registriert.")
    key = UserKey(
        account_id=account.id,
        method=SignatureMethod.PASSKEY,
        key_format=KeyFormat.SPKI_DER,
        public_key=public_der,
        credential_id=credential_id,
        sign_count=0,
        label=(label or "Passkey").strip()[:80],
    )
    session.add(key)
    session.flush()
    return key


def request_options(session: Session, account: Account, tx_hash_hex: str) -> dict:
    """Options for ``navigator.credentials.get``: the challenge is the transaction hash."""
    rp_id, _origins = webauthn_settings()
    keys = active_passkeys(session, account)
    if not keys:
        raise PasskeyError("Du hast keinen Passkey registriert.")
    return {
        "challenge": b64url_encode(bytes.fromhex(tx_hash_hex)),
        "rpId": rp_id,
        "allowCredentials": [
            {"type": "public-key", "id": b64url_encode(k.credential_id)}
            for k in keys
            if k.credential_id
        ],
        "userVerification": "preferred",
        "timeout": 120000,
    }


def signature_from_assertion(session: Session, account: Account, response: dict) -> dict:
    """Turn the browser's ``get()`` result into a signature record for the ledger."""
    if response.get("error"):
        raise PasskeyError(f"Nicht signiert: {response['error']}")
    try:
        credential_id = b64url_decode(response.get("id") or "")
    except (TypeError, ValueError) as exc:
        raise PasskeyError("Unbekannter Passkey.") from exc
    key = session.scalars(
        select(UserKey).where(
            UserKey.credential_id == credential_id,
            UserKey.account_id == account.id,
            UserKey.revoked_at.is_(None),
        )
    ).first()
    if key is None:
        raise PasskeyError("Unbekannter Passkey.")
    try:
        signature = b64url_decode(response["signature"])
        b64url_decode(response["authenticatorData"])
        b64url_decode(response["clientDataJSON"])
    except (KeyError, TypeError, ValueError) as exc:
        raise PasskeyError("Ungültige Antwort des Browsers.") from exc
    return {
        "method": SignatureMethod.PASSKEY.value,
        "signer": account.id,
        "key_id": key.id,
        "sig": base64.b64encode(signature).decode(),
        "extra": {
            "authenticator_data": response["authenticatorData"],
            "client_data_json": response["clientDataJSON"],
        },
    }


def revoke(session: Session, account: Account, key_id: str) -> None:
    key = session.get(UserKey, key_id)
    if key is None or key.account_id != account.id or key.method != SignatureMethod.PASSKEY:
        raise PasskeyError("Unbekannter Passkey.")
    remaining = [k for k in active_passkeys(session, account) if k.id != key.id]
    if account.passkey_only and not remaining:
        raise PasskeyError("Erst „nur mit Passkey“ ausschalten oder einen zweiten Passkey anlegen.")
    key.revoked_at = datetime.now(UTC)
    session.flush()


def set_passkey_only(session: Session, account: Account, on: bool) -> None:
    if on and not active_passkeys(session, account):
        raise PasskeyError("Zuerst einen Passkey registrieren.")
    account.passkey_only = on
    session.flush()
