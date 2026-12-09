"""Passkeys: registration checks, signing transactions on the device, passkey-only."""

import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from glashaus import passkeys
from glashaus.ledger import pending
from glashaus.ledger.export import build_export, check_database
from glashaus.ledger.flows import transfer
from glashaus.ledger.service import (
    LedgerError,
    NeedsPasskey,
    PersonSigner,
    ServerKeySigner,
    balance_cents,
    record_transaction,
    webauthn_settings,
)
from glashaus.models import PreparedTxn, SignatureMethod, TxnKind
from glashaus.verify import b64url_encode, verify_export


class FakeAuthenticator:
    """A P-256 platform authenticator, as the browser would drive it."""

    def __init__(self, origin=None, rp_id=None):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = b64url_encode(b"cred-" + id(self).to_bytes(8, "big"))
        rp, origins = webauthn_settings()
        self.rp_id = rp_id or rp
        self.origin = origin or origins[0]

    def _auth_data(self) -> bytes:
        return hashlib.sha256(self.rp_id.encode()).digest() + b"\x05" + b"\x00\x00\x00\x01"

    def _client(self, kind, challenge_b64url) -> bytes:
        return json.dumps(
            {"type": kind, "challenge": challenge_b64url, "origin": self.origin}
        ).encode()

    def create(self, options) -> dict:
        public = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {
            "id": self.credential_id,
            "publicKey": b64url_encode(public),
            "authenticatorData": b64url_encode(self._auth_data()),
            "clientDataJSON": b64url_encode(self._client("webauthn.create", options["challenge"])),
        }

    def get(self, options) -> dict:
        auth = self._auth_data()
        client = self._client("webauthn.get", options["challenge"])
        signature = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            "id": self.credential_id,
            "authenticatorData": b64url_encode(auth),
            "clientDataJSON": b64url_encode(client),
            "signature": b64url_encode(signature),
        }


def enroll(db, account, device=None):
    device = device or FakeAuthenticator()
    challenge = passkeys.new_challenge()
    options = passkeys.creation_options(db, account, challenge)
    passkeys.register(db, account, challenge, device.create(options), "Handy")
    return device


def test_registration_checks(db, anna):
    challenge = passkeys.new_challenge()
    options = passkeys.creation_options(db, anna, challenge)
    with pytest.raises(passkeys.PasskeyError, match="fremden"):
        passkeys.register(
            db, anna, challenge, FakeAuthenticator(origin="https://evil.example").create(options)
        )
    with pytest.raises(passkeys.PasskeyError, match="anderen Seite"):
        passkeys.register(
            db, anna, challenge, FakeAuthenticator(rp_id="evil.example").create(options)
        )
    with pytest.raises(passkeys.PasskeyError, match="passt nicht"):
        passkeys.register(db, anna, passkeys.new_challenge(), FakeAuthenticator().create(options))
    device = enroll(db, anna)
    with pytest.raises(passkeys.PasskeyError, match="schon"):
        enroll(db, anna, device)
    assert len(passkeys.active_passkeys(db, anna)) == 1


def test_sending_with_a_passkey(db, master_key, anna, ben):
    device = enroll(db, anna)
    with pytest.raises(NeedsPasskey) as info:
        transfer(
            db,
            actor=anna,
            is_admin=False,
            master_key=master_key,
            from_account=anna,
            to_account=ben,
            amount_cents=700,
            reason="Kaffee",
            category="other",
            idempotency_key="ui:pk-1",
            signer=PersonSigner(anna, master_key),
        )
    need = info.value
    prepared = db.get(PreparedTxn, need.prepared_id)
    assert balance_cents(db, ben.id) == 0
    options = passkeys.request_options(db, anna, need.tx_hash_hex)
    record = passkeys.signature_from_assertion(db, anna, device.get(options))
    txn = pending.add_signatures(db, prepared, [record])
    assert txn.signatures[0].method == SignatureMethod.PASSKEY
    assert balance_cents(db, ben.id) == 700
    export = build_export(db)
    assert export["keys"][-1]["key_format"] == "spki-der"
    assert verify_export(export).ok
    assert check_database(db).ok


def test_assertion_for_another_transaction_is_rejected(db, master_key, anna, ben):
    device = enroll(db, anna)
    needs = []
    for key in ("ui:pk-a", "ui:pk-b"):
        with pytest.raises(NeedsPasskey) as info:
            record_transaction(
                db,
                kind=TxnKind.TRANSFER,
                entries=[(anna, -100), (ben, 100)],
                initiator=anna,
                signer=PersonSigner(anna, master_key),
                idempotency_key=key,
                reason="x",
                category="other",
            )
        needs.append(info.value)
    record_for_a = passkeys.signature_from_assertion(
        db, anna, device.get(passkeys.request_options(db, anna, needs[0].tx_hash_hex))
    )
    with pytest.raises(LedgerError, match="challenge"):
        pending.add_signatures(db, db.get(PreparedTxn, needs[1].prepared_id), [record_for_a])


def test_credit_only_actions_still_use_the_server_key(db, master_key, anna, ben):
    enroll(db, anna)
    anna.passkey_only = True
    # A split where Anna is paid does not move money out of her account.
    txn = record_transaction(
        db,
        kind=TxnKind.SPLIT,
        entries=[(ben, -300), (anna, 300)],
        initiator=anna,
        signer=PersonSigner(anna, master_key),
        idempotency_key="split:pk",
        reason="Essen",
        category="meal",
        enforce_overdraft=False,
    )
    assert txn.signatures[0].method == SignatureMethod.SERVER
    # ... but the server key can no longer move money out of her account.
    with pytest.raises(LedgerError, match="Passkey"):
        record_transaction(
            db,
            kind=TxnKind.TRANSFER,
            entries=[(anna, -100), (ben, 100)],
            initiator=anna,
            signer=ServerKeySigner(anna, master_key),
            idempotency_key="t:pk",
            reason="x",
            category="other",
        )


def test_passkey_only_needs_a_passkey(db, anna):
    with pytest.raises(passkeys.PasskeyError):
        passkeys.set_passkey_only(db, anna, True)
    enroll(db, anna)
    passkeys.set_passkey_only(db, anna, True)
    key = passkeys.active_passkeys(db, anna)[0]
    with pytest.raises(passkeys.PasskeyError):
        passkeys.revoke(db, anna, key.id)
    passkeys.set_passkey_only(db, anna, False)
    passkeys.revoke(db, anna, key.id)
    assert passkeys.active_passkeys(db, anna) == []
