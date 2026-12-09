"""Phase 2 signing rules: system key, multiple signers, passkey-only accounts."""

import pytest

from glashaus.canonical import tx_hash
from glashaus.ledger.export import build_export, check_database
from glashaus.ledger.service import (
    LedgerError,
    ServerKeySigner,
    SystemSigner,
    build_payload,
    commit,
    record_transaction,
)
from glashaus.models import TxnKind
from glashaus.verify import verify_export
from tests.conftest import make_member


def test_system_signer_books_and_verifies(db, master_key, anna, bank):
    txn = record_transaction(
        db,
        kind=TxnKind.LEVY,
        entries=[(anna, -500), (bank, 500)],
        initiator=bank,
        signer=SystemSigner(master_key),
        idempotency_key="levy:test",
        reason="Umlage",
        category="levy",
        enforce_overdraft=False,
    )
    assert txn.signatures[0].signer_service == "glashaus"
    export = build_export(db)
    assert export["service_keys"][0]["service"] == "glashaus"
    assert verify_export(export).ok
    assert check_database(db).ok


def test_debited_member_can_cosign(db, master_key, anna, ben):
    payload = build_payload(
        kind=TxnKind.SPLIT,
        entries=[(ben, -300), (anna, 300)],
        initiator=anna,
        idempotency_key="split:1",
        reason="Essen",
        category="meal",
    )
    h = tx_hash(payload)
    sigs = ServerKeySigner(anna, master_key).sign(db, h) + ServerKeySigner(ben, master_key).sign(
        db, h
    )
    txn = commit(db, payload, sigs)
    assert len(txn.signatures) == 2
    assert check_database(db).ok


def test_uninvolved_member_cannot_sign(db, master_key, anna, ben):
    carl = make_member(db, "Carl")
    payload = build_payload(
        kind=TxnKind.TRANSFER,
        entries=[(anna, -100), (ben, 100)],
        initiator=anna,
        idempotency_key="t:1",
        reason="x",
        category="other",
    )
    sigs = ServerKeySigner(carl, master_key).sign(db, tx_hash(payload))
    with pytest.raises(LedgerError, match="Signatur"):
        commit(db, payload, sigs)


def test_passkey_only_refuses_server_key(db, master_key, anna, ben):
    anna.passkey_only = True
    with pytest.raises(LedgerError, match="Passkey"):
        record_transaction(
            db,
            kind=TxnKind.TRANSFER,
            entries=[(anna, -100), (ben, 100)],
            initiator=anna,
            signer=ServerKeySigner(anna, master_key),
            idempotency_key="t:2",
            reason="x",
            category="other",
        )
