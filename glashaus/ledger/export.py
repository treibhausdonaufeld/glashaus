"""Full, signed export of the ledger and the in-app chain check."""

import json
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus.ledger.service import (
    iso_z,
    service_key_dict,
    signature_record,
    user_key_dict,
    webauthn_settings,
)
from glashaus.models import Account, ChainHead, Checkpoint, ServiceKey, Txn, UserKey
from glashaus.verify import EXPORT_FORMAT, VerifyReport, verify_export


def checkpoint_dict(checkpoint: Checkpoint) -> dict:
    return {
        "seq": checkpoint.seq,
        "entry_hash": checkpoint.entry_hash,
        "created_at": checkpoint.created_at,
        "key_id": checkpoint.key_id,
        "signature": checkpoint.signature,
    }


def build_export(session: Session, unit: str = "THC") -> dict:
    """Everything needed to verify the ledger independently. Contains no logins or emails."""
    rp_id, origins = webauthn_settings()
    accounts = [
        {
            "id": account.id,
            "type": account.type_slug,
            "category": account.category,
            "display_name": account.display_name,
        }
        for account in session.scalars(select(Account).order_by(Account.created_at))
    ]
    entries = [
        {
            "seq": txn.seq,
            "payload": json.loads(txn.payload_json),
            "tx_hash": txn.tx_hash,
            "signatures": [signature_record(sig) for sig in txn.signatures],
            "prev_hash": txn.prev_hash,
            "entry_hash": txn.entry_hash,
        }
        for txn in session.scalars(select(Txn).order_by(Txn.seq))
    ]
    head = session.get(ChainHead, 1)
    return {
        "format": EXPORT_FORMAT,
        "unit": unit,
        "generated_at": iso_z(datetime.now(UTC)),
        "webauthn": {"rp_id": rp_id, "origins": origins},
        "accounts": accounts,
        "keys": [
            user_key_dict(k) for k in session.scalars(select(UserKey).order_by(UserKey.created_at))
        ],
        "service_keys": [
            service_key_dict(k)
            for k in session.scalars(select(ServiceKey).order_by(ServiceKey.created_at))
        ],
        "checkpoints": [
            checkpoint_dict(c) for c in session.scalars(select(Checkpoint).order_by(Checkpoint.seq))
        ],
        "entries": entries,
        "head": {"seq": head.seq, "entry_hash": head.entry_hash} if head else None,
    }


def check_database(session: Session) -> VerifyReport:
    """Verify the chain, and that the stored columns and postings match the signed payloads."""
    report = verify_export(build_export(session))
    for txn in session.scalars(select(Txn).order_by(Txn.seq)):
        payload = json.loads(txn.payload_json)
        stored = sorted((p.account_id, p.amount_cents) for p in txn.postings)
        signed = sorted((p["account"], p["amount"]) for p in payload["postings"])
        if stored != signed:
            report.errors.append((txn.seq, "stored postings differ from the signed payload"))
        columns = {
            "id": txn.id,
            "created_at": txn.created_at,
            "kind": txn.kind,
            "unit": txn.unit,
            "reason": txn.reason,
            "category": txn.category,
            "source_system": txn.source_system,
            "source_ref": txn.source_ref,
            "initiator": txn.initiator_id,
            "idempotency_key": txn.idempotency_key,
            "reverses": txn.reverses_id,
        }
        for name, value in columns.items():
            if payload.get(name) != value:
                report.errors.append((txn.seq, f"stored {name} differs from the signed payload"))
    report.errors.sort(key=lambda item: item[0])
    return report
