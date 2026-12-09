import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError

from glashaus.canonical import canonical_json, tx_hash
from glashaus.db import session_scope
from glashaus.ledger import flows
from glashaus.ledger.export import build_export, check_database
from glashaus.ledger.service import iso_z
from glashaus.models import UserKey
from glashaus.verify import main as verify_main
from glashaus.verify import verify_export


def _send(db, master_key, actor, to, cents, key):
    return flows.transfer(
        db,
        actor=actor,
        is_admin=False,
        master_key=master_key,
        from_account=actor,
        to_account=to,
        amount_cents=cents,
        reason=f"Test {key}",
        category="groceries",
        idempotency_key=key,
    )


@pytest.fixture
def chain(settings, master_key):
    """Three committed transactions between Anna and Ben."""
    from tests.conftest import make_member

    with session_scope() as db:
        anna = make_member(db, "Anna")
        ben = make_member(db, "Ben")
        _send(db, master_key, anna, ben, 500, "a")
        _send(db, master_key, ben, anna, 200, "b")
        _send(db, master_key, anna, ben, 3000, "c")
    return settings


def _raw(settings) -> sqlite3.Connection:
    """A raw connection with the append-only triggers dropped, to simulate an attacker."""
    path = settings.database_url.removeprefix("sqlite:///")
    conn = sqlite3.connect(path, isolation_level=None)
    for table in ("txn", "posting", "signature"):
        for action in ("update", "delete"):
            conn.execute(f"DROP TRIGGER IF EXISTS {table}_no_{action}")
    return conn


def test_canonical_json_is_stable_and_rejects_floats():
    assert canonical_json({"b": 1, "a": [True, None, "ü"]}) == '{"a":[true,null,"ü"],"b":1}'
    with pytest.raises(TypeError):
        canonical_json({"amount": 1.5})


def test_export_verifies(chain):
    with session_scope() as db:
        export = build_export(db)
        report = check_database(db)
    assert report.ok, report.errors
    assert report.entries_checked == 3
    independent = verify_export(json.loads(json.dumps(export)))
    assert independent.ok
    assert independent.head_hash == export["head"]["entry_hash"]
    # The export carries no login ids or emails.
    assert "user_uid" not in json.dumps(export)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE txn SET reason = 'x'",
        "DELETE FROM txn",
        "UPDATE posting SET amount_cents = 1",
        "DELETE FROM posting",
        "UPDATE signature SET signature = 'x'",
        "DELETE FROM signature",
    ],
)
def test_triggers_make_ledger_append_only(chain, sql):
    with pytest.raises(DatabaseError, match="append-only"), session_scope() as db:
        db.execute(text(sql))


def test_tampered_amount_in_payload_is_detected(chain):
    conn = _raw(chain)
    payload_json = conn.execute("SELECT payload_json FROM txn WHERE seq = 2").fetchone()[0]
    payload = json.loads(payload_json)
    for posting in payload["postings"]:
        posting["amount"] *= 10
    conn.execute("UPDATE txn SET payload_json = ? WHERE seq = 2", (canonical_json(payload),))
    with session_scope() as db:
        report = check_database(db)
    assert not report.ok
    assert report.first_broken_seq() == 2


def test_rehashed_payload_still_fails_signature_and_chain(chain):
    """An attacker who also recomputes tx_hash cannot forge the signature or later links."""
    conn = _raw(chain)
    payload = json.loads(conn.execute("SELECT payload_json FROM txn WHERE seq = 1").fetchone()[0])
    payload["reason"] = "Geändert"
    conn.execute(
        "UPDATE txn SET payload_json = ?, tx_hash = ?, reason = ? WHERE seq = 1",
        (canonical_json(payload), tx_hash(payload), "Geändert"),
    )
    with session_scope() as db:
        messages = [m for seq, m in check_database(db).errors if seq == 1]
    assert any("invalid signature" in m for m in messages)
    assert any("entry_hash" in m for m in messages)


def test_tampered_posting_row_is_detected(chain):
    conn = _raw(chain)
    conn.execute("UPDATE posting SET amount_cents = amount_cents * 2 WHERE txn_seq = 3")
    with session_scope() as db:
        report = check_database(db)
    assert [seq for seq, _ in report.errors] == [3]
    assert "postings differ" in report.errors[0][1]


def test_deleted_entry_breaks_the_chain(chain):
    conn = _raw(chain)
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.execute("DELETE FROM signature WHERE txn_seq = 2")
    conn.execute("DELETE FROM posting WHERE txn_seq = 2")
    conn.execute("DELETE FROM txn WHERE seq = 2")
    with session_scope() as db:
        report = verify_export(build_export(db))
    assert report.first_broken_seq() == 3


def test_key_revoked_before_transaction_is_rejected(chain):
    with session_scope() as db:
        export = build_export(db)
    key = export["keys"][0]
    first_use = next(
        e["payload"]["created_at"]
        for e in export["entries"]
        if e["signatures"][0]["key_id"] == key["id"]
    )
    key["revoked_at"] = iso_z(
        datetime.fromisoformat(first_use.replace("Z", "+00:00")) - timedelta(seconds=1)
    )
    report = verify_export(export)
    assert any("revoked" in message for _, message in report.errors)


def test_verify_cli_and_checkpoints(chain, tmp_path, capsys):
    with session_scope() as db:
        export = build_export(db)
    path = tmp_path / "export.json"
    path.write_text(json.dumps(export))
    good = f"2:{export['entries'][1]['entry_hash']}"
    assert verify_main([str(path), "--checkpoint", good]) == 0
    assert "Checkpoints matched: 1/1" in capsys.readouterr().out
    assert verify_main([str(path), "--checkpoint", "2:" + "0" * 64]) == 1
    assert verify_main([str(path), "--checkpoint", "9:" + "0" * 64]) == 1


def test_keys_are_reused_and_unique_per_account(chain):
    with session_scope() as db:
        keys = db.query(UserKey).all()
    assert len(keys) == 2
    assert len({k.account_id for k in keys}) == 2
    assert all(k.created_at.year >= datetime.now(UTC).year - 1 for k in keys)
