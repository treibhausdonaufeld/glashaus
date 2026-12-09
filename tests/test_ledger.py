import pytest

from glashaus.ledger import flows
from glashaus.ledger.service import (
    InsufficientFunds,
    LedgerError,
    ServerKeySigner,
    balance_cents,
    record_transaction,
)
from glashaus.models import TxnKind


def send(db, master_key, actor, to, cents, key, *, admin=False, frm=None, kind=TxnKind.TRANSFER):
    return flows.transfer(
        db,
        actor=actor,
        is_admin=admin,
        master_key=master_key,
        from_account=frm or actor,
        to_account=to,
        amount_cents=cents,
        reason="Test",
        category="other",
        idempotency_key=key,
        kind=kind,
    )


def test_transfer_moves_balance_and_sums_to_zero(db, master_key, anna, ben):
    txn = send(db, master_key, anna, ben, 1250, "k1")
    assert balance_cents(db, anna.id) == -1250
    assert balance_cents(db, ben.id) == 1250
    assert sum(p.amount_cents for p in txn.postings) == 0
    assert txn.seq == 1
    assert txn.signatures[0].method == "server"
    assert txn.signatures[0].signer_account_id == anna.id


def test_overdraft_limit_is_enforced(db, master_key, anna, ben):
    send(db, master_key, anna, ben, 10000, "k1")  # exactly the default -100 THC
    with pytest.raises(InsufficientFunds):
        send(db, master_key, anna, ben, 1, "k2")


def test_account_override_of_overdraft(db, master_key, anna, ben):
    anna.overdraft_limit_cents = 0
    with pytest.raises(InsufficientFunds):
        send(db, master_key, anna, ben, 1, "k1")
    send(db, master_key, ben, anna, 500, "k2")
    send(db, master_key, anna, ben, 500, "k3")
    assert balance_cents(db, anna.id) == 0


def test_idempotency_returns_original(db, master_key, anna, ben):
    first = send(db, master_key, anna, ben, 100, "same")
    again = send(db, master_key, anna, ben, 100, "same")
    assert again.id == first.id
    assert balance_cents(db, ben.id) == 100


@pytest.mark.parametrize(
    "amounts, message",
    [
        ([100], "mindestens zwei"),
        ([100, -50], "zu null"),
        ([0, 0], "nicht null"),
        ([1.5, -1.5], "ganze Cent"),
        ([True, -1], "ganze Cent"),
    ],
)
def test_record_transaction_validation(db, master_key, anna, ben, bank, amounts, message):
    accounts = [anna, ben, bank][: len(amounts)]
    with pytest.raises(LedgerError, match=message):
        record_transaction(
            db,
            kind="transfer",
            entries=list(zip(accounts, amounts, strict=True)),
            initiator=anna,
            signer=ServerKeySigner(anna, master_key),
            idempotency_key="x",
            reason="r",
            category="other",
        )


def test_same_account_twice_is_rejected(db, master_key, anna):
    with pytest.raises(LedgerError, match="nur einmal"):
        record_transaction(
            db,
            kind="transfer",
            entries=[(anna, 100), (anna, -100)],
            initiator=anna,
            signer=ServerKeySigner(anna, master_key),
            idempotency_key="x",
            reason="r",
            category="other",
        )


def test_member_cannot_debit_someone_else(db, master_key, anna, ben):
    with pytest.raises(LedgerError, match="nichts abbuchen"):
        send(db, master_key, anna, anna, 100, "k", frm=ben)


def test_only_admin_can_pay_from_house_bank(db, master_key, anna, bank):
    with pytest.raises(LedgerError):
        send(db, master_key, anna, anna, 100, "k1", frm=bank)
    txn = send(db, master_key, anna, anna, 2000, "k2", frm=bank, admin=True)
    assert balance_cents(db, bank.id) == -2000
    # The human admin signs; the house bank is only debited.
    assert txn.initiator_id == anna.id


def test_exchange_forces_category(db, master_key, anna, ben):
    txn = send(db, master_key, anna, ben, 3000, "k", kind=TxnKind.EXCHANGE)
    assert txn.kind == "exchange"
    assert txn.category == "exchange"


def test_frozen_account_cannot_receive(db, master_key, anna, ben):
    from glashaus.accounts import set_frozen

    set_frozen(db, ben, True)
    with pytest.raises(LedgerError, match="eingefroren"):
        send(db, master_key, anna, ben, 100, "k")


def test_reversal(db, master_key, anna, ben):
    original = send(db, master_key, anna, ben, 700, "k")
    with pytest.raises(LedgerError):
        flows.reverse(
            db, actor=anna, is_admin=False, master_key=master_key, original=original, reason="x"
        )
    reversal = flows.reverse(
        db, actor=anna, is_admin=True, master_key=master_key, original=original, reason="Irrtum"
    )
    assert reversal.reverses_id == original.id
    assert balance_cents(db, anna.id) == 0
    assert balance_cents(db, ben.id) == 0
    again = flows.reverse(
        db, actor=anna, is_admin=True, master_key=master_key, original=original, reason="x"
    )
    assert again.id == reversal.id
    with pytest.raises(LedgerError, match="nicht storniert werden"):
        flows.reverse(
            db, actor=anna, is_admin=True, master_key=master_key, original=reversal, reason="x"
        )


@pytest.mark.parametrize(
    "text, cents",
    [("12,50", 1250), ("12.5", 1250), ("3", 300), ("0,01", 1), (" 7,00 THC", 700)],
)
def test_parse_amount(text, cents):
    assert flows.parse_amount(text) == cents


@pytest.mark.parametrize("text", ["abc", "1,234", "", "nan", "inf"])
def test_parse_amount_rejects(text):
    with pytest.raises(LedgerError):
        flows.parse_amount(text)
