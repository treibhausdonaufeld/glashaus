"""Splits with confirmation, disputes, house payouts, the levy and checkpoints."""

from datetime import UTC, datetime, timedelta

import pytest

from glashaus.checkpoints import checkpoint_text, create_checkpoint, publish
from glashaus.ledger import pending
from glashaus.ledger.disputes import (
    accept_dispute,
    open_dispute,
    reject_dispute,
    withdraw_dispute,
)
from glashaus.ledger.export import build_export, check_database
from glashaus.ledger.flows import equal_shares, split, transfer
from glashaus.ledger.house import auto_levies, house_payout, plan_levy, run_levy
from glashaus.ledger.service import LedgerError, ServerKeySigner, balance_cents
from glashaus.models import DisputeStatus, PreparedStatus, TxnKind
from glashaus.verify import verify_export
from tests.conftest import make_member


@pytest.fixture
def carl(db):
    return make_member(db, "Carl")


def do_split(db, master_key, payer, shares, key="s1"):
    return split(
        db,
        actor=payer,
        payer=payer,
        shares=shares,
        reason="Abendessen",
        category="meal",
        idempotency_key=key,
        signer=ServerKeySigner(payer, master_key),
    )


def test_equal_shares_spread_the_remainder():
    assert equal_shares(1000, 3) == [334, 333, 333]
    assert sum(equal_shares(1001, 7)) == 1001


def test_split_books_one_transaction_per_participant(db, master_key, anna, ben, carl):
    shares = list(zip([anna, ben, carl], equal_shares(3000, 3), strict=True))
    result = do_split(db, master_key, anna, shares)
    assert len(result.booked) == 2 and not result.pending
    assert balance_cents(db, anna.id) == 2000
    assert balance_cents(db, ben.id) == -1000
    assert {t.source_ref for t in result.booked} == {result.group}
    # Idempotent
    again = do_split(db, master_key, anna, shares)
    assert [t.id for t in again.booked] == [t.id for t in result.booked]
    assert check_database(db).ok


def test_split_waits_for_confirmation_above_threshold(db, master_key, anna, ben, carl):
    ben.debit_confirm_above_cents = 500
    result = do_split(db, master_key, anna, [(ben, 800), (carl, 800)])
    assert len(result.booked) == 1 and len(result.pending) == 1
    prepared = result.pending[0]
    assert prepared.status == PreparedStatus.AWAITING_CONFIRMATION
    assert balance_cents(db, ben.id) == 0
    assert pending.awaiting(db, ben) == [prepared]

    with pytest.raises(LedgerError):
        pending.confirm(db, prepared, carl, ServerKeySigner(carl, master_key))
    txn = pending.confirm(db, prepared, ben, ServerKeySigner(ben, master_key))
    assert prepared.status == PreparedStatus.COMMITTED
    assert len(txn.signatures) == 2
    assert balance_cents(db, ben.id) == -800
    assert verify_export(build_export(db)).ok


def test_rejected_and_expired_pending(db, master_key, anna, ben, carl):
    ben.debit_confirm_above_cents = 0
    carl.debit_confirm_above_cents = 0
    result = do_split(db, master_key, anna, [(ben, 100), (carl, 100)])
    first, second = result.pending
    pending.reject(db, first, ben, "war nicht dabei")
    assert first.status == PreparedStatus.REJECTED
    assert pending.expire_due(db, datetime.now(UTC) + timedelta(days=30)) == 1
    assert second.status == PreparedStatus.EXPIRED
    with pytest.raises(LedgerError):
        pending.confirm(db, second, carl, ServerKeySigner(carl, master_key))
    assert balance_cents(db, anna.id) == 0


def test_dispute_accepted_by_initiator_reverses(db, master_key, settings, anna, ben):
    txn = do_split(db, master_key, anna, [(ben, 700)]).booked[0]
    with pytest.raises(LedgerError):
        open_dispute(db, txn=txn, actor=anna, reason="x", dispute_days=14)
    dispute = open_dispute(db, txn=txn, actor=ben, reason="Ich war nicht dabei", dispute_days=14)
    with pytest.raises(LedgerError):
        accept_dispute(
            db, dispute, actor=ben, is_admin=False, signer=ServerKeySigner(ben, master_key)
        )
    reversal = accept_dispute(
        db, dispute, actor=anna, is_admin=False, signer=ServerKeySigner(anna, master_key)
    )
    assert reversal.kind == TxnKind.REVERSAL
    assert dispute.status == DisputeStatus.ACCEPTED
    assert dispute.reversal_txn_id == reversal.id
    assert balance_cents(db, ben.id) == 0
    with pytest.raises(LedgerError, match="storniert"):
        open_dispute(db, txn=txn, actor=ben, reason="nochmal", dispute_days=14)


def test_dispute_reject_and_withdraw(db, master_key, anna, ben):
    txn = do_split(db, master_key, anna, [(ben, 700)]).booked[0]
    dispute = open_dispute(db, txn=txn, actor=ben, reason="zu viel", dispute_days=14)
    with pytest.raises(LedgerError):
        reject_dispute(db, dispute, actor=anna, is_admin=False, note="nein")
    reject_dispute(db, dispute, actor=anna, is_admin=True, note="Beleg passt")
    assert dispute.status == DisputeStatus.REJECTED
    second = open_dispute(db, txn=txn, actor=ben, reason="doch", dispute_days=14)
    withdraw_dispute(db, second, actor=ben)
    assert second.status == DisputeStatus.WITHDRAWN


def test_dispute_window(db, master_key, anna, ben):
    txn = transfer(
        db,
        actor=anna,
        is_admin=False,
        master_key=master_key,
        from_account=anna,
        to_account=ben,
        amount_cents=100,
        reason="x",
        category="other",
        idempotency_key="t",
    )
    from glashaus.ledger.disputes import why_not_disputable

    later = datetime.now(UTC) + timedelta(days=20)
    assert "14 Tage" in why_not_disputable(db, txn, ben, 14, now=later)


def test_house_payout_and_levy(db, master_key, anna, ben, bank):
    carl = make_member(db, "Carl")
    payout = house_payout(
        db,
        actor=anna,
        signer=ServerKeySigner(anna, master_key),
        bank=bank,
        worker=ben,
        amount_cents=4000,
        reason="Stiegenhaus geputzt",
        idempotency_key="meldesystem:T-1:M-1",
        source_system="meldesystem",
        source_ref="T-1/M-1",
    )
    assert payout.kind == TxnKind.HOUSE_PAYOUT
    assert balance_cents(db, bank.id) == -4000

    bank.levy_target_cents = 5000
    plan = plan_levy(db, bank)
    assert len(plan.members) == 3
    assert plan.share_cents == 3000  # ceil(9000 / 3)
    run_levy(
        db,
        plan,
        initiator=anna,
        signer=ServerKeySigner(anna, master_key),
        idempotency_key="levy:manual:1",
        reason="Umlage",
    )
    assert balance_cents(db, bank.id) == 5000
    assert balance_cents(db, carl.id) == -3000
    assert check_database(db).ok


def test_frozen_members_do_not_pay_levy(db, anna, ben, bank):
    from glashaus.accounts import set_frozen

    set_frozen(db, ben, True)
    plan = plan_levy(db, bank, total_cents=1001)
    assert [m.id for m in plan.members] == [anna.id]
    assert plan.share_cents == 1001


def test_payout_beyond_bank_limit_asks_for_levy(db, master_key, anna, ben, bank):
    with pytest.raises(LedgerError, match="Umlage"):
        house_payout(
            db,
            actor=anna,
            signer=ServerKeySigner(anna, master_key),
            bank=bank,
            worker=ben,
            amount_cents=10**7,
            reason="zu viel",
            idempotency_key="p:big",
        )


def test_auto_levy_once_per_month(db, master_key, anna, ben, bank):
    bank.levy_threshold_cents = 0
    bank.levy_target_cents = 2000
    assert auto_levies(db, master_key) == []  # balance 0 is not below 0
    house_payout(
        db,
        actor=anna,
        signer=ServerKeySigner(anna, master_key),
        bank=bank,
        worker=ben,
        amount_cents=1000,
        reason="Putzen",
        idempotency_key="p:1",
    )
    now = datetime(2026, 12, 9, tzinfo=UTC)
    booked = auto_levies(db, master_key, now)
    assert len(booked) == 1
    assert booked[0].signatures[0].signer_service == "glashaus"
    assert booked[0].idempotency_key.endswith(":2026-12")
    assert balance_cents(db, bank.id) == 2000
    assert auto_levies(db, master_key, now) == []
    assert check_database(db).ok


def test_checkpoints(db, master_key, anna, ben, monkeypatch):
    assert create_checkpoint(db, master_key) is None  # empty chain
    do_split(db, master_key, anna, [(ben, 100)])
    checkpoint = create_checkpoint(db, master_key)
    assert checkpoint.seq == 1
    assert create_checkpoint(db, master_key) is None  # nothing new
    export = build_export(db)
    assert verify_export(export).ok
    export["checkpoints"][0]["entry_hash"] = "0" * 64
    assert not verify_export(export).ok
    assert checkpoint_text(checkpoint).splitlines()[0] == f"1:{checkpoint.entry_hash}"
    import apprise

    sent = []
    monkeypatch.setattr(apprise.Apprise, "notify", lambda self, **kw: sent.append(kw) or True)
    assert publish(checkpoint, "matrixs://bot:token@matrix.example.org/#kassa")
    assert sent[0]["body"].startswith(f"1:{checkpoint.entry_hash}")
    assert checkpoint.published_at is not None
    assert not publish(checkpoint, "nonsense://")
    assert checkpoint.publish_error
