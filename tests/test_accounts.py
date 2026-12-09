import pytest

from glashaus.accounts import (
    HOUSE_BANK_TYPE,
    MEMBER_TYPE,
    create_account,
    create_account_type,
    house_bank,
    provision_user,
    seed_defaults,
)
from glashaus.auth import login_from_claims
from glashaus.ledger import flows
from glashaus.ledger.service import LedgerError, balance_cents
from glashaus.models import Account, AccountType


def test_seed_creates_member_type_and_single_house_bank(db, settings):
    seed_defaults(db, settings)  # idempotent
    assert db.get(AccountType, MEMBER_TYPE).category == "human"
    bank_type = db.get(AccountType, HOUSE_BANK_TYPE)
    assert bank_type.category == "system"
    assert bank_type.singleton and bank_type.levy_target
    banks = db.query(Account).filter(Account.type_slug == HOUSE_BANK_TYPE).all()
    assert len(banks) == 1
    assert banks[0].provisioned_by == "system"
    assert banks[0].user_uid is None
    assert banks[0].effective_overdraft_cents == settings.house_bank_overdraft_cents


def test_new_types_at_runtime_receive_postings(db, master_key, anna):
    create_account_type(
        db, slug="foodcoop", category="system", label="Foodcoop", default_overdraft_cents=0
    )
    create_account_type(db, slug="shop", category="external", label="Geschäft")
    foodcoop = create_account(db, type_slug="foodcoop", display_name="Foodcoop")
    shop = create_account(db, type_slug="shop", display_name="Baumarkt")
    assert shop.effective_overdraft_cents is None  # unlimited

    flows.transfer(
        db,
        actor=anna,
        is_admin=False,
        master_key=master_key,
        from_account=anna,
        to_account=foodcoop,
        amount_cents=1500,
        reason="Einlage",
        category="groceries",
        idempotency_key="k1",
    )
    # An admin records a purchase from the shop paid by the house bank... and a refund back.
    flows.transfer(
        db,
        actor=anna,
        is_admin=True,
        master_key=master_key,
        from_account=shop,
        to_account=house_bank(db),
        amount_cents=99999,
        reason="Gutschrift",
        category="other",
        idempotency_key="k2",
    )
    assert balance_cents(db, foodcoop.id) == 1500
    assert balance_cents(db, shop.id) == -99999


def test_account_rules(db):
    with pytest.raises(LedgerError, match="Benutzer-ID vom Login"):
        create_account(db, type_slug=MEMBER_TYPE, display_name="Niemand")
    with pytest.raises(LedgerError, match="Nur Mitgliedskonten"):
        create_account(db, type_slug=HOUSE_BANK_TYPE, display_name="X", user_uid="abc")
    with pytest.raises(LedgerError, match="nur ein Konto"):
        create_account(db, type_slug=HOUSE_BANK_TYPE, display_name="Zweite Hausbank")
    with pytest.raises(LedgerError, match="Unbekannte Art"):
        create_account_type(db, slug="x", category="robot", label="X")
    with pytest.raises(LedgerError, match="gibt es schon"):
        create_account_type(db, slug="member", category="system", label="X")


def test_identity_is_unique_per_provider(db):
    create_account(
        db, type_slug=MEMBER_TYPE, display_name="A", user_uid="same", provisioned_by="authentik"
    )
    # The same uid from a different provider is a different identity.
    create_account(
        db, type_slug=MEMBER_TYPE, display_name="B", user_uid="same", provisioned_by="dev"
    )
    with pytest.raises(LedgerError, match="schon ein Konto"):
        create_account(
            db,
            type_slug=MEMBER_TYPE,
            display_name="C",
            user_uid="same",
            provisioned_by="authentik",
        )


def test_provisioning_from_oidc_claims(db, settings):
    claims = {
        "sub": "a1b2c3",
        "name": "Mira Muster",
        "email": "mira@example.org",
        "groups": ["bewohner", settings.admin_group],
    }
    account, is_admin = login_from_claims(db, claims, settings)
    assert account.provisioned_by == "authentik"
    assert account.user_uid == "a1b2c3"
    assert account.type_slug == MEMBER_TYPE
    assert is_admin

    again, is_admin = login_from_claims(db, {**claims, "name": "Mira M.", "groups": []}, settings)
    assert again.id == account.id
    assert again.display_name == "Mira M."
    assert not is_admin


def test_provision_user_refreshes_email(db):
    first = provision_user(db, provider="authentik", user_uid="u", display_name="U", email="a@x")
    second = provision_user(db, provider="authentik", user_uid="u", display_name="U", email="b@x")
    assert first.id == second.id
    assert second.email == "b@x"
