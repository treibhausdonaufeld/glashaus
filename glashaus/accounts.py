"""Account types, accounts and provisioning."""

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from glashaus.config import Settings
from glashaus.ledger.service import LedgerError
from glashaus.models import Account, AccountCategory, AccountType

MEMBER_TYPE = "member"
HOUSE_BANK_TYPE = "house_bank"


def seed_defaults(session: Session, settings: Settings) -> None:
    """Create the built-in account types and the house bank on first start (idempotent)."""
    if session.get(AccountType, MEMBER_TYPE) is None:
        session.add(
            AccountType(
                slug=MEMBER_TYPE,
                category=AccountCategory.HUMAN,
                label="Mitglied",
                description="Ein Mensch aus dem Haus, angemeldet über Authentik.",
                default_overdraft_cents=settings.member_overdraft_cents,
                selectable=True,
            )
        )
    if session.get(AccountType, HOUSE_BANK_TYPE) is None:
        session.add(
            AccountType(
                slug=HOUSE_BANK_TYPE,
                category=AccountCategory.SYSTEM,
                label="Hausbank",
                description="Zahlt Arbeit im Haus (z. B. Putzen) und wird per Umlage aufgefüllt.",
                default_overdraft_cents=settings.house_bank_overdraft_cents,
                selectable=True,
                levy_target=True,
                singleton=True,
            )
        )
    session.flush()
    if house_bank(session) is None:
        session.add(
            Account(type_slug=HOUSE_BANK_TYPE, provisioned_by="system", display_name="Hausbank")
        )
        session.flush()


def house_bank(session: Session) -> Account | None:
    return session.scalars(select(Account).where(Account.type_slug == HOUSE_BANK_TYPE)).first()


def create_account_type(  # noqa: PLR0913
    session: Session,
    *,
    slug: str,
    category: str,
    label: str,
    description: str = "",
    default_overdraft_cents: int | None = None,
    selectable: bool = True,
    levy_target: bool = False,
    singleton: bool = False,
) -> AccountType:
    slug = slug.strip().lower()
    if not slug or not slug.replace("_", "").isalnum():
        raise LedgerError("Das Kürzel darf nur Buchstaben, Ziffern und _ enthalten.")
    if category not in {c.value for c in AccountCategory}:
        raise LedgerError(f"Unbekannte Art „{category}“.")
    if default_overdraft_cents is not None and default_overdraft_cents > 0:
        raise LedgerError("Ein Limit muss null oder negativ sein.")
    if session.get(AccountType, slug) is not None:
        raise LedgerError(f"Den Kontotyp „{slug}“ gibt es schon.")
    account_type = AccountType(
        slug=slug,
        category=category,
        label=label.strip() or slug,
        description=description,
        default_overdraft_cents=default_overdraft_cents,
        selectable=selectable,
        levy_target=levy_target,
        singleton=singleton,
    )
    session.add(account_type)
    session.flush()
    return account_type


def create_account(
    session: Session,
    *,
    type_slug: str,
    display_name: str,
    provisioned_by: str = "manual",
    user_uid: str | None = None,
    email: str | None = None,
    overdraft_limit_cents: int | None = None,
) -> Account:
    account_type = session.get(AccountType, type_slug)
    if account_type is None:
        raise LedgerError(f"Unbekannter Kontotyp „{type_slug}“.")
    if not account_type.active:
        raise LedgerError(f"Der Kontotyp „{account_type.label}“ ist nicht aktiv.")
    if account_type.category == AccountCategory.HUMAN and not user_uid:
        raise LedgerError("Ein Mitgliedskonto braucht eine Benutzer-ID vom Login (user_uid).")
    if account_type.category != AccountCategory.HUMAN and user_uid:
        raise LedgerError("Nur Mitgliedskonten haben eine Benutzer-ID.")
    if (
        account_type.singleton
        and session.scalars(select(Account).where(Account.type_slug == type_slug)).first()
    ):
        raise LedgerError(f"Es kann nur ein Konto vom Typ „{account_type.label}“ geben.")
    if overdraft_limit_cents is not None and overdraft_limit_cents > 0:
        raise LedgerError("Ein Limit muss null oder negativ sein.")
    if not display_name.strip():
        raise LedgerError("Bitte einen Namen angeben.")

    if user_uid and find_by_identity(session, provisioned_by, user_uid) is not None:
        raise LedgerError("Diese Person hat schon ein Konto.")

    account = Account(
        type_slug=type_slug,
        user_uid=user_uid,
        provisioned_by=provisioned_by,
        display_name=display_name.strip(),
        email=email,
        overdraft_limit_cents=overdraft_limit_cents,
    )
    session.add(account)
    session.flush()
    return account


def find_by_identity(session: Session, provisioned_by: str, user_uid: str) -> Account | None:
    return session.scalars(
        select(Account).where(
            Account.provisioned_by == provisioned_by, Account.user_uid == user_uid
        )
    ).first()


def provision_user(
    session: Session,
    *,
    provider: str,
    user_uid: str,
    display_name: str,
    email: str | None = None,
) -> Account:
    """Return the member account for an identity, creating it on first login.

    Name and email are refreshed from the identity provider on every login.
    """
    account = find_by_identity(session, provider, user_uid)
    if account is None:
        return create_account(
            session,
            type_slug=MEMBER_TYPE,
            display_name=display_name or user_uid,
            provisioned_by=provider,
            user_uid=user_uid,
            email=email,
        )
    if display_name and account.display_name != display_name:
        account.display_name = display_name
    if email and account.email != email:
        account.email = email
    session.flush()
    return account


def record_consent(session: Session, account: Account) -> None:
    if account.consented_at is None:
        account.consented_at = datetime.now(UTC)
        session.flush()


def set_frozen(session: Session, account: Account, frozen: bool) -> None:
    account.frozen_at = datetime.now(UTC) if frozen else None
    session.flush()


def list_accounts(
    session: Session, *, category: str | None = None, include_frozen: bool = True
) -> list[Account]:
    query = select(Account).join(AccountType).order_by(AccountType.category, Account.display_name)
    if category is not None:
        query = query.where(AccountType.category == category)
    if not include_frozen:
        query = query.where(Account.frozen_at.is_(None))
    return list(session.scalars(query))
