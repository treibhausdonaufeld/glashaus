import pytest

from glashaus.accounts import MEMBER_TYPE, house_bank, provision_user
from glashaus.bootstrap import bootstrap
from glashaus.config import Settings, get_settings
from glashaus.db import session_scope
from glashaus.keys import generate_master_key, load_master_key


@pytest.fixture
def settings(tmp_path, monkeypatch) -> Settings:
    key = generate_master_key()
    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    monkeypatch.setenv("GLASHAUS_DATABASE_URL", db_url)
    monkeypatch.setenv("GLASHAUS_MASTER_KEY", key)
    monkeypatch.setenv("GLASHAUS_STORAGE_SECRET", "test-secret")
    monkeypatch.setenv("GLASHAUS_OIDC_ISSUER", "")
    get_settings.cache_clear()
    from glashaus import api

    api.master_key.cache_clear()
    settings = get_settings()
    bootstrap(settings)
    yield settings
    get_settings.cache_clear()
    api.master_key.cache_clear()


@pytest.fixture
def master_key(settings) -> bytes:
    return load_master_key(settings.master_key)


@pytest.fixture
def db(settings):
    with session_scope() as session:
        yield session


def make_member(session, name: str):
    return provision_user(
        session, provider="authentik", user_uid=f"uid-{name.lower()}", display_name=name
    )


@pytest.fixture
def anna(db):
    return make_member(db, "Anna")


@pytest.fixture
def ben(db):
    return make_member(db, "Ben")


@pytest.fixture
def bank(db):
    return house_bank(db)


__all__ = ["MEMBER_TYPE", "make_member"]
