import pytest
from fastapi import FastAPI, Request
from starlette.middleware.sessions import SessionMiddleware

from glashaus import api, service_api
from glashaus.accounts import MEMBER_TYPE, house_bank, provision_user, record_consent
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


@pytest.fixture
def app(settings):
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test")
    app.include_router(api.router)
    app.include_router(service_api.router)

    @app.get("/test-login/{name}")
    def test_login(name: str, request: Request, admin: bool = False, consent: bool = True):
        with session_scope() as db:
            account = provision_user(db, provider="dev", user_uid=name, display_name=name)
            if consent:
                record_consent(db, account)
            request.session["account_id"] = account.id
            request.session["is_admin"] = admin
            return {"id": account.id}

    return app


__all__ = ["MEMBER_TYPE", "make_member"]
