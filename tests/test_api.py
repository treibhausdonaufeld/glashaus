import time

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey
from starlette.middleware.sessions import SessionMiddleware

from glashaus import api, auth
from glashaus.accounts import provision_user, record_consent
from glashaus.db import session_scope
from glashaus.verify import verify_export


@pytest.fixture
def app(settings):
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="test")
    app.include_router(api.router)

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


def client_for(app, name, **params) -> tuple[TestClient, str]:
    client = TestClient(app)
    account_id = client.get(f"/test-login/{name}", params=params).json()["id"]
    return client, account_id


def test_requires_login(app):
    assert TestClient(app).get("/api/v1/me").status_code == 401


def test_transfer_flow_and_idempotency(app):
    anna, anna_id = client_for(app, "anna")
    _ben, ben_id = client_for(app, "ben")
    body = {"to_account": ben_id, "amount_cents": 1234, "reason": "Pizza", "category": "meal"}

    assert anna.post("/api/v1/transfers", json=body).status_code == 422  # no Idempotency-Key
    first = anna.post("/api/v1/transfers", json=body, headers={"Idempotency-Key": "pizza-0001"})
    assert first.status_code == 201, first.text
    data = first.json()
    assert data["amount_cents"] == 1234
    assert data["senders"][0]["id"] == anna_id
    assert data["recipients"][0]["id"] == ben_id
    assert data["signatures"][0]["method"] == "server"

    again = anna.post("/api/v1/transfers", json=body, headers={"Idempotency-Key": "pizza-0001"})
    assert again.json()["id"] == data["id"]
    assert anna.get("/api/v1/me/balance").json()["balance_cents"] == -1234

    listed = anna.get("/api/v1/transactions", params={"account": ben_id}).json()
    assert [t["id"] for t in listed] == [data["id"]]
    assert anna.get("/api/v1/transactions", params={"category": "groceries"}).json() == []


def test_overdraft_and_bad_category_give_422(app):
    anna, _ = client_for(app, "anna")
    _, ben_id = client_for(app, "ben")
    too_much = {"to_account": ben_id, "amount_cents": 10001, "reason": "x"}
    response = anna.post(
        "/api/v1/transfers", json=too_much, headers={"Idempotency-Key": "k-000001"}
    )
    assert response.status_code == 422
    bad = {"to_account": ben_id, "amount_cents": 1, "reason": "x", "category": "nope"}
    response = anna.post("/api/v1/transfers", json=bad, headers={"Idempotency-Key": "k-000002"})
    assert response.status_code == 422


def test_transfer_requires_consent(app):
    anna, _ = client_for(app, "anna", consent=False)
    _, ben_id = client_for(app, "ben")
    body = {"to_account": ben_id, "amount_cents": 1, "reason": "x"}
    response = anna.post("/api/v1/transfers", json=body, headers={"Idempotency-Key": "k-000001"})
    assert response.status_code == 403


def test_admin_endpoints(app):
    member, _ = client_for(app, "anna")
    admin, _ = client_for(app, "kassa", admin=True)
    new_type = {"slug": "foodcoop", "category": "system", "label": "Foodcoop"}
    assert member.post("/api/v1/account-types", json=new_type).status_code == 403
    assert admin.post("/api/v1/account-types", json=new_type).status_code == 201
    assert (
        admin.post("/api/v1/account-types", json={**new_type, "category": "human"}).status_code
        == 422
    )

    created = admin.post("/api/v1/accounts", json={"type": "foodcoop", "display_name": "Foodcoop"})
    assert created.status_code == 201
    foodcoop_id = created.json()["id"]
    assert (
        admin.post("/api/v1/accounts", json={"type": "member", "display_name": "Fake"}).status_code
        == 422
    )

    patched = admin.patch(f"/api/v1/accounts/{foodcoop_id}", json={"overdraft_limit_cents": -500})
    assert patched.json()["overdraft_limit_cents"] == -500
    patched = admin.patch(f"/api/v1/accounts/{foodcoop_id}", json={"frozen": True})
    assert patched.json()["frozen"] is True

    # Members see accounts, but not login ids; admins do.
    assert "user_uid" not in member.get("/api/v1/accounts").json()[0]
    assert "user_uid" in admin.get("/api/v1/accounts").json()[0]


def test_admin_reverse(app):
    anna, _ = client_for(app, "anna")
    admin, _ = client_for(app, "kassa", admin=True)
    _, ben_id = client_for(app, "ben")
    txn = anna.post(
        "/api/v1/transfers",
        json={"to_account": ben_id, "amount_cents": 50, "reason": "x"},
        headers={"Idempotency-Key": "k-000001"},
    ).json()
    assert (
        anna.post(f"/api/v1/transactions/{txn['id']}/reverse", json={"reason": "r"}).status_code
        == 403
    )
    reversal = admin.post(f"/api/v1/transactions/{txn['id']}/reverse", json={"reason": "Irrtum"})
    assert reversal.status_code == 201
    assert reversal.json()["reverses"] == txn["id"]
    assert admin.get(f"/api/v1/transactions/{txn['id']}").json()["reversed"] is True
    assert anna.get("/api/v1/me/balance").json()["balance_cents"] == 0


def test_export_and_chain_status(app):
    anna, _ = client_for(app, "anna")
    _, ben_id = client_for(app, "ben")
    for i in range(3):
        anna.post(
            "/api/v1/transfers",
            json={"to_account": ben_id, "amount_cents": 100 + i, "reason": "x"},
            headers={"Idempotency-Key": f"k-00000{i}"},
        )
    status = anna.get("/api/v1/chain/status").json()
    assert status["ok"] and status["entries"] == 3
    assert verify_export(anna.get("/api/v1/export").json()).ok


@pytest.fixture
def authentik(settings, monkeypatch):
    """A fake Authentik: a local RSA key set served instead of the real JWKS."""
    key = RSAKey.generate_key(2048, parameters={"kid": "test"})
    issuer = "https://auth.example/application/o/glashaus/"
    monkeypatch.setattr(settings, "oidc_issuer", issuer)
    monkeypatch.setattr(settings, "oidc_client_id", "glashaus")
    monkeypatch.setattr(auth, "_load_jwks", lambda _s, force=False: (KeySet([key]), issuer))

    def issue(**overrides):
        claims = {
            "iss": issuer,
            "aud": "glashaus",
            "sub": "authentik-sub-1",
            "name": "Mira",
            "groups": [],
            "exp": int(time.time()) + 300,
            **overrides,
        }
        return jwt.encode({"alg": "RS256", "kid": "test"}, claims, key)

    return issue


def test_bearer_token_provisions_authentik_account(app, authentik):
    client = TestClient(app)
    response = client.get("/api/v1/me", headers={"Authorization": f"Bearer {authentik()}"})
    assert response.status_code == 200, response.text
    account = response.json()["account"]
    assert account["provisioned_by"] == "authentik"
    assert account["user_uid"] == "authentik-sub-1"
    assert response.json()["is_admin"] is False


@pytest.mark.parametrize(
    "overrides",
    [{"aud": "other-app"}, {"iss": "https://evil.example/"}, {"exp": int(time.time()) - 3600}],
)
def test_bearer_token_rejects_bad_claims(app, authentik, overrides):
    client = TestClient(app)
    token = authentik(**overrides)
    assert client.get("/api/v1/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_bearer_token_with_wrong_key_is_rejected(app, authentik):
    other = RSAKey.generate_key(2048, parameters={"kid": "test"})
    token = jwt.encode(
        {"alg": "RS256", "kid": "test"},
        {"iss": "x", "aud": "glashaus", "sub": "s", "exp": int(time.time()) + 60},
        other,
    )
    client = TestClient(app)
    assert client.get("/api/v1/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_split_confirm_and_dispute_api(app):
    anna, anna_id = client_for(app, "anna")
    ben, ben_id = client_for(app, "ben")
    carl, carl_id = client_for(app, "carl")
    assert ben.patch("/api/v1/me", json={"debit_confirm_above_cents": 500}).status_code == 200

    body = {
        "participants": [{"account": a} for a in (anna_id, ben_id, carl_id)],
        "total_cents": 3000,
        "reason": "Pizza",
        "category": "meal",
    }
    r = anna.post("/api/v1/splits", json=body, headers={"Idempotency-Key": "split-0001"})
    assert r.status_code == 201, r.text
    data = r.json()
    assert len(data["booked"]) == 1 and len(data["pending"]) == 1

    waiting = ben.get("/api/v1/pending").json()["awaiting_me"]
    assert len(waiting) == 1
    assert carl.post(f"/api/v1/pending/{waiting[0]['id']}/confirm").status_code == 422
    r = ben.post(f"/api/v1/pending/{waiting[0]['id']}/confirm")
    assert r.status_code == 200, r.text
    assert ben.get("/api/v1/me/balance").json()["balance_cents"] == -1000

    carl_txn = data["booked"][0]["id"]
    r = carl.post(f"/api/v1/transactions/{carl_txn}/disputes", json={"reason": "nicht dabei"})
    assert r.status_code == 201, r.text
    dispute_id = r.json()["id"]
    assert carl.post(f"/api/v1/disputes/{dispute_id}/reject", json={"note": "x"}).status_code == 403
    r = anna.post(f"/api/v1/disputes/{dispute_id}/accept", json={})
    assert r.json()["status"] == "accepted"
    assert carl.get("/api/v1/me/balance").json()["balance_cents"] == 0


def test_house_payout_levy_and_checkpoint_api(app):
    member, member_id = client_for(app, "anna")
    admin, _ = client_for(app, "kassa", admin=True)
    payout = {"worker": member_id, "amount_cents": 2500, "reason": "Müllraum geputzt"}
    assert (
        member.post(
            "/api/v1/house/payouts", json=payout, headers={"Idempotency-Key": "payout-01"}
        ).status_code
        == 403
    )
    r = admin.post("/api/v1/house/payouts", json=payout, headers={"Idempotency-Key": "payout-01"})
    assert r.status_code == 201, r.text
    house = member.get("/api/v1/house").json()
    assert house["balance_cents"] == -2500

    plan = admin.post(
        "/api/v1/levies",
        json={"total_cents": 2500, "dry_run": True},
        headers={"Idempotency-Key": "levy-0001"},
    ).json()
    assert plan["members"] == 2 and plan["share_cents"] == 1250 and "transaction" not in plan
    r = admin.post(
        "/api/v1/levies", json={"total_cents": 2500}, headers={"Idempotency-Key": "levy-0001"}
    )
    assert r.json()["transaction"]["kind"] == "levy"
    assert member.get("/api/v1/house").json()["balance_cents"] == 0

    r = admin.post("/api/v1/checkpoints")
    assert r.status_code == 201
    assert admin.post("/api/v1/checkpoints").status_code == 409
    assert len(member.get("/api/v1/checkpoints").json()) == 1
    assert member.get("/api/v1/chain/status").json()["ok"]
