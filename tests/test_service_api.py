"""Connected systems: signed requests, scopes, prepare/commit, confirmations."""

import base64
import json
import secrets
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from glashaus.service_api import request_message
from tests.test_api import client_for


class ServiceClient:
    """What bubble would do: sign each request and each prepared tx_hash."""

    def __init__(self, app, name, key_id, private):
        self.http = TestClient(app)
        self.name, self.key_id, self.private = name, key_id, private

    def request(self, method, path, body=None, idempotency_key=None, timestamp=None):
        raw = json.dumps(body).encode() if body is not None else b""
        ts = str(int(timestamp or time.time()))
        nonce = secrets.token_hex(16)
        sig = base64.b64encode(
            self.private.sign(request_message(method, path, ts, nonce, raw))
        ).decode()
        headers = {
            "X-Glashaus-Service": self.name,
            "X-Glashaus-Key": self.key_id,
            "X-Glashaus-Timestamp": ts,
            "X-Glashaus-Nonce": nonce,
            "X-Glashaus-Signature": sig,
            "Content-Type": "application/json",
        }
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        return self.http.request(method, path, content=raw, headers=headers)

    def book(self, body, key):
        r = self.request("POST", "/api/v1/service/transactions/prepare", body, key)
        assert r.status_code == 201, r.text
        items = r.json()["items"]
        signatures = [
            {
                "id": i["id"],
                "signature": base64.b64encode(
                    self.private.sign(bytes.fromhex(i["tx_hash"]))
                ).decode(),
            }
            for i in items
            if i["status"] == "awaiting_signature"
        ]
        if not signatures:
            return items
        r = self.request("POST", "/api/v1/service/transactions/commit", {"signatures": signatures})
        assert r.status_code == 200, r.text
        return r.json()["items"]


@pytest.fixture
def bubble(app):
    admin, _ = client_for(app, "kassa", admin=True)
    private = Ed25519PrivateKey.generate()
    public = base64.b64encode(private.public_key().public_bytes_raw()).decode()
    r = admin.post(
        "/api/v1/service-keys",
        json={"service": "bubble", "public_key": public, "scopes": "booking_payment split"},
    )
    assert r.status_code == 201, r.text
    return ServiceClient(app, "bubble", r.json()["id"], private)


ANNA = {"user_uid": "sub-anna", "display_name": "Anna"}
BEN = {"user_uid": "sub-ben", "display_name": "Ben"}


def booking(amount=1500):
    return {
        "kind": "booking_payment",
        "reason": "Gästezimmer 1 Nacht",
        "category": "guest_room",
        "source_ref": "booking:0042",
        "amount_cents": amount,
        "payer": ANNA,
        "recipient": BEN,
    }


def test_booking_payment_is_signed_by_the_service(app, bubble):
    items = bubble.book(booking(), "booking:0042")
    assert items[0]["status"] == "committed"
    txn = items[0]["txn"]
    assert txn["source_system"] == "bubble"
    assert txn["signatures"][0]["method"] == "service"
    # Members were provisioned by their Authentik subject.
    r = bubble.request("GET", "/api/v1/service/members/sub-ben")
    assert r.json()["balance_cents"] == 1500
    # Same idempotency key: same entry, nothing new.
    again = bubble.request(
        "POST", "/api/v1/service/transactions/prepare", booking(), "booking:0042"
    )
    assert again.status_code == 201, again.text
    assert again.json()["items"][0]["txn"]["id"] == txn["id"]
    viewer, _ = client_for(app, "viewer")
    assert viewer.get("/api/v1/chain/status").json()["ok"]
    from glashaus.verify import verify_export

    assert verify_export(viewer.get("/api/v1/export").json()).ok


def test_request_auth(bubble):
    path = "/api/v1/service/members/sub-ben"
    assert bubble.http.get(path).status_code == 422  # headers missing
    old = time.time() - 3600
    assert bubble.request("GET", path, timestamp=old).status_code == 401
    good = bubble.request("GET", path)
    assert good.status_code == 404  # authenticated, member unknown
    # Replaying the exact same signed request is refused.
    ts = str(int(time.time()))
    nonce = "n" * 20
    sig = base64.b64encode(
        bubble.private.sign(request_message("GET", path, ts, nonce, b""))
    ).decode()
    headers = {
        "X-Glashaus-Service": "bubble",
        "X-Glashaus-Key": bubble.key_id,
        "X-Glashaus-Timestamp": ts,
        "X-Glashaus-Nonce": nonce,
        "X-Glashaus-Signature": sig,
    }
    assert bubble.http.get(path, headers=headers).status_code == 404
    assert bubble.http.get(path, headers=headers).status_code == 401
    # Changing any signed part breaks the signature.
    headers["X-Glashaus-Nonce"] = "m" * 20
    assert bubble.http.get(path, headers=headers).status_code == 401


def test_scope_is_enforced(bubble):
    body = {"kind": "house_payout", "reason": "Putzen", "amount_cents": 100, "recipient": BEN}
    r = bubble.request("POST", "/api/v1/service/transactions/prepare", body, "payout:0001")
    assert r.status_code == 403


def test_wrong_signature_on_commit_is_rejected(bubble):
    r = bubble.request("POST", "/api/v1/service/transactions/prepare", booking(), "booking:0043")
    item = r.json()["items"][0]
    bad = base64.b64encode(bubble.private.sign(b"something else")).decode()
    r = bubble.request(
        "POST",
        "/api/v1/service/transactions/commit",
        {"signatures": [{"id": item["id"], "signature": bad}]},
    )
    assert r.status_code == 422


def test_split_waits_for_members_who_confirm(app, bubble):
    ben_client = TestClient(app)
    # Ben logs in through the web once (same Authentik subject) and asks to confirm debits.
    from glashaus.accounts import provision_user, record_consent
    from glashaus.db import session_scope

    with session_scope() as db:
        ben = provision_user(db, provider="authentik", user_uid="sub-ben", display_name="Ben")
        record_consent(db, ben)
        ben.debit_confirm_above_cents = 0
        ben_id = ben.id

    @app.get("/test-session/{account_id}")
    def _login(account_id: str, request: __import__("fastapi").Request):
        request.session["account_id"] = account_id
        return {}

    ben_client.get(f"/test-session/{ben_id}")
    body = {
        "kind": "split",
        "reason": "Kochabend",
        "category": "meal",
        "source_ref": "event:7",
        "payer": ANNA,
        "participants": [
            {**ANNA, "amount_cents": 500},
            {**BEN, "amount_cents": 500},
            {"user_uid": "sub-carl", "display_name": "Carl", "amount_cents": 500},
        ],
    }
    items = bubble.book(body, "event:0007")
    statuses = sorted(i["status"] for i in items)
    assert statuses == ["awaiting_confirmation", "committed"]
    waiting = ben_client.get("/api/v1/pending").json()["awaiting_me"]
    assert len(waiting) == 1 and waiting[0]["group"] == "event:7"
    r = ben_client.post(f"/api/v1/pending/{waiting[0]['id']}/confirm")
    assert r.status_code == 200, r.text
    methods = sorted(s["method"] for s in r.json()["signatures"])
    assert methods == ["server", "service"]


def test_service_reverses_its_own_booking(app):
    admin, _ = client_for(app, "kassa", admin=True)
    private = Ed25519PrivateKey.generate()
    public = base64.b64encode(private.public_key().public_bytes_raw()).decode()
    key_id = admin.post(
        "/api/v1/service-keys",
        json={"service": "bubble", "public_key": public, "scopes": "booking_payment reversal"},
    ).json()["id"]
    bubble = ServiceClient(app, "bubble", key_id, private)
    original = bubble.book(booking(), "booking:0042:payment:0")[0]["txn"]
    reversal = bubble.book(
        {"kind": "reversal", "reason": "Betrag korrigiert", "reverses": "booking:0042:payment:0"},
        "booking:0042:payment:0:reversal",
    )[0]["txn"]
    assert reversal["reverses"] == original["id"]
    assert bubble.request("GET", "/api/v1/service/members/sub-anna").json()["balance_cents"] == 0
    again = bubble.request(
        "POST",
        "/api/v1/service/transactions/prepare",
        {"kind": "reversal", "reason": "x", "reverses": "booking:0042:payment:0"},
        "booking:0042:payment:0:again",
    )
    assert again.status_code == 409
    unknown = bubble.request(
        "POST",
        "/api/v1/service/transactions/prepare",
        {"kind": "reversal", "reason": "x", "reverses": "not-mine-0000"},
        "reverse:unknown",
    )
    assert unknown.status_code == 404
    assert admin.get("/api/v1/chain/status").json()["ok"]
