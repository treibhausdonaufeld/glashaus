# Connecting a system to Glashaus (bubble, meldesystem)

A connected system books on behalf of members with its **own Ed25519 key**. Every entry it
creates carries the system's signature ("über bubble" in the UI), and `glashaus-verify` checks
it offline, including that the key was allowed to sign that kind of transaction.

## 1. Create a key and register it

```python
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key = Ed25519PrivateKey.generate()
print("private (keep secret):", base64.b64encode(key.private_bytes_raw()).decode())
print("public:", base64.b64encode(key.public_key().public_bytes_raw()).decode())
```

The Kassa-Team adds the public key on the Kassa-Team page ("Verbundene Systeme") or with
`POST /api/v1/service-keys`, and picks the scopes:

| Scope | What the system may book | Typical caller |
| --- | --- | --- |
| `booking_payment` | payer → owner, e.g. a guest-room or item booking | bubble |
| `transfer` | payer → recipient, e.g. a voluntary payment for a free item | bubble |
| `split` | participants → payer, e.g. the costs of an event or a meal | bubble |
| `house_payout` | house bank → member, e.g. cleaning or a small repair | meldesystem |
| `reversal` | cancel a transaction this system booked itself | bubble (payment corrected) |

The key id shown after registering goes into the `X-Glashaus-Key` header.

## 2. Sign every request

```
X-Glashaus-Service:   bubble
X-Glashaus-Key:       <key id>
X-Glashaus-Timestamp: <unix seconds, within 5 minutes of server time>
X-Glashaus-Nonce:     <random, 16-64 characters, never reused>
X-Glashaus-Signature: base64(Ed25519(
    "<METHOD>\n<path?query>\n<timestamp>\n<nonce>\n<sha256 hex of the raw body>"))
```

## 3. Book in two steps

1. `POST /api/v1/service/transactions/prepare` with an `Idempotency-Key` header (e.g.
   `booking:42`). Glashaus checks everything and returns `items`, each with an `id` and the
   `tx_hash` of the exact payload. Nothing is booked yet. Preparing again with the same key
   returns the same items (or the booked transaction).
2. `POST /api/v1/service/transactions/commit` with `{"signatures": [{"id", "signature"}]}`,
   where `signature` is the Ed25519 signature over the **32 raw bytes** of `tx_hash`.

Each committed item has `status: "committed"` and the transaction. An item stays
`awaiting_confirmation` when a member asked to confirm larger debits (or signs only with a
passkey); the member confirms it in Glashaus under "Offen". `GET
/api/v1/service/transactions/{id}` shows its state.

Members are identified by their **Authentik subject** (`user_uid`, the OIDC `sub`). If a
member has no Glashaus account yet, one is created, named after `display_name`.

### Request bodies

```json
{"kind": "booking_payment", "reason": "Gästezimmer 2 Nächte", "category": "guest_room",
 "source_ref": "booking:42", "amount_cents": 3000,
 "payer": {"user_uid": "<sub>", "display_name": "Anna"},
 "recipient": {"user_uid": "<sub>", "display_name": "Ben"}}
```

```json
{"kind": "split", "reason": "Kochabend", "category": "meal", "source_ref": "event:7",
 "payer": {"user_uid": "<sub of the cook>"},
 "participants": [{"user_uid": "<sub>", "amount_cents": 500}, ...]}
```

The payer may be listed among the participants; their own share is not booked. Each
participant gets one transaction; all share `source_ref` as the group.

```json
{"kind": "house_payout", "reason": "T-2026-014: Fahrradraum gekehrt (1,5 h)",
 "category": "cleaning", "source_ref": "T-2026-014/M-2", "amount_cents": 1800,
 "recipient": {"user_uid": "<sub of the worker>"},
 "actor": {"user_uid": "<sub of the Hausmeisterei member who approved it>"}}
```

The rate (THC per hour) is the calling system's business; Glashaus books the amount.

```json
{"kind": "reversal", "reason": "Betrag korrigiert", "reverses": "booking:42:payment:0"}
```

`reverses` is the `Idempotency-Key` the system used for the original. Only transactions booked
by the same system can be reversed this way.

## Minimal Python client

```python
import base64, hashlib, json, secrets, time
import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PREPARE = "/api/v1/service/transactions/prepare"
COMMIT = "/api/v1/service/transactions/commit"


class Glashaus:
    def __init__(self, base_url: str, service: str, key_id: str, private_key_b64: str):
        self.base_url, self.service, self.key_id = base_url.rstrip("/"), service, key_id
        self.key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))

    def _call(self, method: str, path: str, body=None, idempotency_key=None) -> dict:
        raw = json.dumps(body).encode() if body is not None else b""
        ts, nonce = str(int(time.time())), secrets.token_hex(16)
        message = f"{method}\n{path}\n{ts}\n{nonce}\n{hashlib.sha256(raw).hexdigest()}"
        headers = {
            "X-Glashaus-Service": self.service,
            "X-Glashaus-Key": self.key_id,
            "X-Glashaus-Timestamp": ts,
            "X-Glashaus-Nonce": nonce,
            "X-Glashaus-Signature": base64.b64encode(self.key.sign(message.encode())).decode(),
            "Content-Type": "application/json",
        }
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        response = httpx.request(method, self.base_url + path, content=raw, headers=headers)
        response.raise_for_status()
        return response.json()

    def book(self, body: dict, idempotency_key: str) -> list[dict]:
        prepared = self._call("POST", PREPARE, body, idempotency_key)
        items = prepared["items"]
        todo = [
            {"id": i["id"], "signature": self.sign_hash(i["tx_hash"])}
            for i in items
            if i["status"] == "awaiting_signature"
        ]
        if not todo:
            return items
        return self._call("POST", COMMIT, {"signatures": todo})["items"]

    def sign_hash(self, tx_hash: str) -> str:
        return base64.b64encode(self.key.sign(bytes.fromhex(tx_hash))).decode()

    def member(self, user_uid: str) -> dict:
        return self._call("GET", f"/api/v1/service/members/{user_uid}")
```
