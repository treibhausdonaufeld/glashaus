"""Independent verifier for a Glashaus export.

Anyone can download the export (``/api/v1/export``) and run::

    glashaus-verify export.json [--checkpoint SEQ:HASH ...]

It needs no database and no trust in the server. It re-checks, for every entry:

* the transaction hash matches its payload;
* postings are balanced (sum to zero) and well-formed;
* every signature is valid for a key in the export, made with a key that was not revoked
  before the transaction, by someone entitled to sign it: the initiator, a member whose
  account is debited (a confirmation), or a connected service acting for the initiator;
* passkey signatures are real WebAuthn assertions over the transaction hash, for this site;
* the hash chain links each entry to the previous one without gaps;
* the signed checkpoints in the export, and any checkpoints you pass on the command line
  (e.g. copied from the Matrix room), match the chain.

It only needs the standard library, ``cryptography`` and :mod:`glashaus.canonical`, so these
two files can be copied out and run anywhere.

The same functions are used by the server before it appends anything to the chain.
"""

import argparse
import base64
import hashlib
import json
import sys
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from glashaus.canonical import GENESIS_HASH, canonical_json, entry_hash, tx_hash

EXPORT_FORMAT = "glashaus-export/1"
PERSON_METHODS = {"server", "passkey"}
SERVICE_METHODS = {"service", "imported"}


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@dataclass
class KeyRing:
    """Public keys and WebAuthn settings needed to check signatures."""

    user_keys: dict[str, dict] = field(default_factory=dict)
    service_keys: dict[str, dict] = field(default_factory=dict)
    rp_id: str | None = None
    origins: list[str] = field(default_factory=list)

    @classmethod
    def from_export(cls, data: dict) -> "KeyRing":
        webauthn = data.get("webauthn") or {}
        return cls(
            user_keys={k["id"]: k for k in data.get("keys", [])},
            service_keys={k["id"]: k for k in data.get("service_keys", [])},
            rp_id=webauthn.get("rp_id"),
            origins=list(webauthn.get("origins") or []),
        )


def _load_public(key: dict):
    raw = base64.b64decode(key["public_key"])
    if key.get("key_format", "ed25519-raw") == "ed25519-raw":
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    return load_der_public_key(raw)


def _verify_raw(public, signature: bytes, message: bytes) -> None:
    """Verify with whatever algorithm the key implies. Raises InvalidSignature."""
    if isinstance(public, ed25519.Ed25519PublicKey):
        public.verify(signature, message)
    elif isinstance(public, ec.EllipticCurvePublicKey):
        public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    elif isinstance(public, rsa.RSAPublicKey):
        public.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise InvalidSignature("unsupported key type")


def _revoked_before(key: dict, payload: dict) -> bool:
    revoked = key.get("revoked_at")
    return bool(revoked) and revoked <= payload.get("created_at", "")


def _debited_accounts(payload: dict) -> set[str]:
    return {p.get("account") for p in payload.get("postings", []) if p.get("amount", 0) < 0}


def _check_passkey(record: dict, key: dict, tx_hash_hex: str, ring: KeyRing) -> str | None:
    extra = record.get("extra") or {}
    try:
        authenticator_data = b64url_decode(extra["authenticator_data"])
        client_data_json = b64url_decode(extra["client_data_json"])
        client = json.loads(client_data_json)
    except (KeyError, ValueError):
        return "passkey signature lacks WebAuthn data"
    if client.get("type") != "webauthn.get":
        return "not a WebAuthn assertion"
    if client.get("challenge") != b64url_encode(bytes.fromhex(tx_hash_hex)):
        return "passkey signed a different challenge"
    if ring.origins and client.get("origin") not in ring.origins:
        return f"passkey used on a foreign origin {client.get('origin')!r}"
    if ring.rp_id and authenticator_data[:32] != hashlib.sha256(ring.rp_id.encode()).digest():
        return "passkey belongs to a different site"
    if len(authenticator_data) < 37 or not authenticator_data[32] & 0x01:
        return "user presence flag not set"
    signed = authenticator_data + hashlib.sha256(client_data_json).digest()
    try:
        _verify_raw(_load_public(key), base64.b64decode(record["sig"]), signed)
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return "invalid signature"
    return None


def verify_signature(record: dict, payload: dict, tx_hash_hex: str, ring: KeyRing) -> str | None:
    """Return an error message, or None if the signature is valid and authorized."""
    method = record.get("method")
    signer = record.get("signer", "")

    if method in PERSON_METHODS:
        key = ring.user_keys.get(record.get("key_id"))
        if key is None:
            return f"unknown key {record.get('key_id')}"
        if key.get("method") != method:
            return f"key {key['id']} is a {key.get('method')} key, signature says {method}"
        if key.get("account_id") != signer:
            return "key does not belong to the signer"
        if signer != payload.get("initiator") and signer not in _debited_accounts(payload):
            return "signer is neither the initiator nor a debited account"
        if _revoked_before(key, payload):
            return f"key {key['id']} was revoked before this transaction"
        if method == "passkey":
            return _check_passkey(record, key, tx_hash_hex, ring)
        try:
            _verify_raw(
                _load_public(key), base64.b64decode(record["sig"]), bytes.fromhex(tx_hash_hex)
            )
        except (InvalidSignature, ValueError, KeyError, TypeError):
            return "invalid signature"
        return None

    if method in SERVICE_METHODS:
        key = ring.service_keys.get(record.get("key_id"))
        if key is None:
            return f"unknown service key {record.get('key_id')}"
        if signer != f"service:{key.get('service')}":
            return "service key does not belong to the signer"
        if _revoked_before(key, payload):
            return f"service key {key['id']} was revoked before this transaction"
        if payload.get("kind") not in str(key.get("scopes", "")).split():
            return f"service key {key['id']} may not sign '{payload.get('kind')}' transactions"
        try:
            _verify_raw(
                _load_public(key), base64.b64decode(record["sig"]), bytes.fromhex(tx_hash_hex)
            )
        except (InvalidSignature, ValueError, KeyError, TypeError):
            return "invalid signature"
        return None

    return f"signature method '{method}' is not supported by this verifier version"


def checkpoint_message(seq: int, entry_hash_hex: str, created_at: str) -> bytes:
    return canonical_json(
        {"created_at": created_at, "entry_hash": entry_hash_hex, "seq": seq}
    ).encode()


def verify_checkpoint(checkpoint: dict, ring: KeyRing) -> str | None:
    key = ring.service_keys.get(checkpoint.get("key_id"))
    if key is None or key.get("service") != "glashaus":
        return "checkpoint not signed by the Glashaus key"
    message = checkpoint_message(
        checkpoint.get("seq"), checkpoint.get("entry_hash"), checkpoint.get("created_at")
    )
    try:
        _verify_raw(_load_public(key), base64.b64decode(checkpoint["signature"]), message)
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return "invalid checkpoint signature"
    return None


@dataclass
class VerifyReport:
    entries_checked: int = 0
    head_seq: int = 0
    head_hash: str = GENESIS_HASH
    errors: list[tuple[int, str]] = field(default_factory=list)
    checkpoints_matched: int = 0

    @property
    def ok(self) -> bool:
        return not self.errors

    def first_broken_seq(self) -> int | None:
        return min(seq for seq, _ in self.errors) if self.errors else None


def check_postings(payload: dict) -> str | None:
    postings = payload.get("postings")
    if not isinstance(postings, list) or len(postings) < 2:
        return "needs at least two postings"
    total = 0
    accounts = set()
    for posting in postings:
        amount = posting.get("amount")
        if not isinstance(amount, int) or isinstance(amount, bool) or amount == 0:
            return "posting amount must be a non-zero integer"
        if posting.get("account") in accounts:
            return "account appears twice"
        accounts.add(posting.get("account"))
        total += amount
    if total != 0:
        return f"postings sum to {total}, not zero"
    return None


def verify_export(data: dict, checkpoints: dict[int, str] | None = None) -> VerifyReport:
    report = VerifyReport()
    if data.get("format") != EXPORT_FORMAT:
        report.errors.append((0, f"unknown export format {data.get('format')!r}"))
        return report

    ring = KeyRing.from_export(data)
    expected: dict[int, list[str]] = {}
    for seq, digest in (checkpoints or {}).items():
        expected.setdefault(seq, []).append(digest)
    for checkpoint in data.get("checkpoints", []):
        if (problem := verify_checkpoint(checkpoint, ring)) is not None:
            report.errors.append((checkpoint.get("seq", 0), problem))
        else:
            expected.setdefault(checkpoint["seq"], []).append(checkpoint["entry_hash"])

    prev = GENESIS_HASH
    expected_seq = 1
    seen_ids: set[str] = set()

    for entry in data.get("entries", []):
        seq = entry.get("seq")
        payload = entry.get("payload", {})
        report.entries_checked += 1

        def fail(message: str, seq: int = seq) -> None:
            report.errors.append((seq, message))

        if seq != expected_seq:
            fail(f"expected seq {expected_seq}, found {seq}")
        if entry.get("prev_hash") != prev:
            fail("prev_hash does not match the previous entry")

        try:
            computed_tx = tx_hash(payload)
        except TypeError as exc:
            fail(f"payload is not canonical: {exc}")
            computed_tx = ""
        if computed_tx != entry.get("tx_hash"):
            fail("tx_hash does not match the payload")

        if payload.get("id") in seen_ids:
            fail("duplicate transaction id")
        seen_ids.add(payload.get("id"))

        if (problem := check_postings(payload)) is not None:
            fail(problem)

        signatures = entry.get("signatures") or []
        if not signatures:
            fail("entry is not signed")
        for record in signatures:
            if problem := verify_signature(record, payload, entry.get("tx_hash", ""), ring):
                fail(f"signature by {record.get('signer')}: {problem}")

        computed_entry = entry_hash(
            seq=seq if isinstance(seq, int) else -1,
            prev_hash=entry.get("prev_hash", ""),
            tx_hash=entry.get("tx_hash", ""),
            signatures=signatures,
        )
        if computed_entry != entry.get("entry_hash"):
            fail("entry_hash does not match")

        for digest in expected.pop(seq, []):
            if digest == entry.get("entry_hash"):
                report.checkpoints_matched += 1
            else:
                fail("does not match the published checkpoint")

        prev = entry.get("entry_hash", "")
        expected_seq = (seq if isinstance(seq, int) else expected_seq) + 1
        report.head_seq = seq if isinstance(seq, int) else report.head_seq
        report.head_hash = prev

    head = data.get("head")
    if head and (head.get("seq") != report.head_seq or head.get("entry_hash") != report.head_hash):
        report.errors.append((report.head_seq, "export head does not match the last entry"))
    for seq in sorted(expected):
        report.errors.append((seq, "checkpoint refers to an entry that is not in the export"))
    return report


def _parse_checkpoint(text: str) -> tuple[int, str]:
    seq, _, digest = text.partition(":")
    return int(seq), digest.strip().lower()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Glashaus ledger export.")
    parser.add_argument("export", help="path to export.json, or - for stdin")
    parser.add_argument(
        "--checkpoint",
        action="append",
        default=[],
        metavar="SEQ:HASH",
        help="a published checkpoint the chain must contain (repeatable)",
    )
    args = parser.parse_args(argv)

    if args.export == "-":
        data = json.load(sys.stdin)
    else:
        with open(args.export, encoding="utf-8") as handle:
            data = json.load(handle)

    report = verify_export(data, dict(_parse_checkpoint(c) for c in args.checkpoint))
    print(f"Entries checked: {report.entries_checked}")
    print(f"Head: seq {report.head_seq}, hash {report.head_hash}")
    total = len(args.checkpoint) + len(data.get("checkpoints", []))
    if total:
        print(f"Checkpoints matched: {report.checkpoints_matched}/{total}")
    if report.ok:
        print("OK: every entry is balanced, signed and correctly chained.")
        return 0
    first = report.first_broken_seq()
    print(f"FAILED: {len(report.errors)} problem(s), first broken entry: {first}")
    for seq, message in report.errors:
        print(f"  seq {seq}: {message}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
