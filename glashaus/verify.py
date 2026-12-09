"""Independent verifier for a Glashaus export.

Anyone can download the export (``/api/v1/export``) and run::

    glashaus-verify export.json [--checkpoint SEQ:HASH ...]

It needs no database and no trust in the server. It re-checks, for every entry:

* the transaction hash matches its payload;
* postings are balanced (sum to zero) and well-formed;
* every signature is valid for a public key in the export, made by the initiator, with a key
  that was not revoked before the transaction;
* the hash chain links each entry to the previous one without gaps;
* optionally, that the chain contains checkpoints published elsewhere (e.g. in Matrix).

It only needs the standard library, ``cryptography`` and :mod:`glashaus.canonical`, so these
two files can be copied out and run anywhere.
"""

import argparse
import base64
import json
import sys
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from glashaus.canonical import GENESIS_HASH, entry_hash, tx_hash

EXPORT_FORMAT = "glashaus-export/1"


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
        return self.errors[0][0] if self.errors else None


def verify_signature(record: dict, payload: dict, tx_hash_hex: str, keys: dict) -> str | None:
    """Return an error message, or None if the signature is valid."""
    key = keys.get(record.get("key_id"))
    if key is None:
        return f"unknown key {record.get('key_id')}"
    method = record.get("method")
    if key.get("method") != method:
        return f"key {key['id']} is a {key.get('method')} key, signature says {method}"
    if method == "server":
        if record.get("signer") != payload.get("initiator"):
            return "server signature is not by the initiator"
        if key.get("account_id") != record.get("signer"):
            return "key does not belong to the signer"
        revoked = key.get("revoked_at")
        if revoked and revoked <= payload.get("created_at", ""):
            return f"key {key['id']} was revoked before this transaction"
        try:
            public = Ed25519PublicKey.from_public_bytes(base64.b64decode(key["public_key"]))
            public.verify(base64.b64decode(record["sig"]), bytes.fromhex(tx_hash_hex))
        except (InvalidSignature, ValueError, KeyError):
            return "invalid signature"
        return None
    return f"signature method '{method}' is not supported by this verifier version"


def _check_postings(payload: dict) -> str | None:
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

    keys = {key["id"]: key for key in data.get("keys", [])}
    prev = GENESIS_HASH
    expected_seq = 1
    seen_ids: set[str] = set()
    checkpoints = dict(checkpoints or {})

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

        if (problem := _check_postings(payload)) is not None:
            fail(problem)

        signatures = entry.get("signatures") or []
        if not signatures:
            fail("entry is not signed")
        for record in signatures:
            if problem := verify_signature(record, payload, entry.get("tx_hash", ""), keys):
                fail(f"signature by {record.get('signer')}: {problem}")

        computed_entry = entry_hash(
            seq=seq if isinstance(seq, int) else -1,
            prev_hash=entry.get("prev_hash", ""),
            tx_hash=entry.get("tx_hash", ""),
            signatures=signatures,
        )
        if computed_entry != entry.get("entry_hash"):
            fail("entry_hash does not match")

        if seq in checkpoints:
            if checkpoints.pop(seq) == entry.get("entry_hash"):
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
    for seq in sorted(checkpoints):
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
    if args.checkpoint:
        print(f"Checkpoints matched: {report.checkpoints_matched}/{len(args.checkpoint)}")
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
