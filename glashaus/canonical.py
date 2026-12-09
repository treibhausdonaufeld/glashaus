"""Canonical JSON and hashing.

The canonical form is RFC 8785 (JCS) restricted to what the ledger uses: objects, arrays,
strings, integers, booleans and null. Floats are rejected, so amounts must be integer cents.
For that subset, JCS is exactly ``json.dumps`` with sorted keys, no whitespace and UTF-8.

This module only uses the standard library so the verifier can run anywhere.
"""

import hashlib
import json
from typing import Any

GENESIS_HASH = "0" * 64


def _check(value: Any) -> None:
    if isinstance(value, float):
        raise TypeError("Floats are not allowed in canonical JSON; use integer cents.")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("Object keys must be strings.")
            _check(item)
    elif isinstance(value, list | tuple):
        for item in value:
            _check(item)
    elif not (value is None or isinstance(value, str | int | bool)):
        raise TypeError(f"Unsupported type in canonical JSON: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def tx_hash(payload: dict) -> str:
    """Hash of a transaction payload: what every signature covers."""
    return sha256_hex(canonical_json(payload))


def signatures_digest(signatures: list[dict]) -> str:
    """Hash over the signature records of one entry, independent of their order."""
    ordered = sorted(signatures, key=canonical_json)
    return sha256_hex(canonical_json(ordered))


def entry_hash(*, seq: int, prev_hash: str, tx_hash: str, signatures: list[dict]) -> str:
    """Link of the hash chain.

    The signed payload deliberately does not contain ``seq`` or ``prev_hash``: a user (or a
    passkey) can sign a transaction before its place in the chain is known. The chain then
    binds payload hash, signatures and position together.
    """
    return sha256_hex(
        canonical_json(
            {
                "prev": prev_hash,
                "seq": seq,
                "sigs": signatures_digest(signatures),
                "tx": tx_hash,
            }
        )
    )
