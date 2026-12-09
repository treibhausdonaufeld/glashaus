"""Signing in the browser: run a ledger action, and if it needs the member's passkey, ask the
device, then finish the booking."""

import json
from collections.abc import Callable
from typing import Any

from nicegui import ui

from glashaus import passkeys
from glashaus.api import master_key
from glashaus.db import session_scope
from glashaus.ledger import pending
from glashaus.ledger.service import LedgerError, NeedsPasskey, PersonSigner
from glashaus.models import Account, PreparedTxn

SCRIPT = '<script src="/static/js/passkey.js"></script>'

Action = Callable[[Any, Account, PersonSigner], Any]


async def browser_create(options: dict) -> dict:
    result = await ui.run_javascript(
        f"return await glashausPasskeyCreate({json.dumps(options)})", timeout=150
    )
    return result or {"error": "keine Antwort vom Browser"}


async def browser_get(options: dict) -> dict:
    result = await ui.run_javascript(
        f"return await glashausPasskeyGet({json.dumps(options)})", timeout=150
    )
    return result or {"error": "keine Antwort vom Browser"}


async def run_signed(account_id: str, action: Action) -> Any:
    """Run ``action(db, me, signer)``. Returns its result, or None after showing an error.

    When money leaves the member's account and they have a passkey, the action stops with
    :class:`NeedsPasskey`; the prepared entry is kept, the device signs ``tx_hash``, the
    entry is committed, and the action runs once more (idempotent) to finish side effects.
    """
    need: NeedsPasskey | None = None
    with session_scope() as db:
        me = db.get(Account, account_id)
        try:
            return action(db, me, PersonSigner(me, master_key()))
        except NeedsPasskey as exc:
            need = exc  # leave the block normally: the prepared entry is committed
        except LedgerError as exc:
            db.rollback()
            ui.notify(str(exc), type="negative")
            return None

    with session_scope() as db:
        options = passkeys.request_options(db, db.get(Account, account_id), need.tx_hash_hex)
    ui.notify("Bitte mit deinem Passkey bestätigen …")
    response = await browser_get(options)

    with session_scope() as db:
        me = db.get(Account, account_id)
        prepared = db.get(PreparedTxn, need.prepared_id)
        try:
            record = passkeys.signature_from_assertion(db, me, response)
            txn = pending.add_signatures(db, prepared, [record])
            txn_id = txn.id
        except LedgerError as exc:
            db.rollback()
            ui.notify(str(exc), type="negative")
            return None

    with session_scope() as db:
        me = db.get(Account, account_id)
        try:
            return action(db, me, PersonSigner(me, master_key()))
        except LedgerError:
            db.rollback()
            return txn_id
