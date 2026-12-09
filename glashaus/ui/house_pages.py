"""Pages for splitting, open confirmations and disputes, and the Kassa-Team's house bank."""

import json
import uuid
from datetime import UTC, datetime

from fastapi import Request
from nicegui import ui
from sqlalchemy import or_, select

from glashaus import accounts as account_service
from glashaus.api import master_key
from glashaus.categories import CATEGORIES, category_label
from glashaus.checkpoints import create_checkpoint, list_checkpoints, publish
from glashaus.config import get_settings
from glashaus.db import session_scope
from glashaus.keys import SERVICE_SCOPES, SigningKeyError, register_service_key
from glashaus.ledger import disputes as dispute_service
from glashaus.ledger import flows, house, pending
from glashaus.ledger.service import LedgerError, ServerKeySigner, SystemSigner, balance_cents
from glashaus.models import (
    Account,
    AccountCategory,
    Dispute,
    DisputeStatus,
    PreparedTxn,
    ServiceKey,
    Txn,
)
from glashaus.ui.common import fmt_date, fmt_thc, frame, guard
from glashaus.ui.signing import run_signed

SPLIT_CATEGORIES = ["meal", "groceries", "guest_room", "other"]
DISPUTE_STATUS = {
    DisputeStatus.OPEN: ("offen", "orange-9"),
    DisputeStatus.ACCEPTED: ("angenommen, storniert", "positive"),
    DisputeStatus.REJECTED: ("abgelehnt", "negative"),
    DisputeStatus.WITHDRAWN: ("zurückgezogen", "grey-7"),
}


def _unit() -> str:
    return get_settings().unit


def _iso(moment) -> str:
    return moment.isoformat() if moment else ""


def _fail(db, exc: LedgerError) -> None:
    db.rollback()
    ui.notify(str(exc), type="negative")


def _members(db, *, exclude: str | None = None) -> dict[str, str]:
    return {
        a.id: a.display_name
        for a in house.levy_members(db)
        if a.id != exclude and a.category == AccountCategory.HUMAN
    }


# --- split -------------------------------------------------------------------------------


@ui.page("/teilen")
def split_page(request: Request):
    actor, redirect = guard(request)
    if redirect:
        return redirect
    unit = _unit()
    with session_scope() as db:
        members = _members(db, exclude=actor.account.id)
    state = {"key": str(uuid.uuid4())}

    with frame(actor, "Teilen"), ui.card().classes("w-full max-w-xl mx-auto"):
        ui.label("Kosten teilen").classes("text-h5")
        ui.label(
            "Du hast für andere bezahlt, z. B. ein gemeinsames Essen oder einen Einkauf. "
            "Jede Person bekommt ihren Anteil abgebucht, du bekommst ihn gutgeschrieben."
        ).classes("gh-muted")
        total = ui.input(f"Gesamtbetrag in {unit}", placeholder="z. B. 48,00").classes("w-full")
        people = (
            ui.select(
                members, label="Wer hat mitgegessen / mitgekauft?", multiple=True, with_input=True
            )
            .classes("w-full")
            .props("use-chips")
        )
        me_too = ui.checkbox("Ich zähle selbst auch mit (mein Anteil bleibt bei mir)", value=True)
        reason = ui.input("Grund", placeholder="z. B. Pizzaabend Freitag").classes("w-full")
        category = ui.select(
            {c: CATEGORIES[c] for c in SPLIT_CATEGORIES}, label="Kategorie", value="meal"
        ).classes("w-full")
        preview = ui.column().classes("w-full gap-0")

        def shares() -> list[tuple[str, int]] | None:
            try:
                cents = flows.parse_amount(total.value or "")
            except LedgerError:
                return None
            ids = list(people.value or [])
            if cents <= 0 or not ids:
                return None
            if me_too.value:
                ids = [actor.account.id, *ids]
            return list(zip(ids, flows.equal_shares(cents, len(ids)), strict=True))

        def update_preview(*_):
            preview.clear()
            plan = shares()
            if plan is None:
                return
            with preview:
                ui.label("Aufteilung").classes("text-caption gh-muted")
                for account_id, amount in plan:
                    name = "ich" if account_id == actor.account.id else members[account_id]
                    ui.label(f"{name}: {fmt_thc(amount, unit=unit)}")
                collected = sum(a for i, a in plan if i != actor.account.id)
                ui.label(f"Du bekommst {fmt_thc(collected, unit=unit)} gutgeschrieben.").classes(
                    "text-weight-medium mt-1"
                )

        for element in (total, people, me_too):
            element.on_value_change(update_preview)

        def book():
            plan = shares()
            if plan is None or not reason.value.strip():
                ui.notify("Bitte Betrag, Personen und Grund ausfüllen.", type="warning")
                return
            with session_scope() as db:
                me = db.get(Account, actor.account.id)
                try:
                    result = flows.split(
                        db,
                        actor=me,
                        payer=me,
                        shares=[(db.get(Account, i), amount) for i, amount in plan],
                        reason=reason.value,
                        category=category.value,
                        idempotency_key=f"ui:{state['key']}",
                        signer=ServerKeySigner(me, master_key()),
                        confirmation_days=get_settings().confirmation_days,
                        unit=unit,
                    )
                except LedgerError as exc:
                    _fail(db, exc)
                    return
                booked, waiting = len(result.booked), len(result.pending)
            message = f"{booked} Anteil(e) gebucht."
            if waiting:
                message += f" {waiting} warten auf Bestätigung."
            ui.notify(message, type="positive")
            ui.navigate.to("/offen" if waiting else "/")

        ui.button("Aufteilen und buchen", icon="call_split", on_click=book).classes("w-full")
        ui.label(
            "Wer größere Abbuchungen bestätigen will, bekommt eine Anfrage. Alle anderen werden "
            "sofort belastet und können innerhalb von "
            f"{get_settings().dispute_days} Tagen Einspruch erheben."
        ).classes("text-caption gh-muted")
    return None


# --- open items --------------------------------------------------------------------------


def _prepared_view(db, prepared: PreparedTxn) -> dict:
    payload = json.loads(prepared.payload_json)
    names = {
        p["account"]: (db.get(Account, p["account"]).display_name) for p in payload["postings"]
    }
    debit = [p for p in payload["postings"] if p["amount"] < 0]
    credit = [p for p in payload["postings"] if p["amount"] > 0]
    return {
        "id": prepared.id,
        "reason": payload["reason"],
        "category": category_label(payload["category"]),
        "amount": sum(p["amount"] for p in credit),
        "from": ", ".join(names[p["account"]] for p in debit),
        "to": ", ".join(names[p["account"]] for p in credit),
        "initiator": prepared.initiator.display_name,
        "awaiting": db.get(Account, prepared.awaiting_account_id).display_name
        if prepared.awaiting_account_id
        else "",
        "created": fmt_date(_iso(prepared.created_at)),
        "expires": fmt_date(_iso(prepared.expires_at), with_time=False)
        if prepared.expires_at
        else "",
        "hash": prepared.tx_hash,
    }


def _dispute_view(db, dispute: Dispute) -> dict:
    txn = db.scalars(select(Txn).where(Txn.id == dispute.txn_id)).one()
    label, color = DISPUTE_STATUS.get(dispute.status, (dispute.status, "grey-7"))
    return {
        "id": dispute.id,
        "txn_id": txn.id,
        "txn_reason": txn.reason,
        "txn_initiator_id": txn.initiator_id,
        "txn_initiator": txn.initiator.display_name,
        "amount": sum(p.amount_cents for p in txn.postings if p.amount_cents > 0),
        "opened_by_id": dispute.opened_by_id,
        "opened_by": dispute.opened_by.display_name,
        "reason": dispute.reason,
        "status": dispute.status,
        "status_label": label,
        "status_color": color,
        "created": fmt_date(_iso(dispute.created_at)),
        "note": dispute.resolution_note or "",
        "resolved_by": dispute.resolved_by.display_name if dispute.resolved_by else "",
    }


def dispute_card(item: dict, actor, on_change) -> None:
    """One dispute with the actions the actor may take."""
    unit = _unit()
    with ui.card().classes("w-full").props("flat bordered"):
        with ui.row().classes("w-full items-center justify-between"):
            ui.link(
                f"{item['txn_reason']} · {fmt_thc(item['amount'], unit=unit)}",
                f"/tx/{item['txn_id']}",
            ).classes("text-subtitle1")
            ui.badge(item["status_label"], color=item["status_color"])
        ui.label(
            f"Einspruch von {item['opened_by']} am {item['created']}, "
            f"gebucht von {item['txn_initiator']}"
        ).classes("text-caption gh-muted")
        ui.label(f"„{item['reason']}“")
        if item["note"]:
            ui.label(f"{item['resolved_by']}: „{item['note']}“").classes("text-caption")
        if item["status"] != DisputeStatus.OPEN:
            return
        note = ui.input("Anmerkung (optional)").classes("w-full")

        async def act(action: str):
            if action == "accept":

                def accept(db, me, signer):
                    return dispute_service.accept_dispute(
                        db,
                        db.get(Dispute, item["id"]),
                        actor=me,
                        is_admin=actor.is_admin,
                        signer=signer,
                        note=note.value,
                    ).id

                if await run_signed(actor.account.id, accept) is None:
                    return
                ui.notify("Storniert.", type="positive")
                on_change()
                return
            with session_scope() as db:
                dispute = db.get(Dispute, item["id"])
                me = db.get(Account, actor.account.id)
                try:
                    if action == "reject":
                        dispute_service.reject_dispute(
                            db, dispute, actor=me, is_admin=actor.is_admin, note=note.value
                        )
                    else:
                        dispute_service.withdraw_dispute(db, dispute, actor=me)
                except LedgerError as exc:
                    _fail(db, exc)
                    return
            ui.notify("Erledigt.", type="positive")
            on_change()

        with ui.row():
            if actor.account.id == item["txn_initiator_id"] or actor.is_admin:
                ui.button(
                    "Zustimmen und stornieren", icon="undo", on_click=lambda: act("accept")
                ).props("outline")
            if actor.is_admin:
                ui.button("Ablehnen", icon="block", on_click=lambda: act("reject")).props(
                    "outline color=negative"
                )
            if actor.account.id == item["opened_by_id"]:
                ui.button("Zurückziehen", on_click=lambda: act("withdraw")).props("flat")


@ui.page("/offen")
def open_page(request: Request):
    actor, redirect = guard(request)
    if redirect:
        return redirect
    unit = _unit()

    with frame(actor, "Offen"):
        ui.label("Offene Punkte").classes("text-h5")

        @ui.refreshable
        def content():
            with session_scope() as db:
                me = db.get(Account, actor.account.id)
                waiting = [_prepared_view(db, p) for p in pending.awaiting(db, me)]
                started = [_prepared_view(db, p) for p in pending.initiated_open(db, me)]
                disputes = [
                    _dispute_view(db, d)
                    for d in db.scalars(
                        select(Dispute)
                        .join(Txn, Txn.id == Dispute.txn_id)
                        .where(
                            Dispute.status == DisputeStatus.OPEN,
                            or_(Dispute.opened_by_id == me.id, Txn.initiator_id == me.id),
                        )
                        .order_by(Dispute.created_at)
                    )
                ]

            ui.label("Wartet auf deine Bestätigung").classes("text-subtitle1")
            if not waiting:
                ui.label("Nichts offen.").classes("gh-muted")
            for item in waiting:
                with ui.card().classes("w-full").props("flat bordered"):
                    with ui.row().classes("w-full items-center justify-between"):
                        ui.label(item["reason"]).classes("text-subtitle1")
                        ui.label(fmt_thc(-item["amount"], unit=unit)).classes("text-h6 gh-neg")
                    ui.label(
                        f"{item['initiator']} möchte dir {item['category']} anrechnen "
                        f"(an {item['to']}). Angelegt {item['created']}, "
                        f"verfällt am {item['expires']}."
                    ).classes("text-caption gh-muted")
                    note = ui.input("Grund für die Ablehnung (optional)").classes("w-full")

                    async def confirm(prepared_id=item["id"]):
                        def action(db, me, signer):
                            return pending.confirm(
                                db, db.get(PreparedTxn, prepared_id), me, signer
                            ).id

                        txn_id = await run_signed(actor.account.id, action)
                        if txn_id:
                            ui.navigate.to(f"/tx/{txn_id}")

                    def reject(prepared_id=item["id"], note=note):
                        with session_scope() as db:
                            try:
                                pending.reject(
                                    db,
                                    db.get(PreparedTxn, prepared_id),
                                    db.get(Account, actor.account.id),
                                    note.value,
                                )
                            except LedgerError as exc:
                                _fail(db, exc)
                                return
                        ui.notify("Abgelehnt.")
                        content.refresh()

                    with ui.row():
                        ui.button("Bestätigen und signieren", icon="check", on_click=confirm)
                        ui.button("Ablehnen", icon="close", on_click=reject).props(
                            "outline color=negative"
                        )

            ui.label("Von dir angelegt, noch offen").classes("text-subtitle1 mt-4")
            if not started:
                ui.label("Nichts offen.").classes("gh-muted")
            for item in started:
                with ui.card().classes("w-full").props("flat bordered"):
                    with ui.row().classes("w-full items-center justify-between"):
                        ui.label(f"{item['reason']} · {item['from']}").classes("text-subtitle1")
                        ui.label(fmt_thc(item["amount"], unit=unit))
                    ui.label(
                        f"Wartet auf {item['awaiting'] or 'eine Signatur'} bis {item['expires']}."
                    ).classes("text-caption gh-muted")

                    def cancel(prepared_id=item["id"]):
                        with session_scope() as db:
                            try:
                                pending.cancel(
                                    db,
                                    db.get(PreparedTxn, prepared_id),
                                    db.get(Account, actor.account.id),
                                    actor.is_admin,
                                )
                            except LedgerError as exc:
                                _fail(db, exc)
                                return
                        content.refresh()

                    ui.button("Zurückziehen", icon="undo", on_click=cancel).props("flat")

            ui.label("Einsprüche").classes("text-subtitle1 mt-4")
            if not disputes:
                ui.label("Keine offenen Einsprüche zu deinen Buchungen.").classes("gh-muted")
            for item in disputes:
                dispute_card(item, actor, content.refresh)

        content()
    return None


# --- Kassa-Team: house bank --------------------------------------------------------------


def _parse_or_none(text: str) -> int | None:
    text = (text or "").strip()
    if not text:
        return None
    negative = text.startswith("-")
    cents = flows.parse_amount(text.lstrip("-"))
    return -cents if negative else cents


def _amount_text(cents: int | None) -> str:
    if cents is None:
        return ""
    sign = "-" if cents < 0 else ""
    euros, rest = divmod(abs(cents), 100)
    return f"{sign}{euros},{rest:02d}"


@ui.page("/kassa")
def kassa_page(request: Request):
    actor, redirect = guard(request, admin=True)
    if redirect:
        return redirect
    unit = _unit()
    settings = get_settings()

    with frame(actor, "Kassa-Team"):
        with ui.row().classes("w-full items-center justify-between"):
            ui.label("Kassa-Team").classes("text-h5")
            ui.button(
                "Konten und Kontotypen",
                icon="manage_accounts",
                on_click=lambda: ui.navigate.to("/admin"),
            ).props("outline no-caps")

        @ui.refreshable
        def bank_section():
            with session_scope() as db:
                bank = account_service.house_bank(db)
                if bank is None:
                    ui.label("Keine Hausbank angelegt.")
                    return
                bank_id = bank.id
                balance = balance_cents(db, bank.id)
                threshold, target = bank.levy_threshold_cents, bank.levy_target_cents
                limit = bank.effective_overdraft_cents
                members = _members(db)

            with ui.card().classes("w-full").props("flat bordered"):
                with ui.row().classes("w-full items-center justify-between"):
                    ui.label("Hausbank").classes("text-subtitle1")
                    ui.label(fmt_thc(balance, unit=unit)).classes(
                        "text-h5 " + ("gh-neg" if balance < 0 else "")
                    )
                ui.label(
                    f"Limit {fmt_thc(limit, unit=unit)} · {len(members)} Mitglieder zahlen "
                    "die Umlage (zu gleichen Teilen)."
                ).classes("text-caption gh-muted")

                ui.label("Automatische Umlage").classes("text-subtitle2 mt-2")
                ui.label(
                    "Einmal im Monat: Liegt die Hausbank unter der Schwelle, wird von allen "
                    "Mitgliedern gleich viel eingehoben, bis das Ziel erreicht ist. "
                    "Schwelle leer = keine automatische Umlage."
                ).classes("text-caption gh-muted")
                with ui.row().classes("items-end gap-2"):
                    threshold_in = ui.input(
                        f"Schwelle ({unit})", value=_amount_text(threshold)
                    ).props("dense")
                    target_in = ui.input(f"Ziel ({unit})", value=_amount_text(target)).props(
                        "dense"
                    )

                    def save_levy():
                        try:
                            new_threshold = _parse_or_none(threshold_in.value)
                            new_target = _parse_or_none(target_in.value)
                        except LedgerError as exc:
                            ui.notify(str(exc), type="negative")
                            return
                        if new_threshold is not None and (
                            new_target is None or new_target <= new_threshold
                        ):
                            ui.notify("Das Ziel muss über der Schwelle liegen.", type="warning")
                            return
                        with session_scope() as db:
                            bank = db.get(Account, bank_id)
                            bank.levy_threshold_cents = new_threshold
                            bank.levy_target_cents = new_target
                        ui.notify("Gespeichert.", type="positive")
                        bank_section.refresh()

                    ui.button("Speichern", on_click=save_levy).props("outline")

                ui.label("Umlage jetzt einheben").classes("text-subtitle2 mt-2")
                with ui.row().classes("items-end gap-2"):
                    levy_total = ui.input(
                        f"Summe ({unit})",
                        placeholder="leer = bis zum Ziel",
                    ).props("dense")
                    levy_reason = ui.input("Grund", value="Umlage Hausbank").props("dense")
                levy_preview = ui.label().classes("text-caption")
                levy_key = {"key": str(uuid.uuid4())}

                def plan():
                    try:
                        total = _parse_or_none(levy_total.value)
                    except LedgerError as exc:
                        ui.notify(str(exc), type="negative")
                        return None
                    with session_scope() as db:
                        try:
                            p = house.plan_levy(db, db.get(Account, bank_id), total)
                        except LedgerError as exc:
                            ui.notify(str(exc), type="warning")
                            return None
                        return (len(p.members), p.share_cents, p.total_cents, p.balance_after_cents)

                def show_plan():
                    result = plan()
                    if result is None:
                        return
                    count, share, total, after = result
                    levy_preview.text = (
                        f"{count} Mitglieder × {fmt_thc(share, unit=unit)} = "
                        f"{fmt_thc(total, unit=unit)}; Hausbank danach {fmt_thc(after, unit=unit)}."
                    )
                    levy_dialog_text.text = levy_preview.text
                    levy_dialog.open()

                def run():
                    try:
                        total = _parse_or_none(levy_total.value)
                    except LedgerError as exc:
                        ui.notify(str(exc), type="negative")
                        return
                    with session_scope() as db:
                        me = db.get(Account, actor.account.id)
                        try:
                            p = house.plan_levy(db, db.get(Account, bank_id), total)
                            txn = house.run_levy(
                                db,
                                p,
                                initiator=me,
                                # Glashaus signs levies: the Kassa-Team member pays a share too.
                                signer=SystemSigner(master_key()),
                                idempotency_key=f"ui:{levy_key['key']}",
                                reason=levy_reason.value,
                            )
                            txn_id = txn.id
                        except LedgerError as exc:
                            _fail(db, exc)
                            return
                    ui.navigate.to(f"/tx/{txn_id}")

                with ui.dialog() as levy_dialog, ui.card():
                    ui.label("Umlage einheben?").classes("text-h6")
                    levy_dialog_text = ui.label()
                    ui.label(
                        "Die Umlage gilt auch, wenn jemand dadurch unter sein Limit fällt."
                    ).classes("text-caption gh-muted")
                    with ui.row():
                        ui.button("Einheben", icon="savings", on_click=run)
                        ui.button("Abbrechen", on_click=levy_dialog.close).props("flat")
                ui.button("Vorschau", icon="calculate", on_click=show_plan).props("outline")

                ui.label("Auszahlung für Hausarbeit").classes("text-subtitle2 mt-4")
                ui.label(
                    "Der Satz (z. B. THC pro Stunde) wird im Hausmeister-System festgelegt; "
                    "hier wird nur der Betrag gebucht."
                ).classes("text-caption gh-muted")
                payout_key = {"key": str(uuid.uuid4())}
                with ui.row().classes("items-end gap-2 w-full"):
                    worker = (
                        ui.select(members, label="An", with_input=True)
                        .props("dense")
                        .classes("min-w-[200px]")
                    )
                    payout_amount = ui.input(f"Betrag ({unit})").props("dense")
                    payout_category = ui.select(
                        {c: CATEGORIES[c] for c in ("cleaning", "repair", "other")},
                        value="cleaning",
                        label="Kategorie",
                    ).props("dense")
                    payout_reason = (
                        ui.input("Grund", placeholder="z. B. Stiegenhaus geputzt")
                        .props("dense")
                        .classes("grow")
                    )
                    payout_ref = ui.input("Ticket (optional)").props("dense")

                    def payout():
                        try:
                            cents = flows.parse_amount(payout_amount.value or "")
                        except LedgerError as exc:
                            ui.notify(str(exc), type="negative")
                            return
                        if not worker.value or cents <= 0 or not payout_reason.value.strip():
                            ui.notify("Bitte Person, Betrag und Grund angeben.", type="warning")
                            return
                        with session_scope() as db:
                            me = db.get(Account, actor.account.id)
                            try:
                                txn = house.house_payout(
                                    db,
                                    actor=me,
                                    signer=ServerKeySigner(me, master_key()),
                                    bank=db.get(Account, bank_id),
                                    worker=db.get(Account, worker.value),
                                    amount_cents=cents,
                                    reason=payout_reason.value,
                                    category=payout_category.value,
                                    source_ref=payout_ref.value.strip() or None,
                                    idempotency_key=f"ui:{payout_key['key']}",
                                )
                                txn_id = txn.id
                            except LedgerError as exc:
                                _fail(db, exc)
                                return
                        ui.navigate.to(f"/tx/{txn_id}")

                    ui.button("Auszahlen", icon="payments", on_click=payout)

        bank_section()

        @ui.refreshable
        def disputes_section():
            with session_scope() as db:
                items = [_dispute_view(db, d) for d in dispute_service.open_disputes(db)]
                waiting = [_prepared_view(db, p) for p in pending.all_open(db)]
            ui.label("Offene Einsprüche").classes("text-subtitle1 mt-2")
            if not items:
                ui.label("Keine.").classes("gh-muted")
            for item in items:
                dispute_card(item, actor, disputes_section.refresh)
            ui.label("Offene Bestätigungen").classes("text-subtitle1 mt-2")
            if not waiting:
                ui.label("Keine.").classes("gh-muted")
            for item in waiting:
                ui.label(
                    f"{item['created']}: {item['reason']} – {fmt_thc(item['amount'], unit=unit)} "
                    f"von {item['from']} an {item['to']}, wartet auf {item['awaiting']} "
                    f"bis {item['expires']}"
                ).classes("text-body2")

        disputes_section()

        @ui.refreshable
        def services_section():
            with session_scope() as db:
                keys = [
                    {
                        "id": k.id,
                        "service": k.service,
                        "scopes": k.scopes,
                        "created": fmt_date(_iso(k.created_at), with_time=False),
                        "revoked": k.revoked_at is not None,
                    }
                    for k in db.scalars(select(ServiceKey).order_by(ServiceKey.created_at))
                ]
            with ui.card().classes("w-full").props("flat bordered"):
                ui.label("Verbundene Systeme").classes("text-subtitle1")
                ui.label(
                    "bubble und das Meldesystem buchen mit eigenem Schlüssel; ihre Buchungen "
                    "tragen das Abzeichen „über …“. Rechte: transfer, split, booking_payment, "
                    "house_payout."
                ).classes("text-caption gh-muted")
                for key in keys:
                    with ui.row().classes("items-center gap-3"):
                        ui.label(key["service"]).classes("text-weight-medium")
                        ui.label(key["scopes"]).classes("gh-mono")
                        ui.label(f"seit {key['created']}").classes("text-caption gh-muted")
                        if key["revoked"]:
                            ui.badge("widerrufen", color="grey-7")
                        elif key["service"] != "glashaus":

                            def revoke(key_id=key["id"]):
                                with session_scope() as db:
                                    db.get(ServiceKey, key_id).revoked_at = datetime.now(UTC)
                                services_section.refresh()

                            ui.button("Widerrufen", on_click=revoke).props(
                                "flat dense color=negative"
                            )
                with ui.row().classes("items-end gap-2 w-full"):
                    name = ui.input("System", placeholder="bubble").props("dense")
                    public = (
                        ui.input("Öffentlicher Schlüssel (base64)").props("dense").classes("grow")
                    )
                    scopes = (
                        ui.select(list(SERVICE_SCOPES), multiple=True, label="Rechte", value=[])
                        .props("dense use-chips")
                        .classes("min-w-[240px]")
                    )

                    def add():
                        with session_scope() as db:
                            try:
                                register_service_key(
                                    db,
                                    service=name.value or "",
                                    public_key_b64=(public.value or "").strip(),
                                    scopes=" ".join(scopes.value or []),
                                )
                            except SigningKeyError as exc:
                                db.rollback()
                                ui.notify(str(exc), type="negative")
                                return
                        services_section.refresh()

                    ui.button("Hinzufügen", icon="add", on_click=add).props("outline")

        services_section()

        with ui.card().classes("w-full").props("flat bordered"):
            ui.label("Checkpoint").classes("text-subtitle1")
            ui.label(
                "Jeden Tag wird der Ketten-Kopf signiert"
                + (
                    " und im Kassa-Kanal veröffentlicht."
                    if settings.checkpoint_apprise_url
                    else ". Veröffentlichung ist nicht eingerichtet "
                    "(GLASHAUS_CHECKPOINT_APPRISE_URL)."
                )
            ).classes("text-caption gh-muted")

            def checkpoint_now():
                with session_scope() as db:
                    checkpoint = create_checkpoint(db, master_key())
                    if checkpoint is None:
                        ui.notify("Seit dem letzten Checkpoint gibt es nichts Neues.")
                        return
                    published = publish(
                        checkpoint, settings.checkpoint_apprise_url, settings.base_url
                    )
                    seq = checkpoint.seq
                ui.notify(
                    f"Checkpoint Nr. {seq} signiert"
                    + (" und veröffentlicht." if published else "."),
                    type="positive",
                )

            ui.button("Jetzt signieren", icon="approval", on_click=checkpoint_now).props("outline")
    return None


def checkpoint_rows(limit: int = 10) -> list[dict]:
    with session_scope() as db:
        return [
            {
                "seq": c.seq,
                "hash": c.entry_hash,
                "created": fmt_date(c.created_at),
                "published": "ja" if c.published_at else ("Fehler" if c.publish_error else "nein"),
            }
            for c in list_checkpoints(db, limit)
        ]
