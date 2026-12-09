"""NiceGUI pages. German UI; the house uses "du"."""

import json
import uuid

from fastapi import Request
from fastapi.responses import RedirectResponse
from nicegui import ui
from sqlalchemy import select

from glashaus import accounts as account_service
from glashaus import passkeys
from glashaus.api import master_key
from glashaus.canonical import tx_hash
from glashaus.categories import CATEGORIES, category_label, kind_label, source_label
from glashaus.config import get_settings
from glashaus.db import session_scope
from glashaus.ledger import disputes as dispute_service
from glashaus.ledger import flows, pending
from glashaus.ledger.export import check_database
from glashaus.ledger.service import (
    LedgerError,
    balance_cents,
    iso_z,
    keyring_for,
    signature_record,
)
from glashaus.models import Account, AccountCategory, AccountType, Txn, TxnKind
from glashaus.queries import (
    account_stats,
    accounts_with_balances,
    list_transactions,
    reversed_ids,
    txn_dict,
)
from glashaus.ui.common import (
    CATEGORY_NAMES,
    fmt_date,
    fmt_thc,
    frame,
    get_actor,
    guard,
    signature_chips,
    txn_rows,
    txn_table,
)
from glashaus.ui.house_pages import _dispute_view, checkpoint_rows, dispute_card
from glashaus.ui.signing import browser_create, run_signed
from glashaus.ui.theme import css_var
from glashaus.verify import verify_signature

GRID = css_var("chart-grid")
TEXT_SECONDARY = css_var("chart-text")
TEXT_PRIMARY = css_var("ink")
SERIES_BLUE = css_var("series-1")
SERIES_ORANGE = css_var("series-2")


def _unit() -> str:
    return get_settings().unit


# --- login & consent ---------------------------------------------------------------------


@ui.page("/login")
def login_page(request: Request):
    settings = get_settings()
    if get_actor(request) is not None:
        return RedirectResponse("/")
    with frame(None, "Anmelden"), ui.card().classes("mx-auto mt-12 w-full max-w-md items-center"):
        ui.icon("eco", size="64px").classes("text-primary")
        ui.label("Glashaus").classes("text-h4")
        ui.label("Hier wächst der Treibhauscoin.").classes("gh-muted")
        if settings.oidc_enabled:
            ui.button(
                "Mit Treibhaus-Konto anmelden",
                icon="login",
                on_click=lambda: ui.navigate.to("/auth/login"),
            ).classes("w-full mt-4")
        if settings.dev_login:
            ui.separator().classes("my-2")
            ui.label("Entwicklungs-Login (nur lokal)").classes("text-caption gh-muted")
            name = ui.input("Name").classes("w-full")
            admin = ui.checkbox("Kassa-Team")

            def go():
                if name.value.strip():
                    query = f"name={name.value.strip()}&admin={'1' if admin.value else '0'}"
                    ui.navigate.to(f"/auth/dev-login?{query}")

            ui.button("Anmelden", on_click=go).classes("w-full")
        if not settings.oidc_enabled and not settings.dev_login:
            ui.label("Anmeldung ist noch nicht eingerichtet.").classes("text-negative")


@ui.page("/willkommen")
def consent_page(request: Request):
    actor, redirect = guard(request, need_consent=False)
    if redirect:
        return redirect
    with frame(actor, "Willkommen"), ui.card().classes("mx-auto max-w-2xl"):
        ui.label(f"Hallo {actor.account.display_name}!").classes("text-h5")
        ui.markdown(
            f"""
Im **Glashaus** wächst der **Treibhauscoin ({_unit()})**, unsere hausinterne Währung.
1 {_unit()} entspricht 1 €.

Damit alle allen vertrauen können, ist **alles durchsichtig wie Glas**:

- Jede Buchung (Betrag, Grund, Kategorie, wer an wen) und jeder Kontostand ist für **alle
  Mitglieder sichtbar**.
- Buchungen werden **nie gelöscht oder geändert**. Fehler werden mit einer Gegenbuchung
  (Storno) korrigiert, die ebenfalls sichtbar bleibt.
- Jede Buchung ist **signiert** und in einer **Hash-Kette** verknüpft. Jede und jeder kann
  die ganze Kette herunterladen und selbst prüfen.

Schreib darum **nichts Privates** in den Grund einer Buchung.
"""
        )

        def agree():
            with session_scope() as db:
                account_service.record_consent(db, db.get(Account, actor.account.id))
            ui.navigate.to("/")

        ui.button("Einverstanden, los geht's", icon="check", on_click=agree)


# --- dashboard ---------------------------------------------------------------------------


def _stat(label: str, value: str, caption: str = "", value_class: str = "") -> None:
    with ui.card().classes("gh-stat grow min-w-[180px]").props("flat bordered"):
        ui.label(label).classes("text-caption gh-muted")
        ui.label(value).classes(f"text-h5 text-weight-medium {value_class}")
        if caption:
            ui.label(caption).classes("text-caption gh-muted")


def _axis(**extra) -> dict:
    return {
        "axisLine": {"lineStyle": {":color": GRID}},
        "axisTick": {"show": False},
        "axisLabel": {":color": TEXT_SECONDARY},
        "splitLine": {"lineStyle": {":color": GRID}},
        **extra,
    }


def balance_chart(history: list[tuple[str, int]], unit: str) -> None:
    points = [[iso, round(value / 100, 2)] for iso, value in history]
    ui.echart(
        {
            "grid": {"left": 56, "right": 16, "top": 16, "bottom": 32},
            "tooltip": {
                "trigger": "axis",
                "axisPointer": {"type": "line"},
                "valueFormatter": f"(v) => v.toFixed(2).replace('.', ',') + ' {unit}'",
            },
            "xAxis": _axis(
                type="time",
                splitLine={"show": False},
                splitNumber=5,
                axisLabel={
                    ":color": TEXT_SECONDARY,
                    "hideOverlap": True,
                    "formatter": "{dd}.{MM}.",
                },
            ),
            "yAxis": _axis(type="value", name=unit, nameTextStyle={":color": TEXT_SECONDARY}),
            "series": [
                {
                    "name": "Kontostand",
                    "type": "line",
                    "step": "end",
                    "data": points,
                    "showSymbol": len(points) < 30,
                    "symbolSize": 8,
                    "lineStyle": {"width": 2, ":color": SERIES_BLUE},
                    "itemStyle": {":color": SERIES_BLUE},
                    "markLine": {
                        "silent": True,
                        "symbol": "none",
                        "lineStyle": {":color": TEXT_SECONDARY, "type": "solid", "width": 1},
                        "label": {"show": False},
                        "data": [{"yAxis": 0}],
                    },
                }
            ],
        }
    ).classes("w-full h-72")


def category_chart(by_category: dict[str, tuple[int, int]], unit: str) -> None:
    order = sorted(by_category, key=lambda c: -(by_category[c][0] + by_category[c][1]))
    labels = [category_label(c) for c in order]

    def series(name: str, index: int, color: str) -> dict:
        return {
            "name": name,
            "type": "bar",
            "data": [round(by_category[c][index] / 100, 2) for c in order],
            "barMaxWidth": 14,
            "barGap": "15%",
            "itemStyle": {":color": color, "borderRadius": [0, 4, 4, 0]},
        }

    ui.echart(
        {
            "grid": {"left": 8, "right": 24, "top": 32, "bottom": 8, "containLabel": True},
            "legend": {
                "top": 0,
                "left": 0,
                "textStyle": {":color": TEXT_PRIMARY},
                "itemWidth": 12,
                "itemHeight": 12,
            },
            "tooltip": {
                "trigger": "axis",
                "axisPointer": {"type": "shadow"},
                "valueFormatter": f"(v) => v.toFixed(2).replace('.', ',') + ' {unit}'",
            },
            "xAxis": _axis(type="value"),
            "yAxis": _axis(type="category", data=labels, inverse=True, splitLine={"show": False}),
            "series": [series("Erhalten", 0, SERIES_BLUE), series("Ausgegeben", 1, SERIES_ORANGE)],
        }
    ).classes("w-full").style(f"height: {max(160, 48 + 44 * len(order))}px")


@ui.page("/")
def dashboard(request: Request):
    actor, redirect = guard(request)
    if redirect:
        return redirect
    unit = _unit()
    with session_scope() as db:
        account = db.get(Account, actor.account.id)
        stats = account_stats(db, account.id)
        limit = account.effective_overdraft_cents
        txns = list_transactions(db, account_id=account.id, limit=200)
        reversed_set = reversed_ids(db, [t.id for t in txns])
        recent = [txn_dict(t, reversed_set) for t in txns]
        waiting = len(pending.awaiting(db, account))

    with frame(actor, "Mein Konto"):
        ui.label("Mein Konto").classes("text-h5")
        if waiting:
            with ui.card().classes("w-full gh-hint").props("flat bordered"):
                with ui.row().classes("items-center gap-3"):
                    ui.icon("pending_actions", size="24px")
                    ui.label(f"{waiting} Abbuchung(en) warten auf deine Bestätigung.").classes(
                        "text-subtitle1"
                    )
                    ui.button("Ansehen", on_click=lambda: ui.navigate.to("/offen")).props(
                        "flat no-caps"
                    )
        with ui.row().classes("w-full gap-4"):
            _stat(
                "Kontostand",
                fmt_thc(stats.balance_cents, unit=unit),
                value_class="text-negative" if stats.balance_cents < 0 else "",
            )
            room = None if limit is None else stats.balance_cents - limit
            _stat(
                "Spielraum",
                fmt_thc(room, unit=unit),
                f"Limit {fmt_thc(limit, unit=unit)}" if limit is not None else "",
            )
            _stat("Diesen Monat erhalten", fmt_thc(stats.month_in_cents, unit=unit))
            _stat("Diesen Monat ausgegeben", fmt_thc(stats.month_out_cents, unit=unit))

        if not stats.history:
            with ui.card().classes("w-full").props("flat bordered"):
                ui.label("Noch keine Buchungen.").classes("gh-muted")
                ui.button("THC senden", icon="send", on_click=lambda: ui.navigate.to("/senden"))
            return

        with ui.row().classes("w-full gap-4 items-stretch"):
            with ui.card().classes("grow basis-[420px]").props("flat bordered"):
                ui.label("Kontostand über die Zeit").classes("text-subtitle1")
                balance_chart(stats.history, unit)
            with ui.card().classes("grow basis-[320px]").props("flat bordered"):
                ui.label("Nach Kategorie").classes("text-subtitle1")
                category_chart(stats.by_category, unit)

        with ui.card().classes("w-full").props("flat bordered"):
            with ui.row().classes("w-full items-center justify-between"):
                ui.label("Meine Buchungen").classes("text-subtitle1")
                sources = ", ".join(
                    f"{source_label(s)}: {n}" for s, n in sorted(stats.by_source.items())
                )
                ui.label(f"Quellen – {sources}").classes("text-caption gh-muted")
            txn_table(txn_rows(recent, perspective=account.id), signed_amounts=True)


# --- send --------------------------------------------------------------------------------


@ui.page("/senden")
def send_page(request: Request):
    actor, redirect = guard(request)
    if redirect:
        return redirect
    unit = _unit()
    with session_scope() as db:
        rows = accounts_with_balances(db)
        options_to = {
            a.id: f"{a.display_name} · {a.type.label}"
            for a, _ in rows
            if a.id != actor.account.id
            and a.frozen_at is None
            and a.type.selectable
            and a.type.active
        }
        options_from = {actor.account.id: f"{actor.account.display_name} (ich)"}
        if actor.is_admin:
            options_from.update(
                {
                    a.id: f"{a.display_name} · {a.type.label}"
                    for a, _ in rows
                    if a.category != AccountCategory.HUMAN and a.frozen_at is None
                }
            )
        my_balance = balance_cents(db, actor.account.id)

    state = {"key": str(uuid.uuid4())}

    with frame(actor, "Senden"), ui.card().classes("w-full max-w-xl mx-auto"):
        ui.label("THC senden").classes("text-h5")
        ui.label(f"Dein Kontostand: {fmt_thc(my_balance, unit=unit)}").classes("gh-muted")
        kind = ui.toggle(
            {"transfer": "Senden", "exchange": "Tausch € → THC"}, value="transfer"
        ).props("no-caps")
        exchange_hint = ui.label(
            "Tausch: Die andere Person hat dir echte € gegeben (bar oder Überweisung). "
            "Du schickst ihr dafür gleich viele THC."
        ).classes("text-caption gh-muted gh-hint p-2")
        exchange_hint.bind_visibility_from(kind, "value", value="exchange")

        from_select = ui.select(options_from, label="Von", value=actor.account.id).classes("w-full")
        from_select.set_visibility(len(options_from) > 1)
        to_select = ui.select(options_to, label="An", with_input=True).classes("w-full")
        amount = ui.input(
            f"Betrag in {unit}",
            placeholder="z. B. 12,50",
            validation={"Bitte einen Betrag > 0 eingeben": lambda v: _valid_amount(v)},
        ).classes("w-full")
        reason = ui.input("Grund", placeholder="z. B. Einkauf für das Hausessen").classes("w-full")
        category = ui.select(CATEGORIES, label="Kategorie", value="other").classes("w-full")
        category.bind_visibility_from(kind, "value", value="transfer")

        async def book():
            if not to_select.value or not _valid_amount(amount.value) or not reason.value.strip():
                ui.notify("Bitte Empfänger, Betrag und Grund ausfüllen.", type="warning")
                return
            dialog.close()

            def action(db, me, signer):
                return flows.transfer(
                    db,
                    actor=me,
                    is_admin=actor.is_admin,
                    master_key=master_key(),
                    from_account=db.get(Account, from_select.value),
                    to_account=db.get(Account, to_select.value),
                    amount_cents=flows.parse_amount(amount.value),
                    reason=reason.value,
                    category=category.value,
                    kind=TxnKind(kind.value),
                    idempotency_key=f"ui:{state['key']}",
                    unit=unit,
                    signer=signer,
                ).id

            txn_id = await run_signed(actor.account.id, action)
            if txn_id is None:
                return
            ui.notify("Gebucht.", type="positive")
            ui.navigate.to(f"/tx/{txn_id}")

        with ui.dialog() as dialog, ui.card():
            summary = ui.label()
            ui.label("Buchungen sind für alle sichtbar und können nur storniert werden.").classes(
                "text-caption gh-muted"
            )
            with ui.row():
                ui.button("Buchen", icon="check", on_click=book)
                ui.button("Abbrechen", on_click=dialog.close).props("flat")

        def confirm():
            if not to_select.value or not _valid_amount(amount.value) or not reason.value.strip():
                ui.notify("Bitte Empfänger, Betrag und Grund ausfüllen.", type="warning")
                return
            cents = flows.parse_amount(amount.value)
            summary.text = (
                f"{fmt_thc(cents, unit=unit)} von {options_from[from_select.value]} "
                f"an {options_to[to_select.value]} – „{reason.value.strip()}“"
            )
            dialog.open()

        ui.button("Weiter", icon="send", on_click=confirm).classes("w-full")


def _valid_amount(value) -> bool:
    try:
        return flows.parse_amount(value or "") > 0
    except LedgerError:
        return False


# --- community ---------------------------------------------------------------------------


@ui.page("/gemeinschaft")
def community_page(request: Request):
    actor, redirect = guard(request)
    if redirect:
        return redirect
    unit = _unit()
    with session_scope() as db:
        rows = accounts_with_balances(db)
        account_options = {a.id: a.display_name for a, _ in rows}
        balances = [
            {
                "id": a.id,
                "name": a.display_name,
                "group": CATEGORY_NAMES.get(a.category, a.category),
                "type": a.type.label,
                "balance": b,
                "balance_fmt": fmt_thc(b, unit=unit),
                "limit_fmt": fmt_thc(a.effective_overdraft_cents, unit=unit),
                "frozen": a.frozen_at is not None,
            }
            for a, b in rows
        ]
        system_accounts = [(a, b) for a, b in rows if a.category == AccountCategory.SYSTEM]

    with frame(actor, "Gemeinschaft"):
        ui.label("Gemeinschaft").classes("text-h5")
        ui.label("Alle Buchungen und Kontostände sind für alle Mitglieder sichtbar.").classes(
            "gh-muted"
        )
        with ui.row().classes("w-full gap-4"):
            for account, balance in system_accounts:
                limit = account.effective_overdraft_cents
                caption = f"Limit {fmt_thc(limit, unit=unit)}" if limit is not None else ""
                with ui.card().classes("gh-stat grow min-w-[200px]").props("flat bordered"):
                    ui.label(account.display_name).classes("text-caption gh-muted")
                    ui.label(fmt_thc(balance, unit=unit)).classes(
                        "text-h5 text-weight-medium" + (" text-negative" if balance < 0 else "")
                    )
                    if caption:
                        ui.label(caption).classes("text-caption gh-muted")

        with ui.tabs().classes("w-full") as tabs:
            feed_tab = ui.tab("Alle Buchungen")
            balances_tab = ui.tab("Kontostände")
        with ui.tab_panels(tabs, value=feed_tab).classes("w-full"):
            with ui.tab_panel(feed_tab):
                filters = {"account": None, "category": None, "source": None}
                with ui.row().classes("w-full gap-2"):
                    ui.select(
                        account_options,
                        label="Konto",
                        clearable=True,
                        with_input=True,
                        on_change=lambda e: (filters.update(account=e.value), feed.refresh()),
                    ).classes("min-w-[200px]")
                    ui.select(
                        CATEGORIES,
                        label="Kategorie",
                        clearable=True,
                        on_change=lambda e: (filters.update(category=e.value), feed.refresh()),
                    ).classes("min-w-[180px]")
                    ui.select(
                        {"glashaus": "Glashaus", "bubble": "Bubble", "meldesystem": "Meldesystem"},
                        label="Quelle",
                        clearable=True,
                        on_change=lambda e: (filters.update(source=e.value), feed.refresh()),
                    ).classes("min-w-[160px]")

                @ui.refreshable
                def feed():
                    with session_scope() as db:
                        txns = list_transactions(
                            db,
                            account_id=filters["account"],
                            category=filters["category"],
                            source=filters["source"],
                            limit=500,
                        )
                        reversed_set = reversed_ids(db, [t.id for t in txns])
                        data = [txn_dict(t, reversed_set) for t in txns]
                    if not data:
                        ui.label("Keine Buchungen.").classes("gh-muted")
                        return
                    perspective = filters["account"]
                    txn_table(
                        txn_rows(data, perspective=perspective),
                        signed_amounts=perspective is not None,
                        page_size=25,
                    )

                feed()
            with ui.tab_panel(balances_tab):
                table = (
                    ui.table(
                        columns=[
                            {
                                "name": "name",
                                "label": "Konto",
                                "field": "name",
                                "align": "left",
                                "sortable": True,
                            },
                            {
                                "name": "group",
                                "label": "Art",
                                "field": "group",
                                "align": "left",
                                "sortable": True,
                            },
                            {"name": "type", "label": "Typ", "field": "type", "align": "left"},
                            {
                                "name": "balance",
                                "label": "Kontostand",
                                "field": "balance",
                                "align": "right",
                                "sortable": True,
                            },
                            {
                                "name": "limit",
                                "label": "Limit",
                                "field": "limit_fmt",
                                "align": "right",
                            },
                        ],
                        rows=balances,
                        row_key="id",
                        pagination=50,
                    )
                    .classes("w-full cursor-pointer")
                    .props("flat bordered")
                )
                table.add_slot(
                    "body-cell-balance",
                    """<q-td :props="props" class="text-no-wrap">
                         <span :class="props.row.balance < 0 ? 'text-negative' : ''">
                           {{ props.row.balance_fmt }}</span></q-td>""",
                )
                table.add_slot(
                    "body-cell-name",
                    """<q-td :props="props">{{ props.row.name }}
                         <q-badge v-if="props.row.frozen" color="grey-6" class="q-ml-xs">
                           eingefroren</q-badge></q-td>""",
                )


# --- transaction detail ------------------------------------------------------------------


@ui.page("/tx/{txn_id}")
def txn_page(request: Request, txn_id: str):
    actor, redirect = guard(request)
    if redirect:
        return redirect
    unit = _unit()
    with session_scope() as db:
        txn = db.scalars(select(Txn).where(Txn.id == txn_id)).first()
        if txn is None:
            with frame(actor, "Nicht gefunden"):
                ui.label("Diese Buchung gibt es nicht.")
            return None
        data = txn_dict(txn, reversed_ids(db, [txn.id]))
        reversal = db.scalars(select(Txn).where(Txn.reverses_id == txn.id)).first()
        reversal_id = reversal.id if reversal else None
        # Re-verify this entry right here.
        payload = json.loads(txn.payload_json)
        hash_ok = tx_hash(payload) == txn.tx_hash
        records = [signature_record(sig) for sig in txn.signatures]
        ring = keyring_for(db, records)
        sig_problems = [verify_signature(r, payload, txn.tx_hash, ring) for r in records]
        me = db.get(Account, actor.account.id)
        dispute_problem = dispute_service.why_not_disputable(
            db, txn, me, get_settings().dispute_days
        )

    with frame(actor, "Buchung"):
        with ui.row().classes("items-center gap-3"):
            ui.button(icon="arrow_back", on_click=lambda: ui.navigate.back()).props("flat round")
            ui.label(fmt_thc(data["amount_cents"], unit=unit)).classes("text-h4")
            if data["reversed"]:
                ui.badge("storniert", color="orange-9").props("outline")
            if data["reverses"]:
                ui.badge("Storno", color="orange-9")
        ui.label(data["reason"]).classes("text-h6")

        with ui.card().classes("w-full").props("flat bordered"):
            with ui.grid(columns=2).classes("gap-x-8 gap-y-1"):
                for label, value in [
                    ("Datum", fmt_date(data["created_at"])),
                    ("Von", ", ".join(p["display_name"] for p in data["senders"])),
                    ("An", ", ".join(p["display_name"] for p in data["recipients"])),
                    ("Kategorie", data["category_label"]),
                    (
                        "Quelle",
                        data["source_label"]
                        + (f" ({data['source_ref']})" if data["source_ref"] else ""),
                    ),
                    ("Art", kind_label(data["kind"])),
                    ("Eingetragen von", data["initiator"]["display_name"]),
                    ("Nr. in der Kette", str(data["seq"])),
                ]:
                    ui.label(label).classes("gh-muted")
                    ui.label(value)
            if data["reverses"]:
                ui.link("→ Ursprüngliche Buchung", f"/tx/{data['reverses']}")
            if reversal_id:
                ui.link("→ Storno-Buchung", f"/tx/{reversal_id}")

        with ui.card().classes("w-full").props("flat bordered"):
            ui.label("Signaturen und Prüfung").classes("text-subtitle1")
            for chip, problem in zip(
                signature_chips(data["signatures"]), sig_problems, strict=True
            ):
                with ui.row().classes("items-center gap-2"):
                    with ui.badge(color=chip["color"]):
                        ui.icon(chip["icon"], size="14px").classes("q-mr-xs")
                        ui.label(chip["label"])
                    if problem is None:
                        ui.icon("check_circle", color="positive")
                        ui.label("Signatur gültig")
                    else:
                        ui.icon("error", color="negative")
                        ui.label(f"Signatur ungültig: {problem}")
                ui.label(chip["tip"]).classes("text-caption gh-muted")
            with ui.row().classes("items-center gap-2"):
                ui.icon(
                    "check_circle" if hash_ok else "error",
                    color="positive" if hash_ok else "negative",
                )
                ui.label("Inhalt passt zum Hash" if hash_ok else "Inhalt passt NICHT zum Hash")
            for label, value in [
                ("Buchungs-Hash", data["tx_hash"]),
                ("Ketten-Hash", data["entry_hash"]),
            ]:
                ui.label(label).classes("text-caption gh-muted mt-2")
                ui.label(value).classes("gh-mono")

        @ui.refreshable
        def disputes_section():
            with session_scope() as db:
                txn_row = db.scalars(select(Txn).where(Txn.id == txn_id)).one()
                items = [_dispute_view(db, d) for d in dispute_service.disputes_for(db, txn_row)]
            if items:
                ui.label("Einsprüche").classes("text-subtitle1")
            for item in items:
                dispute_card(item, actor, lambda: ui.navigate.reload())

        disputes_section()

        if dispute_problem is None:
            with ui.dialog() as dispute_dialog, ui.card().classes("min-w-[360px]"):
                ui.label("Einspruch erheben").classes("text-h6")
                ui.label(
                    f"{data['initiator']['display_name']} und das Kassa-Team sehen deinen "
                    "Einspruch. Wird er angenommen, wird die Buchung storniert."
                ).classes("text-caption gh-muted")
                dispute_reason = ui.textarea("Warum?").classes("w-full")

                def do_dispute():
                    with session_scope() as db:
                        try:
                            dispute_service.open_dispute(
                                db,
                                txn=db.scalars(select(Txn).where(Txn.id == txn_id)).one(),
                                actor=db.get(Account, actor.account.id),
                                reason=dispute_reason.value,
                                dispute_days=get_settings().dispute_days,
                            )
                        except LedgerError as exc:
                            db.rollback()
                            ui.notify(str(exc), type="negative")
                            return
                    ui.navigate.reload()

                with ui.row():
                    ui.button("Einspruch erheben", on_click=do_dispute)
                    ui.button("Abbrechen", on_click=dispute_dialog.close).props("flat")
            ui.button("Einspruch erheben", icon="report", on_click=dispute_dialog.open).props(
                "outline"
            )

        if actor.is_admin and not data["reversed"] and not data["reverses"]:
            with ui.dialog() as dialog, ui.card().classes("min-w-[360px]"):
                ui.label("Buchung stornieren").classes("text-h6")
                reason = ui.input("Grund", value="Irrtümlich gebucht").classes("w-full")

                async def do_reverse():
                    def action(db, me, signer):
                        return flows.reverse(
                            db,
                            actor=me,
                            is_admin=True,
                            master_key=master_key(),
                            original=db.scalars(select(Txn).where(Txn.id == txn_id)).one(),
                            reason=reason.value,
                            signer=signer,
                        ).id

                    new_id = await run_signed(actor.account.id, action)
                    if new_id:
                        ui.navigate.to(f"/tx/{new_id}")

                with ui.row():
                    ui.button("Stornieren", color="negative", on_click=do_reverse)
                    ui.button("Abbrechen", on_click=dialog.close).props("flat")
            ui.button("Stornieren", icon="undo", on_click=dialog.open).props(
                "outline color=negative"
            )
    return None


# --- verify ------------------------------------------------------------------------------


@ui.page("/pruefen")
def verify_page(request: Request):
    actor, redirect = guard(request)
    if redirect:
        return redirect
    with session_scope() as db:
        report = check_database(db)

    with frame(actor, "Prüfen"):
        ui.label("Kette prüfen").classes("text-h5")
        with ui.card().classes("w-full").props("flat bordered"):
            with ui.row().classes("items-center gap-2"):
                ui.icon(
                    "verified" if report.ok else "gpp_bad",
                    size="32px",
                    color="positive" if report.ok else "negative",
                )
                ui.label(
                    f"Alle {report.entries_checked} Buchungen sind ausgeglichen, signiert und "
                    "lückenlos verkettet."
                    if report.ok
                    else f"{len(report.errors)} Problem(e) gefunden!"
                ).classes("text-subtitle1")
            for seq, message in report.errors[:50]:
                ui.label(f"Nr. {seq}: {message}").classes("text-negative")
            ui.label("Aktueller Ketten-Kopf").classes("text-caption gh-muted mt-2")
            ui.label(f"Nr. {report.head_seq} · {report.head_hash}").classes("gh-mono")

        checkpoints = checkpoint_rows()
        with ui.card().classes("w-full").props("flat bordered"):
            ui.label("Veröffentlichte Checkpoints").classes("text-subtitle1")
            ui.label(
                "Einmal am Tag signiert Glashaus den aktuellen Ketten-Kopf und veröffentlicht "
                "ihn außerhalb von Glashaus. Ab dann kann niemand – auch kein Admin – ältere "
                "Buchungen unbemerkt ändern."
            ).classes("text-caption gh-muted")
            if not checkpoints:
                ui.label("Noch keine Checkpoints.").classes("gh-muted")
            for cp in checkpoints:
                with ui.row().classes("items-center gap-3 no-wrap"):
                    ui.label(cp["created"]).classes("text-no-wrap")
                    ui.label(f"{cp['seq']}:{cp['hash']}").classes("gh-mono")
                    ui.label(f"veröffentlicht: {cp['published']}").classes(
                        "text-caption gh-muted text-no-wrap"
                    )

        with ui.card().classes("w-full").props("flat bordered"):
            ui.label("Selbst nachprüfen").classes("text-subtitle1")
            ui.markdown(
                """
Du musst dem Server nicht glauben. Lade die ganze Kette herunter und prüfe sie auf deinem
eigenen Rechner:

```bash
glashaus-verify glashaus-export.json
```

Der Prüfer rechnet jeden Hash nach, prüft jede Signatur und die Verkettung. Wird eine alte
Buchung nachträglich verändert, passt ab dieser Stelle nichts mehr zusammen. Mit
`--checkpoint NR:HASH` prüfst du zusätzlich gegen einen veröffentlichten Ketten-Kopf.
"""
            )
            ui.button(
                "Export herunterladen",
                icon="download",
                on_click=lambda: ui.download.from_url(
                    "/api/v1/export", filename="glashaus-export.json"
                ),
            )
            ui.label(
                "Was eine Server-Signatur beweist: Der Glashaus-Server bestätigt, dass die "
                "angemeldete Person die Buchung ausgelöst hat. Nachträgliche Änderungen fallen "
                "durch die Kette auf. Passkeys (kommen bald) machen Buchungen auch ohne "
                "Vertrauen in den Server fälschungssicher."
            ).classes("text-caption gh-muted")


# --- admin -------------------------------------------------------------------------------


def _cents_or_none(value: str) -> int | None:
    value = (value or "").strip()
    if not value:
        return None
    cents = flows.parse_amount(value.lstrip("-"))
    return -cents


@ui.page("/admin")
def admin_page(request: Request):
    actor, redirect = guard(request, admin=True)
    if redirect:
        return redirect
    unit = _unit()

    with frame(actor, "Kassa-Team"):
        ui.label("Kassa-Team").classes("text-h5")
        ui.label(
            f"Zahlungen von Haus- und externen Konten gehen über „Senden“ (Feld „Von“). "
            f"Limits werden als positive Zahl in {unit} eingegeben, leer = Standard des Typs."
        ).classes("gh-muted")

        @ui.refreshable
        def types_section():
            with session_scope() as db:
                types = list(db.scalars(select(AccountType).order_by(AccountType.category)))
                rows = [
                    {
                        "slug": t.slug,
                        "label": t.label,
                        "category": CATEGORY_NAMES.get(t.category, t.category),
                        "limit": fmt_thc(t.default_overdraft_cents, unit=unit),
                        "flags": ", ".join(
                            name
                            for name, on in [
                                ("auswählbar", t.selectable),
                                ("Umlage", t.levy_target),
                                ("nur eines", t.singleton),
                                ("inaktiv", not t.active),
                            ]
                            if on
                        ),
                    }
                    for t in types
                ]
            ui.table(
                columns=[
                    {"name": "slug", "label": "Kürzel", "field": "slug", "align": "left"},
                    {"name": "label", "label": "Bezeichnung", "field": "label", "align": "left"},
                    {"name": "category", "label": "Art", "field": "category", "align": "left"},
                    {
                        "name": "limit",
                        "label": "Standard-Limit",
                        "field": "limit",
                        "align": "right",
                    },
                    {"name": "flags", "label": "Eigenschaften", "field": "flags", "align": "left"},
                ],
                rows=rows,
                row_key="slug",
            ).classes("w-full").props("flat bordered")

        @ui.refreshable
        def accounts_section():
            with session_scope() as db:
                rows = [
                    {
                        "id": a.id,
                        "name": a.display_name,
                        "type": a.type.label,
                        "category": CATEGORY_NAMES.get(a.category, a.category),
                        "origin": a.provisioned_by,
                        "balance": fmt_thc(b, unit=unit),
                        "limit": fmt_thc(a.effective_overdraft_cents, unit=unit)
                        + ("" if a.overdraft_limit_cents is None else " (eigenes)"),
                        "frozen": a.frozen_at is not None,
                    }
                    for a, b in accounts_with_balances(db)
                ]
            table = (
                ui.table(
                    columns=[
                        {
                            "name": "name",
                            "label": "Konto",
                            "field": "name",
                            "align": "left",
                            "sortable": True,
                        },
                        {
                            "name": "type",
                            "label": "Typ",
                            "field": "type",
                            "align": "left",
                            "sortable": True,
                        },
                        {"name": "origin", "label": "Herkunft", "field": "origin", "align": "left"},
                        {
                            "name": "balance",
                            "label": "Kontostand",
                            "field": "balance",
                            "align": "right",
                        },
                        {"name": "limit", "label": "Limit", "field": "limit", "align": "right"},
                        {"name": "actions", "label": "", "field": "id"},
                    ],
                    rows=rows,
                    row_key="id",
                    pagination=25,
                )
                .classes("w-full")
                .props("flat bordered")
            )
            table.add_slot(
                "body-cell-actions",
                """<q-td :props="props" class="text-right">
                     <q-btn flat dense icon="tune" @click="$parent.$emit('edit', props.row)">
                       <q-tooltip>Limit ändern</q-tooltip></q-btn>
                     <q-btn flat dense :icon="props.row.frozen ? 'lock_open' : 'lock'"
                            @click="$parent.$emit('freeze', props.row)">
                       <q-tooltip>{{ props.row.frozen ? 'Auftauen' : 'Einfrieren' }}</q-tooltip>
                     </q-btn></q-td>""",
            )
            table.on("edit", lambda e: open_limit_dialog(e.args))
            table.on("freeze", lambda e: toggle_freeze(e.args))

        def toggle_freeze(row: dict):
            with session_scope() as db:
                account_service.set_frozen(db, db.get(Account, row["id"]), not row["frozen"])
            accounts_section.refresh()

        with ui.dialog() as limit_dialog, ui.card().classes("min-w-[340px]"):
            limit_title = ui.label().classes("text-h6")
            limit_input = ui.input(f"Limit in {unit} (leer = Standard des Typs)")
            limit_target = {"id": None}

            def save_limit():
                try:
                    cents = _cents_or_none(limit_input.value)
                except LedgerError as exc:
                    ui.notify(str(exc), type="negative")
                    return
                with session_scope() as db:
                    db.get(Account, limit_target["id"]).overdraft_limit_cents = cents
                limit_dialog.close()
                accounts_section.refresh()

            with ui.row():
                ui.button("Speichern", on_click=save_limit)
                ui.button("Abbrechen", on_click=limit_dialog.close).props("flat")

        def open_limit_dialog(row: dict):
            limit_target["id"] = row["id"]
            limit_title.text = f"Limit für {row['name']}"
            limit_input.value = ""
            limit_dialog.open()

        ui.label("Konten").classes("text-h6 mt-4")
        accounts_section()

        with ui.expansion("Neues Haus- oder externes Konto", icon="add").classes("w-full"):
            with session_scope() as db:
                type_options = {
                    t.slug: f"{t.label} ({CATEGORY_NAMES[t.category]})"
                    for t in db.scalars(select(AccountType))
                    if t.category != AccountCategory.HUMAN and t.active
                }
            new_type = ui.select(type_options, label="Typ").classes("w-full")
            new_name = ui.input("Name", placeholder="z. B. Baumarkt").classes("w-full")

            def create_account():
                with session_scope() as db:
                    try:
                        account_service.create_account(
                            db, type_slug=new_type.value or "", display_name=new_name.value or ""
                        )
                    except LedgerError as exc:
                        db.rollback()
                        ui.notify(str(exc), type="negative")
                        return
                ui.notify("Konto angelegt.", type="positive")
                new_name.value = ""
                accounts_section.refresh()

            ui.button("Anlegen", icon="add", on_click=create_account)

        ui.label("Kontotypen").classes("text-h6 mt-4")
        types_section()

        with ui.expansion("Neuer Kontotyp", icon="add").classes("w-full"):
            slug = ui.input("Kürzel", placeholder="z. B. foodcoop").classes("w-full")
            label = ui.input("Bezeichnung", placeholder="z. B. Foodcoop").classes("w-full")
            category = ui.select(
                {"system": "Hauskonto", "external": "Extern"}, label="Art", value="system"
            ).classes("w-full")
            limit = ui.input(f"Standard-Limit in {unit} (leer = unbegrenzt)").classes("w-full")
            selectable = ui.checkbox("Als Empfänger auswählbar", value=True)
            singleton = ui.checkbox("Nur ein Konto dieses Typs")

            def create_type():
                try:
                    cents = _cents_or_none(limit.value)
                except LedgerError as exc:
                    ui.notify(str(exc), type="negative")
                    return
                with session_scope() as db:
                    try:
                        account_service.create_account_type(
                            db,
                            slug=slug.value or "",
                            category=category.value,
                            label=label.value or "",
                            default_overdraft_cents=cents,
                            selectable=selectable.value,
                            singleton=singleton.value,
                        )
                    except LedgerError as exc:
                        db.rollback()
                        ui.notify(str(exc), type="negative")
                        return
                ui.notify("Kontotyp angelegt.", type="positive")
                ui.navigate.reload()

            ui.button("Anlegen", icon="add", on_click=create_type)


# --- settings ----------------------------------------------------------------------------


@ui.page("/einstellungen")
def settings_page(request: Request):
    actor, redirect = guard(request)
    if redirect:
        return redirect

    with frame(actor, "Einstellungen"):
        ui.label("Einstellungen").classes("text-h5")
        with ui.card().classes("w-full max-w-2xl").props("flat bordered"):
            ui.label("Erscheinungsbild").classes("text-subtitle1")

            def change_theme(e):
                with session_scope() as db:
                    db.get(Account, actor.account.id).ui_theme = e.value
                ui.navigate.reload()

            ui.toggle(
                {"auto": "Automatisch", "light": "Hell", "dark": "Dunkel"},
                value=actor.account.ui_theme,
                on_change=change_theme,
            ).props("no-caps")
            ui.label("„Automatisch“ folgt der Einstellung deines Geräts.").classes(
                "text-caption gh-muted"
            )

        with ui.card().classes("w-full max-w-2xl").props("flat bordered"):
            ui.label("Abbuchungen durch andere").classes("text-subtitle1")
            ui.label(
                "Wenn jemand Kosten mit dir teilt, wird dein Anteil sofort abgebucht; du kannst "
                f"{get_settings().dispute_days} Tage lang Einspruch erheben. Ab diesem Betrag "
                "willst du vorher gefragt werden (leer = nie fragen, 0 = immer fragen)."
            ).classes("text-caption gh-muted")
            current = actor.account.debit_confirm_above_cents
            threshold = ui.input(
                f"Bestätigen ab ({_unit()})",
                value="" if current is None else f"{current // 100},{current % 100:02d}",
            )

            def save_threshold():
                text = (threshold.value or "").strip()
                try:
                    cents = None if not text else flows.parse_amount(text)
                except LedgerError as exc:
                    ui.notify(str(exc), type="negative")
                    return
                if cents is not None and cents < 0:
                    ui.notify("Bitte einen Betrag ab 0 eingeben.", type="warning")
                    return
                with session_scope() as db:
                    db.get(Account, actor.account.id).debit_confirm_above_cents = cents
                ui.notify("Gespeichert.", type="positive")

            ui.button("Speichern", on_click=save_threshold).props("outline")

        passkey_section(actor)
    return None


def passkey_section(actor) -> None:
    @ui.refreshable
    def section():
        with session_scope() as db:
            me = db.get(Account, actor.account.id)
            keys = [
                {
                    "id": k.id,
                    "label": k.label or "Passkey",
                    "created": fmt_date(iso_z(k.created_at)),
                }
                for k in passkeys.active_passkeys(db, me)
            ]
            only = me.passkey_only
        with ui.card().classes("w-full max-w-2xl").props("flat bordered"):
            ui.label("Passkeys").classes("text-subtitle1")
            ui.label(
                "Mit einem Passkey signierst du Abbuchungen von deinem Konto auf deinem eigenen "
                "Gerät (Fingerabdruck, Gesichtserkennung oder PIN). Dann kann niemand – auch "
                "nicht der Server – in deinem Namen Geld abbuchen, ohne dass du es bestätigst. "
                "Lege am besten zwei an (z. B. Handy und Laptop)."
            ).classes("text-caption gh-muted")
            for key in keys:
                with ui.row().classes("items-center gap-3"):
                    ui.icon("fingerprint")
                    ui.label(key["label"]).classes("text-weight-medium")
                    ui.label(f"seit {key['created']}").classes("text-caption gh-muted")

                    def remove(key_id=key["id"]):
                        with session_scope() as db:
                            try:
                                passkeys.revoke(db, db.get(Account, actor.account.id), key_id)
                            except LedgerError as exc:
                                db.rollback()
                                ui.notify(str(exc), type="negative")
                                return
                        section.refresh()

                    ui.button("Entfernen", on_click=remove).props("flat dense color=negative")
            with ui.row().classes("items-end gap-2"):
                label = ui.input("Name", placeholder="z. B. Handy").props("dense")

                async def add():
                    challenge = passkeys.new_challenge()
                    with session_scope() as db:
                        options = passkeys.creation_options(
                            db, db.get(Account, actor.account.id), challenge
                        )
                    response = await browser_create(options)
                    with session_scope() as db:
                        try:
                            passkeys.register(
                                db,
                                db.get(Account, actor.account.id),
                                challenge,
                                response,
                                label.value or "Passkey",
                            )
                        except LedgerError as exc:
                            db.rollback()
                            ui.notify(str(exc), type="negative")
                            return
                    ui.notify("Passkey gespeichert.", type="positive")
                    section.refresh()

                ui.button("Passkey hinzufügen", icon="fingerprint", on_click=add).props("outline")

            def toggle_only(e):
                with session_scope() as db:
                    try:
                        passkeys.set_passkey_only(db, db.get(Account, actor.account.id), e.value)
                    except LedgerError as exc:
                        db.rollback()
                        ui.notify(str(exc), type="negative")
                        section.refresh()
                        return
                ui.notify("Gespeichert.", type="positive")

            ui.switch(
                "Nur mit Passkey: der Server-Schlüssel darf nichts mehr von meinem Konto abbuchen",
                value=only,
                on_change=toggle_only,
            ).set_enabled(bool(keys) or only)
            ui.label(
                "Auch ohne diesen Schalter signierst du Abbuchungen mit dem Passkey, sobald du "
                "einen hast. Mit dem Schalter sind sie über die API und von verbundenen Systemen "
                "erst gültig, wenn du sie hier bestätigst."
            ).classes("text-caption gh-muted")

    section()
