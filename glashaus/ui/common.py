"""Shared UI pieces: login guard, page frame, formatting, transaction table."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime

from fastapi import Request
from fastapi.responses import RedirectResponse
from nicegui import ui

from glashaus.db import session_scope
from glashaus.models import Account
from glashaus.ui import theme

SIGNATURE_BADGES = {
    "server": (
        "key",
        "Server-Schlüssel",
        "grey-7",
        "Vom Glashaus-Server für die angemeldete Person signiert.",
    ),
    "passkey": (
        "fingerprint",
        "Passkey",
        "green-8",
        "Auf dem Gerät der Person mit Passkey bestätigt.",
    ),
    "service": (
        "smart_toy",
        "über Dienst",
        "blue-8",
        "Von einem angebundenen System (z. B. Bubble) für die Person signiert.",
    ),
    "imported": (
        "download",
        "importiert",
        "brown-6",
        "Aus einem älteren Kassabuch übernommen.",
    ),
}

CATEGORY_NAMES = {"human": "Mitglieder", "system": "Hauskonten", "external": "Extern"}


@dataclass
class Actor:
    account: Account
    is_admin: bool


def fmt_thc(cents: int | None, signed: bool = False, unit: str = "THC") -> str:
    if cents is None:
        return "unbegrenzt"
    sign = "-" if cents < 0 else ("+" if signed and cents > 0 else "")
    euros, rest = divmod(abs(cents), 100)
    whole = f"{euros:,}".replace(",", ".")
    return f"{sign}{whole},{rest:02d} {unit}"


def fmt_date(iso: str, with_time: bool = True) -> str:
    moment = datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone()
    return moment.strftime("%d.%m.%Y %H:%M" if with_time else "%d.%m.%Y")


def get_actor(request: Request) -> Actor | None:
    account_id = request.session.get("account_id")
    if not account_id:
        return None
    with session_scope() as db:
        account = db.get(Account, account_id)
        if account is None:
            return None
        _ = account.type  # load before the session closes
    return Actor(account, bool(request.session.get("is_admin")))


def guard(request: Request, *, admin: bool = False, need_consent: bool = True):
    """Return (actor, None) or (None, redirect response)."""
    actor = get_actor(request)
    if actor is None:
        return None, RedirectResponse("/login")
    if need_consent and actor.account.consented_at is None:
        return None, RedirectResponse("/willkommen")
    if admin and not actor.is_admin:
        return None, RedirectResponse("/")
    return actor, None


def _set_theme(account_id: str, value: str) -> None:
    with session_scope() as db:
        account = db.get(Account, account_id)
        if account is not None and value in theme.THEMES:
            account.ui_theme = value
    # Charts read the theme colors when they are drawn, so redraw the page.
    ui.navigate.reload()


@contextmanager
def frame(actor: Actor | None, title: str) -> Iterator[None]:
    """Page chrome: header with navigation, then a centered content column."""
    theme.apply(actor.account.ui_theme if actor is not None else "auto")
    ui.add_head_html('<script src="/static/js/passkey.js"></script>')
    ui.page_title(f"{title} · Glashaus")
    with ui.header().classes("items-center justify-between px-4 py-2"):
        with ui.row().classes("items-center gap-2 no-wrap"):
            ui.icon("eco", size="28px")
            ui.link("Glashaus", "/").classes("text-h6 no-underline")
        if actor is not None:
            with ui.row().classes("items-center gap-1"):
                for label, target, icon in [
                    ("Mein Konto", "/", "account_balance_wallet"),
                    ("Senden", "/senden", "send"),
                    ("Teilen", "/teilen", "call_split"),
                    ("Offen", "/offen", "pending_actions"),
                    ("Gemeinschaft", "/gemeinschaft", "groups"),
                    ("Prüfen", "/pruefen", "verified"),
                ]:
                    ui.button(label, icon=icon, on_click=lambda t=target: ui.navigate.to(t)).props(
                        "flat no-caps"
                    )
                if actor.is_admin:
                    ui.button(
                        "Kassa-Team",
                        icon="admin_panel_settings",
                        on_click=lambda: ui.navigate.to("/kassa"),
                    ).props("flat no-caps")
                with ui.button(icon="person").props("flat round"):
                    with ui.menu():
                        ui.label(actor.account.display_name).classes("px-4 pt-2 text-weight-medium")
                        ui.menu_item("Einstellungen", lambda: ui.navigate.to("/einstellungen"))
                        ui.separator()
                        ui.label("Erscheinungsbild").classes("px-4 pt-1 text-caption gh-muted")
                        for value, label in theme.THEMES.items():
                            check = "✓ " if actor.account.ui_theme == value else "\u2003"
                            ui.menu_item(
                                f"{check}{label}",
                                lambda v=value: _set_theme(actor.account.id, v),
                            )
                        ui.separator()
                        ui.menu_item("Abmelden", lambda: ui.navigate.to("/auth/logout"))
    with ui.column().classes("w-full max-w-6xl mx-auto p-4 gap-4"):
        yield


def signature_chips(signatures: list[dict]) -> list[dict]:
    chips = []
    for sig in signatures:
        icon, label, color, tip = SIGNATURE_BADGES.get(
            sig["method"], ("help", sig["method"], "grey-6", "")
        )
        if sig["method"] == "service":
            label = f"über {sig['signer_name']}"
        chips.append(
            {"key": sig["key_id"], "icon": icon, "label": label, "color": color, "tip": tip}
        )
    return chips


def _names(parties: list[dict]) -> str:
    return ", ".join(p["display_name"] for p in parties)


def txn_rows(txns: list[dict], perspective: str | None = None) -> list[dict]:
    """Table rows. With a perspective account, the amount is that account's net change."""
    rows = []
    for t in txns:
        if perspective is not None:
            amount = sum(p["amount_cents"] for p in t["postings"] if p["account_id"] == perspective)
        else:
            amount = t["amount_cents"]
        rows.append(
            {
                "id": t["id"],
                "seq": t["seq"],
                "date": fmt_date(t["created_at"]),
                "created_at": t["created_at"],
                "amount": amount,
                "amount_fmt": fmt_thc(amount, signed=perspective is not None),
                "reason": t["reason"],
                "category": t["category_label"],
                "source": t["source_label"],
                "sender": _names(t["senders"]),
                "recipient": _names(t["recipients"]),
                "sigs": signature_chips(t["signatures"]),
                "reversed": t["reversed"],
                "is_reversal": t["reverses"] is not None,
            }
        )
    return rows


TXN_COLUMNS = [
    {"name": "date", "label": "Datum", "field": "created_at", "align": "left", "sortable": True},
    {"name": "amount", "label": "Betrag", "field": "amount", "align": "right", "sortable": True},
    {"name": "reason", "label": "Grund", "field": "reason", "align": "left"},
    {
        "name": "category",
        "label": "Kategorie",
        "field": "category",
        "align": "left",
        "sortable": True,
    },
    {"name": "source", "label": "Quelle", "field": "source", "align": "left", "sortable": True},
    {"name": "sender", "label": "Von", "field": "sender", "align": "left", "sortable": True},
    {"name": "recipient", "label": "An", "field": "recipient", "align": "left", "sortable": True},
    {"name": "sigs", "label": "Signatur", "field": "sigs", "align": "left"},
]


def txn_table(rows: list[dict], *, signed_amounts: bool, page_size: int = 15) -> ui.table:
    table = (
        ui.table(columns=TXN_COLUMNS, rows=rows, row_key="id", pagination=page_size)
        .classes("w-full cursor-pointer")
        .props("flat bordered wrap-cells")
    )
    amount_class = "props.row.amount < 0 ? 'gh-neg' : 'gh-pos'" if signed_amounts else "''"
    table.add_slot(
        "body-cell-amount",
        f"""<q-td :props="props" class="text-no-wrap">
              <span :class="{amount_class}" class="text-weight-medium">
                {{{{ props.row.amount_fmt }}}}</span>
            </q-td>""",
    )
    table.add_slot(
        "body-cell-date",
        """<q-td :props="props" class="text-no-wrap">{{ props.row.date }}</q-td>""",
    )
    table.add_slot(
        "body-cell-sigs",
        """<q-td :props="props">
             <q-badge v-for="s in props.row.sigs" :key="s.key" :color="s.color" class="q-mr-xs">
               <q-icon :name="s.icon" size="14px" class="q-mr-xs"/>{{ s.label }}
               <q-tooltip>{{ s.tip }}</q-tooltip>
             </q-badge>
             <q-badge v-if="props.row.reversed" color="orange-9" outline>storniert</q-badge>
             <q-badge v-if="props.row.is_reversal" color="orange-9">Storno</q-badge>
           </q-td>""",
    )
    table.on("rowClick", lambda e: ui.navigate.to(f"/tx/{e.args[1]['id']}"))
    return table
