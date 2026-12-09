"""Transaction categories (slug -> German label)."""

CATEGORIES: dict[str, str] = {
    "groceries": "Einkauf",
    "meal": "Gemeinsames Essen",
    "cleaning": "Putzen",
    "repair": "Reparatur",
    "guest_room": "Gästezimmer",
    "item_sale": "Verkauf",
    "item_rental": "Verleih",
    "donation": "Spende",
    "exchange": "Tausch € ↔ THC",
    "levy": "Umlage",
    "other": "Sonstiges",
}

SOURCE_SYSTEMS: dict[str, str] = {
    "glashaus": "Glashaus",
    "bubble": "Bubble",
    "meldesystem": "Meldesystem",
}


KINDS: dict[str, str] = {
    "transfer": "Überweisung",
    "exchange": "Tausch € → THC",
    "split": "Aufteilung",
    "house_payout": "Auszahlung Hausbank",
    "levy": "Umlage",
    "booking_payment": "Zahlung für Buchung",
    "reversal": "Storno",
    "import": "Import",
}


def kind_label(slug: str) -> str:
    return KINDS.get(slug, slug)


def category_label(slug: str) -> str:
    return CATEGORIES.get(slug, slug)


def source_label(slug: str) -> str:
    return SOURCE_SYSTEMS.get(slug, slug)
