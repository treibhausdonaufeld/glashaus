"""Look and feel, following neu.treibhausdonaufeld.at.

Font: Kumbh Sans (SIL OFL 1.1, shipped in ``glashaus/static/fonts``).
Colors: the site's design tokens, light and dark. Quasar's dark mode toggles
``body.body--dark``; all colors hang off CSS variables keyed on that class, so the whole UI
(including charts, which read the variables in the browser) switches together.

Data colors (chart series) use the validated data-viz palette, stepped separately for light and
dark surfaces. Brand colors are for chrome only, never for data.
"""

from nicegui import ui

THEMES = {"auto": "Automatisch", "light": "Hell", "dark": "Dunkel"}

_LIGHT = {
    "bg": "#faf8f3",
    "surface": "#ffffff",
    "surface-2": "#ece6f4",
    "tint": "#f0ece2",
    "line": "#e2ddd1",
    "line-soft": "#ede9e0",
    "ink": "#1e1c19",
    "muted": "#5f5a50",
    "primary": "#4a2c7a",
    "on-primary": "#ffffff",
    "link": "#5d7a10",
    "band": "#5d7a10",
    "on-band": "#ffffff",
    "hint": "#ece6f4",
    "todo-bg": "#fff0b3",
    "todo-ink": "#5e4300",
    "err": "#a3261b",
    "err-bg": "#fcedea",
    "ok": "#4a620c",
    "ok-bg": "#e8efd6",
    "leaf": "#5d7a10",
    # data-viz palette, light steps
    "series-1": "#257de0",
    "series-2": "#f47230",
    "chart-text": "#666666",
    "chart-grid": "#e6e6e6",
}

_DARK = {
    "bg": "#151410",
    "surface": "#1f1d19",
    "surface-2": "#2a2238",
    "tint": "#26231e",
    "line": "#36322b",
    "line-soft": "#2c2924",
    "ink": "#f1eee6",
    "muted": "#bdb6a8",
    "primary": "#b7a2dc",
    "on-primary": "#1a1320",
    "link": "#b9d27a",
    "band": "#1e2a0e",
    "on-band": "#f1eee6",
    "hint": "#2a2238",
    "todo-bg": "#4a3c0a",
    "todo-ink": "#ffe38a",
    "err": "#f07a6a",
    "err-bg": "#3a1a15",
    "ok": "#a9c46a",
    "ok-bg": "#26301a",
    "leaf": "#a9c46a",
    # data-viz palette, dark steps
    "series-1": "#338ced",
    "series-2": "#e76624",
    "chart-text": "#9c9c9c",
    "chart-grid": "#383838",
}


def _vars(values: dict[str, str]) -> str:
    return "".join(f"--gh-{key}:{value};" for key, value in values.items())


CSS = f"""
@font-face {{
  font-family: 'Kumbh Sans Variable'; font-style: normal; font-display: swap;
  font-weight: 100 900;
  src: url(/static/fonts/kumbh-sans-latin-ext-wght.woff2) format('woff2-variations');
  unicode-range: U+100-2BA,U+2BD-2C5,U+2C7-2CC,U+2CE-2D7,U+2DD-2FF,U+304,U+308,U+329,
    U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,
    U+A720-A7FF;
}}
@font-face {{
  font-family: 'Kumbh Sans Variable'; font-style: normal; font-display: swap;
  font-weight: 100 900;
  src: url(/static/fonts/kumbh-sans-latin-wght.woff2) format('woff2-variations');
  unicode-range: U+0000-00FF,U+131,U+152-153,U+2BB-2BC,U+2C6,U+2DA,U+2DC,U+304,U+308,U+329,
    U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD;
}}
body {{ {_vars(_LIGHT)} }}
body.body--dark {{ {_vars(_DARK)} }}
body {{
  /* NiceGUI sets the Quasar colors inline on <body>; !important lets the theme win. */
  --q-primary: var(--gh-primary) !important;
  --q-secondary: var(--gh-leaf) !important;
  --q-accent: var(--gh-primary) !important;
  --q-positive: var(--gh-ok) !important;
  --q-negative: var(--gh-err) !important;
  --q-dark-page: var(--gh-bg) !important;
  --q-dark: var(--gh-surface) !important;
  font-family: 'Kumbh Sans Variable', 'Kumbh Sans', system-ui, sans-serif;
  background: var(--gh-bg) !important;
  color: var(--gh-ink);
  line-height: 1.5;
}}
.q-header {{ background: var(--gh-band) !important; color: var(--gh-on-band); }}
.q-header .q-btn, .q-header .q-btn *, .q-header a, .q-header .q-icon {{
  color: var(--gh-on-band) !important;
}}
.q-tab-panels, .q-tab-panel {{ background: transparent !important; }}
.q-card, .q-table__card, .q-menu, .q-dialog .q-card {{
  background: var(--gh-surface) !important; color: var(--gh-ink);
}}
.q-card--bordered, .q-table--bordered, .q-table__card--bordered {{
  border-color: var(--gh-line) !important;
}}
.q-table th, .q-table td, .q-separator {{ border-color: var(--gh-line-soft) !important; }}
.q-table tbody tr:hover td {{ background: var(--gh-tint); }}
.q-btn.bg-primary, .q-toggle__inner--truthy, .q-btn-toggle .bg-primary {{
  color: var(--gh-on-primary) !important;
}}
.q-tab--active {{ color: var(--gh-primary); }}
a, .q-link {{ color: var(--gh-link); }}
h1, .text-h4, .text-h5 {{ letter-spacing: -0.02em; font-weight: 650; }}
.gh-muted {{ color: var(--gh-muted) !important; }}
.gh-hint {{ background: var(--gh-hint); color: var(--gh-ink); border-radius: 8px; }}
.gh-todo {{ background: var(--gh-todo-bg); color: var(--gh-todo-ink); border-radius: 8px; }}
.gh-neg {{ color: var(--gh-err) !important; }}
.gh-pos {{ color: var(--gh-ok) !important; }}
.gh-leaf {{ color: var(--gh-leaf); }}
.gh-mono {{
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
  word-break: break-all;
}}
.gh-stat .q-card__section {{ padding: 12px 16px; }}
"""


def css_var(name: str) -> str:
    """A JavaScript expression reading a theme variable in the browser (for ECharts)."""
    return "getComputedStyle(document.body).getPropertyValue('--gh-" + name + "').trim()"


def apply(theme: str) -> None:
    """Add the stylesheet and set Quasar's dark mode for this page."""
    ui.add_head_html(f"<style>{CSS}</style>")
    ui.dark_mode({"auto": None, "light": False, "dark": True}.get(theme))
