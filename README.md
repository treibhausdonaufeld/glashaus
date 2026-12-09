# Glashaus 🌱

**Where the Treibhauscoin (THC) grows.** Glashaus is the transparent internal ledger of the
Treibhaus Donaufeld cohousing. Cleaning jobs, guest-room rent, things sold in bubble, shared
meals and grocery runs all settle in **THC** (1 THC = 1 €). Members get THC by giving real
euros to someone who has credit and receiving THC back.

Everything is as transparent as a glass house:

- every member sees every transaction and every balance;
- nothing is ever edited or deleted: mistakes are corrected with a visible reversal;
- every transaction is **signed** and linked into a **hash chain**, and anyone can download
  the chain and verify it on their own machine.

The design and the roadmap are in [docs/DESIGN.md](docs/DESIGN.md).

## What works today (phase 1)

| Area | Status |
| --- | --- |
| Double-entry ledger (postings sum to zero, append-only, integer cents, overdraft limits, idempotency, reversals) | ✅ |
| Per-user Ed25519 server keys (encrypted with `GLASHAUS_MASTER_KEY`), signature method shown on every transaction | ✅ |
| Hash chain, database triggers against UPDATE/DELETE, in-app chain check | ✅ |
| Export + standalone verifier `glashaus-verify` | ✅ |
| Login via Authentik (OIDC); accounts store `user_uid` + `provisioned_by` | ✅ |
| Extensible account types: `human` / `system` / `external`; `house_bank` seeded | ✅ |
| UI: dashboard with charts, send / exchange €→THC, community feed and balances, transaction detail with live signature check, verify page, Kassa-Team admin | ✅ |
| REST API `/api/v1` (session cookie or Authentik bearer JWT), docs at `/api/docs` | ✅ |
| Passkeys, disputes, splits, levy, Matrix checkpoints | phase 2 |
| bubble integration (service keys, ledger migration) | phase 3 |
| meldesystem integration (cleaning payouts) | phase 4 |

## Run it

### Local development

```bash
uv sync
```

```bash
cp .env.example .env
```

Put the output of `uv run glashaus genkey` into `.env`, and set `GLASHAUS_DEV_LOGIN=true` to
log in without Authentik. Then:

```bash
uv run glashaus
```

Open <http://localhost:8080>. The dev login lets you pick any name; tick "Kassa-Team" for admin
rights. **Never enable `GLASHAUS_DEV_LOGIN` in production.**

### Production (single container)

```bash
docker compose up -d --build
```

Data lives in the `/data` volume (SQLite, WAL mode). Back up `glashaus.db` with
`sqlite3 glashaus.db ".backup backup.db"`, and keep `GLASHAUS_MASTER_KEY` somewhere safe:
without it the server keys cannot sign any more (old signatures stay verifiable).

Migrations (including the append-only triggers) run automatically at start. The PostgreSQL
path (`GLASHAUS_DATABASE_URL=postgresql+psycopg://...` plus the `psycopg` driver) is prepared
in the migrations and the chain-head row lock, but not tested yet (phase 5).

### Authentik setup

1. In Authentik, create an **OAuth2/OpenID provider** and an application `glashaus`.
2. Set the redirect URI to `<GLASHAUS_BASE_URL>/auth/callback`.
3. Use the scopes `openid profile email`. Authentik's default `profile` mapping already
   sends the `groups` claim.
4. Create the group `glashaus-admins` for the Kassa-Team (or set `GLASHAUS_ADMIN_GROUP`).
5. Put the issuer URL, e.g. `https://auth.treibhausdonaufeld.at/application/o/glashaus/`, the
   client ID and the client secret into `.env`.

Use the **same subject mode** for the bubble, Nextcloud and Glashaus providers in Authentik,
so the `sub` (stored as `user_uid`) is the same person everywhere.

## Verify the ledger yourself

Download the export on the "Prüfen" page (or `GET /api/v1/export`) and run:

```bash
uv run glashaus-verify glashaus-export.json
```

The verifier re-computes every hash, checks every signature against the published public
keys, and checks the chain from the first entry to the head. Add
`--checkpoint SEQ:HASH` to check against a published chain head. It needs only
`glashaus/verify.py`, `glashaus/canonical.py` and the `cryptography` package.

What a server signature proves: the Glashaus server attests that the logged-in member made
the transaction. Rewriting history is caught by the chain. Passkeys (phase 2) will let members
sign on their own device, so that not even the server operator could forge entries for them.

## API

Interactive docs: `/api/docs`. Examples (with a session cookie or `Authorization: Bearer
<Authentik JWT>`):

| Method | Path | |
| --- | --- | --- |
| GET | `/api/v1/me`, `/api/v1/me/balance` | own account |
| GET | `/api/v1/accounts?category=&type=&user_uid=` | all accounts with balances |
| GET | `/api/v1/transactions?account=&category=&source=&kind=&from=&to=` | the transparent feed |
| POST | `/api/v1/transfers` (header `Idempotency-Key`) | send or exchange |
| POST | `/api/v1/transactions/{id}/reverse` | reversal (Kassa-Team) |
| POST | `/api/v1/account-types`, `/api/v1/accounts`; PATCH `/api/v1/accounts/{id}` | admin |
| GET | `/api/v1/export`, `/api/v1/chain/status` | verification |

## Development

```bash
uv run pytest
```

```bash
uv run ruff check . && uv run ruff format --check .
```

Layout:

```
glashaus/
  models.py          tables: account_type, account, user_key, txn, posting, signature, chain_head
  canonical.py       canonical JSON + hashes (stdlib only)
  keys.py            encrypted per-user Ed25519 server keys
  ledger/service.py  record_transaction: the only way to write
  ledger/flows.py    transfer / exchange / reversal with authorization rules
  ledger/export.py   export + in-app chain check
  verify.py          standalone verifier (CLI: glashaus-verify)
  accounts.py        account types, provisioning, house bank seed
  auth.py            Authentik OIDC, dev login, bearer JWTs
  api.py             REST API
  ui/                NiceGUI pages (German)
  migrations/        Alembic, incl. append-only triggers for SQLite and PostgreSQL
```
