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

## What works today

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
| Splits: one signed transaction per participant; members can ask to confirm debits above a threshold first | ✅ |
| Disputes within 14 days; the initiator or the Kassa-Team accepts (automatic reversal), the Kassa-Team rejects | ✅ |
| House bank: payouts for house work (rate set outside Glashaus), levy split equally per member, manual with preview or automatic monthly below a threshold | ✅ |
| Daily signed checkpoints, published via Apprise (e.g. a Matrix room), checked by `glashaus-verify` | ✅ |
| Service API for bubble and meldesystem: signed requests, scopes, prepare → system signs → commit ([docs/INTEGRATION.md](docs/INTEGRATION.md)) | ✅ |
| Passkeys: register devices, sign debits in the browser, "passkey only" | ✅ |
| bubble: booking payments pushed to Glashaus via the service API (`sharebubble/bubble`, branch `claude/elegant-newton-0t71ts`) | ✅ |
| meldesystem prototype: hours per person on finished measures, `KASSE` adapter builds `house_payout` requests (simulated until the Nextcloud app) | ✅ |
| Import of bubble's existing ledger history; event cost splits from bubble | next |
| Ops: backups, tested PostgreSQL path, monitoring | next |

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

Every push to `main` that passes CI publishes `ghcr.io/treibhausdonaufeld/glashaus:latest`
(plus a `sha-<commit>` tag to pin a version). `compose.yaml` uses that image:

```bash
docker compose pull && docker compose up -d
```

`docker compose up -d --build` builds it locally instead.

Data lives in the `/data` volume (SQLite, WAL mode). Daily backups go to `/data/backups`;
copy them off the host too. Keep `GLASHAUS_MASTER_KEY` somewhere safe:
without it the server keys cannot sign any more (old signatures stay verifiable).

Migrations (including the append-only triggers) run automatically at start. The PostgreSQL
path (`GLASHAUS_DATABASE_URL=postgresql+psycopg://...` plus the `psycopg` driver) is prepared
in the migrations and the chain-head row lock, but not tested yet (phase 5).

### Authentik setup

1. In Authentik, create an **OAuth2/OpenID provider** and an application `glashaus`.
2. Set the redirect URI to `<GLASHAUS_BASE_URL>/auth/callback`.
3. Use the scopes `openid profile email`. Authentik's default `profile` mapping already
   sends the `groups` claim.
4. Create the group for the Kassa-Team, e.g. `kassa-team`, and set `GLASHAUS_ADMIN_GROUP` to
   its name (default `glashaus-admins`). Members of this group manage accounts, the house bank
   and service keys, and decide disputes.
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
the transaction. Rewriting history is caught by the chain, and once a checkpoint is published
outside Glashaus (`GLASHAUS_CHECKPOINT_APPRISE_URL`, e.g. `matrixs://bot:token@matrix.org/#kassa`)
not even the operator can rewrite anything before it unnoticed:

```bash
uv run glashaus-verify glashaus-export.json --checkpoint 65:<hash from the Matrix message>
```

Passkeys (next) will let members sign on their own device, so that not even the server operator
could forge new entries for them.

## Daily jobs

Once a day (`GLASHAUS_DAILY_JOB_HOUR`, default 3) the web process expires stale pending
entries, runs the automatic levy for accounts whose balance fell below their threshold (at
most once a month, set on the Kassa-Team page), signs and publishes a checkpoint, and backs up
the SQLite database to `GLASHAUS_BACKUP_DIR` (default `data/backups`, newest
`GLASHAUS_BACKUP_KEEP` = 30 copies kept; copy that folder off the host too). To run
them from cron instead, set `GLASHAUS_JOBS_ENABLED=false` and call `glashaus daily`.

## API

Interactive docs: `/api/docs`. Examples (with a session cookie or `Authorization: Bearer
<Authentik JWT>`):

| Method | Path | |
| --- | --- | --- |
| GET | `/api/v1/me`, `/api/v1/me/balance` | own account |
| GET | `/api/v1/accounts?category=&type=&user_uid=` | all accounts with balances |
| GET | `/api/v1/transactions?account=&category=&source=&kind=&from=&to=` | the transparent feed |
| POST | `/api/v1/transfers` (header `Idempotency-Key`) | send or exchange |
| POST | `/api/v1/splits` | split what you paid |
| GET, POST | `/api/v1/pending`, `/api/v1/pending/{id}/confirm\|reject\|cancel` | confirmations |
| POST | `/api/v1/transactions/{id}/disputes`; `/api/v1/disputes/{id}/accept\|reject\|withdraw` | disputes |
| PATCH | `/api/v1/me` | own settings (confirmation threshold) |
| GET, POST | `/api/v1/house`, `/api/v1/house/payouts`, `/api/v1/levies` (with `dry_run`) | house bank |
| GET, POST | `/api/v1/checkpoints` | checkpoints |
| GET, POST | `/api/v1/service-keys`, `/api/v1/service-keys/{id}/revoke` | connected systems |
| | `/api/v1/service/...` | API for bubble and meldesystem, see [docs/INTEGRATION.md](docs/INTEGRATION.md) |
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
  models.py          tables: account_type, account, keys, txn, posting, signature, chain_head,
                     prepared_txn, dispute, checkpoint
  canonical.py       canonical JSON + hashes (stdlib only)
  keys.py            encrypted Ed25519 server keys, the Glashaus system key, service keys
  ledger/service.py  build_payload -> sign -> commit: the only way to write
  ledger/pending.py  prepared transactions waiting for a signature or a confirmation
  ledger/flows.py    transfer / exchange / split / reversal with authorization rules
  ledger/house.py    house payouts and the levy
  ledger/disputes.py disputes
  ledger/export.py   export + in-app chain check
  checkpoints.py     signed checkpoints, Apprise publishing
  jobs.py            daily jobs
  service_api.py     API for connected systems
  verify.py          standalone verifier (CLI: glashaus-verify)
  accounts.py        account types, provisioning, house bank seed
  auth.py            Authentik OIDC, dev login, bearer JWTs
  api.py             REST API
  ui/                NiceGUI pages (German)
  migrations/        Alembic, incl. append-only triggers for SQLite and PostgreSQL
```
