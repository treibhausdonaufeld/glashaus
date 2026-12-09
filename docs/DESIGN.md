# Glashaus — where the Treibhauscoin (THC) grows: design plan for the internal currency

## Context

Treibhaus Donaufeld runs two tools that both create money flows:

- **sharebubble/bubble** (Django + React, OIDC login via Authentik at `auth.treibhausdonaufeld.at`) shares items, rooms and events. The branch `claude/zero-price-item-transactions-9g8970` adds a double-entry ledger in `backend/bubble/ledger/`, covering booking payments and voluntary payments for free items.
- **treibhausdonaufeld/meldesystem** reports damage and maintenance. For now it is a pure JS prototype (`prototyp/`); the target is a Nextcloud app. Its "Hausmeister machen das" measures are the natural place to record cleaning and repair work done inside the house.

Cleaning jobs, guest-room rent, item sales, shared meals and grocery runs need **one common financial base** that is independent of these apps and fully transparent to all members. **Glashaus** is that base: a small standalone service that keeps an append-only, signed, hash-chained ledger in **Treibhauscoin (THC, 1 THC = 1 €)** and offers a simple API plus a dashboard.

Decisions so far:

| Topic | Decision |
|---|---|
| Unit | THC, pegged 1:1 to €. Members get THC by giving real € to a member with credit, who sends THC back. The platform never redeems THC. |
| Signing | Server-held Ed25519 key per user by default. Passkey/WebAuthn is opt-in. Every transaction shows the method used. |
| Consent | The initiator signs. Affected members can dispute. |
| Pools | No member-run pools. Splits go member to member. A single **House Bank** pays house-internal work, and a levy from all members tops it up when it runs low. |
| Overdraft | Allowed down to a configurable limit. |
| Stack | NiceGUI, single container, SQLite first, PostgreSQL possible later. |
| Integrity | Hash chain plus signed daily checkpoints published outside glashaus. |
| Bubble ledger | Moves into glashaus. Bubble becomes an API client. |

---

## 1. Architecture

```
          Authentik (auth.treibhausdonaufeld.at) = identity provider (OIDC)
              │ same user id (OIDC `sub`) everywhere; Nextcloud also logs in via Authentik
   ┌──────────┼───────────────┬───────────────────────────┐
   │          │               │                           │
 bubble   meldesystem      members (browser)       Matrix room "Kassa"
 (Django) (Nextcloud app)       │                        ▲ daily checkpoint
   │ service key + API          │ OIDC login             │
   └────────────► GLASHAUS (1 container) ◄──────────────────┘
                  NiceGUI UI + FastAPI /api/v1 + scheduler
                  SQLite (WAL) → later PostgreSQL
```

**Stack recommendation: NiceGUI.** It fits best because it runs on top of FastAPI. A single process serves both the UI and the REST API that bubble and meldesystem call. That gives you one container with no separate frontend build, and ECharts for statistics (`ui.echart`) with nothing extra to install.
- Data access: SQLModel/SQLAlchemy 2 plus Alembic, so moving from SQLite to PostgreSQL only means changing the database URL.
- Login: Authlib OIDC against **Authentik** at `auth.treibhausdonaufeld.at` (bubble already supports generic OIDC through `allauth.socialaccount.providers.openid_connect`). The identity-provider code is pluggable, so a second provider could be added later without schema changes.
- WebAuthn: `py_webauthn` on the server, and `navigator.credentials.*` in the browser through `ui.run_javascript`.
- Scheduler: APScheduler in the same process, for checkpoints and the monthly levy.
- Packaging: `uv`, one `Dockerfile`, a `/data` volume for the SQLite file and backups.

SQLite fits the hash chain well. Every write takes a short `BEGIN IMMEDIATE` lock, so chain appends are naturally serialized.

## 2. Ledger model (ported from bubble)

Reuse the design of `backend/bubble/ledger/models.py` and `services.py` on the bubble branch:
- A transaction has two or more postings, and the postings always sum to zero.
- History is append-only. Corrections are reversal transactions that point back with `reverses`.
- Balances are always derived from postings, never stored.
- Every write carries an idempotency key.

Changes for glashaus:
- **Amounts are integer cents** (`amount_cents: int`), with no floats or decimals in the database. THC is the only currency, but a `unit` column is kept in case a time bank is added later.
- **Extensible account types.** Account types are rows in an `account_type` table, not a hard-coded enum. Each type has a `category`, which is the only fixed part:
  - `human`: a person who logs in. Needs `user_uid` and `provisioned_by`.
  - `system`: a non-human account run by the house, managed by roles (`managers`). **Phase 1 seeds exactly one: `house_bank`.** Later types such as `foodcoop`, `guestroom_fund` or `event_fund` are new rows plus an admin action, with no migration needed.
  - `external`: a counterparty outside the community, such as a shop, the SAG, or a neighbouring house. Nobody logs in as it; the Kassa-Team records against it. Also used for imported legacy history.
- Per-type settings: default overdraft limit, whether it can initiate transactions, which roles manage it, whether the levy may top it up, and whether it shows up in the member picker.
- **Identity fields on `account`:**
  - `user_uid`: the subject id from the identity provider (OIDC `sub`). Null for system and external accounts.
  - `provisioned_by`: where the account came from, for example `authentik` (the default, via OIDC), `manual` (created by an admin), `import:bubble`, or `system`.
  - `(provisioned_by, user_uid)` is unique.
- `overdraft_limit_cents` on every account. It defaults from the account type (members e.g. −100 THC), and admins can override it per account.

Tables:

| Table | Key fields |
|---|---|
| `account_type` | slug (`member`, `house_bank`, …), category (`human` / `system` / `external`), label, default_overdraft_cents, can_initiate, manager_roles, levy_target (bool), active |
| `account` | id (uuid), type (→account_type), user_uid (nullable), provisioned_by, display_name, overdraft_limit_cents (nullable → type default), frozen_at, created_at |
| `account_manager` | account_id, user_uid or role, for system accounts (e.g. Kassa-Team manages house_bank) |
| `txn` | seq (int, monotonic), id (uuid), created_at, kind, reason, category, source_system, source_ref, initiator_account, idempotency_key (unique), reverses_id, payload_json (canonical), prev_hash, entry_hash |
| `posting` | txn_id, account_id, amount_cents (≠0) |
| `signature` | txn_id, method (`server` / `passkey` / `service` / `imported`), signer (account or service), key_id, sig_bytes, webauthn data (authenticatorData, clientDataJSON) |
| `user_key` | account_id, method, public_key, encrypted_private_key (server keys only), credential_id (passkeys), created_at, revoked_at |
| `service_client` | name (bubble, meldesystem), public_key, allowed scopes |
| `dispute` | txn_id, opened_by, reason, status (open / accepted / rejected), resolved_by, resolution_txn_id |
| `checkpoint` | seq, head_hash, created_at, server_signature, published_url |
| `levy` | id, period, target_cents, method (equal per member / per household), resulting txn ids |

**Append-only enforcement:** SQLite triggers `BEFORE UPDATE/DELETE ON txn, posting, signature` raise `ABORT`. Only `dispute` and `user_key.revoked_at` are mutable.

**Kinds and categories**
- Kinds: `transfer`, `split`, `house_payout`, `levy`, `exchange` (€→THC top-up), `booking_payment`, `reversal`, `import`.
- Categories form a configurable list: groceries, meal, cleaning, repair, guest room, item sale, item rental, donation, exchange, other.

## 3. Signing and tamper-evidence

1. **Canonical payload.** Use RFC 8785 JSON canonicalization of {v, id, created_at, kind, unit, postings, reason, category, source_system, source_ref, initiator, idempotency_key, reverses}. Then `tx_hash = sha256(payload)`. *Implementation note:* `seq` and `prev_hash` are deliberately **not** part of the signed payload, so a passkey or a service can sign a transaction before its place in the chain is known. The chain link binds position, payload and signatures instead (point 3).
2. **Signature methods.** Each one is shown as a badge on every transaction:
   - 🔑 **server**: the user's Ed25519 key, created on first login. The private key is encrypted with `GLASHAUS_MASTER_KEY` (AES-GCM, from env) and used only inside an authenticated session for that user.
   - 👆 **passkey** (opt-in): the WebAuthn assertion uses `challenge = tx_hash`. Anyone with the stored public key can verify it offline. A user can switch on **"passkey only"**, so the server key can no longer sign their outgoing transactions. This is the strong option against admin forgery.
   - 🤖 **service**: a source system (bubble or meldesystem) signs with its own Ed25519 key on behalf of the acting user. The badge reads, for example, "via bubble for Anna".
   - 📥 **imported**: legacy rows from bubble's ledger, signed by the glashaus system key during migration.
3. **Hash chain.** `entry_hash = sha256(canonical({prev, seq, tx, sigs}))` where `sigs` is the hash of the canonical signature records. The chain is append-only, ordered by `seq`. Genesis `prev` is 64 zeros.
4. **Checkpoints.** A daily job signs `(seq, entry_hash)` with the glashaus system key and posts it to a Matrix room through Apprise, the same mechanism bubble uses. It is also kept in `checkpoint` and shown on a public "Verify" page.
5. **Verifier.** `glashaus-verify` is a standalone script with no database access. It takes the JSON export from `/api/v1/export` and re-checks every signature, the chain, and that the chain matches any checkpoint pasted from Matrix. Any member can run it.

Be honest in the UI about what each method proves:
- Server signatures prove that glashaus attests that the logged-in user did this. An admin holding the master key could forge new entries.
- Checkpoints make rewriting existing history detectable.
- Only passkey-only users are fully protected against forgery.

## 4. Business flows

| Flow | Initiator | Postings | Notes |
|---|---|---|---|
| **Send** | payer | payer −x, recipient +x | Fails if it would push the payer below their overdraft limit. |
| **Exchange / top-up** | THC seller | seller −x, buyer +x, category `exchange` | The buyer pays € off-platform, e.g. by bank transfer, and the reason holds a reference. |
| **Split** (meal, groceries) | the person who paid | each participant −share, payer +total−own share | Comes from a bubble event or from glashaus directly. Shares are equal or weighted. Participants can dispute. |
| **Booking payment** | booker in bubble | booker −x, owner +x | Moved from bubble's `record_booking_payment`, including reverse-then-repost. |
| **House payout** (cleaning, small repairs) | meldesystem (service) or Hausmeisterei | house_bank −x, worker +x | The rate is configurable (THC per hour), and it links to the meldesystem ticket and measure. |
| **Levy** | scheduler or admin on demand | each member −share, target system account +total | Works for any system account whose type has `levy_target` set; in phase 1 that is only house_bank. Triggers when the account falls below its threshold, or monthly, and brings it back to its target value. |
| **External expense / income** | Kassa-Team or a member | e.g. house_bank −x, external "Baumarkt" +x | Records money leaving or entering the community, e.g. a purchase paid from the House Bank. Optional in phase 1; the type exists from the start. |
| **Dispute** | an affected member | none at first | Open for N days (default 14). If the initiator accepts, a reversal is posted automatically. Otherwise it escalates to the "Kassa-Team" role. A disputed transaction gets a ⚠ flag until resolved. |

A safety valve for "initiator signs": each member can set **"confirm debits above X THC"**. A debit above that amount, such as a split share, stays *pending* until the member confirms it. Pending entries are not in the chain until confirmed.

## 5. API (FastAPI under `/api/v1`, documented automatically with OpenAPI)

- Auth for users: the OIDC session cookie, or an Authentik-issued bearer token (JWT checked against Authentik's JWKS).
- Auth for services: a request signature (Ed25519 over method + path + body hash + timestamp) plus scopes, e.g. bubble may `transfer`, `split` and `booking_payment`, and meldesystem may `house_payout`.
- An `Idempotency-Key` header is required on writes, in the form `<source_system>:<source_ref>`.

Endpoints:
- `POST /transfers`, `POST /splits`, `POST /house/payouts`, `POST /reversals`, `POST /disputes`
- `GET /me/balance`, `GET /accounts/{account_id}/balance`, `GET /accounts?type=&category=&user_uid=` (`user_uid` lets clients look up a member's account), `GET /account-types`, `GET /transactions?account=&category=&source=&from=&to=`
- Admin: `POST /account-types`, `POST /accounts` (system or external accounts, or a manually provisioned member)
- `GET /house` (balance, threshold, next levy)
- `GET /export` (full signed chain), `GET /checkpoints`
- Outgoing webhooks for `transaction.created` and `dispute.*`, so bubble and meldesystem can show their status.

User identity across all three tools is the **Authentik OIDC `sub`**, stored as `user_uid` with `provisioned_by = "authentik"`. A member account is provisioned automatically at first login, or at the first API call that names that user. Bubble already stores the OIDC `sub` in allauth's `SocialAccount.uid`, so it can pass it on directly. Meldesystem gets it via Nextcloud's Authentik login (user_oidc). Configure Authentik so that all three apps see the same `sub`: use the same subject mode, e.g. "hashed user ID" or "username", for all three providers.

## 6. UI (NiceGUI pages)

- **Dashboard ("Mein Konto")**
  - A balance card showing balance, overdraft room, and paid-in vs paid-out this month.
  - A balance-over-time line chart.
  - A breakdown by category and by source system.
  - A table of the latest transactions with columns: date, amount (±, coloured), reason, category, source system, sender, recipient, signature badge, dispute flag. Clicking a row opens its details: the postings, the signatures, a "verify" check, and a dispute button.
- **Send / Split / Exchange** forms. The account picker shows members (provisioned accounts) plus active system and external accounts whose type allows it, grouped by category.
- **Community (transparency)**
  - The full transaction feed for everyone, with filters.
  - All member balances.
  - The House Bank's balance and history.
  - Levy history.
- **Verify**: the latest checkpoints, the chain status, an export download, and instructions for `glashaus-verify`.
- **Settings**: register or remove passkeys, "passkey only", and the debit-confirmation threshold.
- **Admin / Kassa-Team**: account types and system/external accounts (create, freeze, assign managers), overdraft limits, the cleaning rate, the levy threshold and target, dispute resolution, and service clients.

Language: German UI (the house uses "du"), with i18n strings kept in a single module.

## 7. Repository layout (new repo `glashaus`)

```
glashaus/
  pyproject.toml  Dockerfile  alembic.ini  alembic/
  glashaus/
    main.py            # ui.run(); mounts API router, scheduler
    config.py          # pydantic-settings: DB URL, master key, OIDC, Apprise, limits
    db.py              # engine, SQLite PRAGMAs (WAL, foreign_keys), append-only triggers
    models.py
    ledger/canonical.py  ledger/service.py (record_transaction port, chain append)
    ledger/flows.py    # send, split, exchange, house_payout, levy, dispute
    crypto/server_keys.py  crypto/passkey.py  crypto/service_auth.py  crypto/verify.py
    auth/oidc.py       # Authentik OIDC login + provisioning (provider registry, "authentik" default)
    api/               # routers per resource
    ui/                # dashboard, community, verify, settings, admin pages
    jobs.py            # checkpoint + levy schedules
  tools/glashaus_verify.py
  tests/
```

## 8. Integration with bubble and meldesystem

**bubble** (on branch `claude/zero-price-item-transactions-9g8970`, before it is merged):
- Replace the internals of `bubble/ledger/services.py` (`record_booking_payment`, `reverse_transaction`) with a small `glashaus_client`. Keep the UI that already exists: `RecordPaymentDialog.tsx`, `BalanceCard.tsx` and `ItemPaymentRecord.tsx`.
- Drop the local `Transaction` and `Posting` tables, or keep them read-only for import only.
- Run a one-off `manage.py export_ledger_to_glashaus`. The imported rows get the `imported` signature method.
- New: "Split costs" on a bubble event or meal. The organizer enters the total and the participants, and bubble calls `POST /splits`.

**meldesystem**:
- In the measure dialog ("Hausmeister machen das"), when a task is ticked done, add optional "Aufwand (h)" and "an Hausbank abrechnen" fields. These go through a `KASSE` adapter, mirroring how `DB` and `KI` are swapped in `prototyp/daten.js` and `ki.js`, and call `POST /house/payouts` with source_ref = ticket number + measure id.
- Work forwarded to the landlord (SAG) creates no payout.
- In the prototype this stays simulated. The real call arrives with the Nextcloud app.

## 9. Phases

Status: phase 1 and most of phase 2 are implemented (see README); the service API that phases
3 and 4 build on is in place. Still open in phase 2: passkeys in the browser.

1. **Core**: models, canonical hashing, chain, server-key signing, OIDC login, send, exchange, dashboard, community feed, export, and the verifier.
2. **House and trust**: House Bank, levy job, disputes, overdraft limits, passkeys and "passkey only", Matrix checkpoints.
3. **bubble**: glashaus client, ledger migration, booking payments, event cost split.
4. **meldesystem**: KASSE adapter and cleaning payouts. Real calls start once the Nextcloud app exists.
5. **Ops**: backups (SQLite `.backup` to the volume, plus a Nextcloud upload), a tested PostgreSQL path, monitoring.

## 10. Things to consider

- **Legal and tax.** A € convertible community currency can touch e-money and payment-services rules. Keep it closed-loop:
  - THC is exchanged only member to member.
  - Neither the Verein nor glashaus ever holds € or redeems THC.
  - Ask the Verein's tax adviser about THC paid for cleaning (income?) and about the levy, which is effectively a member contribution.
- **Privacy.** Full transparency needs every member's explicit consent, for example a house-rule decision and a consent screen at first login. Reasons are free text, so warn users not to put sensitive details there. Export and Matrix checkpoints contain hashes only.
- **Key loss.** Server keys can be rotated by an admin, and old signatures stay valid because public keys are kept. Passkey-only users should register at least two passkeys.
- **Leaving members.** The account is frozen. A remaining balance is settled off-platform and then posted as a final transfer or levy adjustment. Nothing is ever deleted.
- **Clock and ordering.** The order comes from `seq`, not from timestamps.

## 11. Open points

Decided:

- The levy is always split **per member**: every active (not frozen) human account pays the same share, rounded up to the cent. It is booked even below a member's overdraft limit.
- The cleaning rate is defined **outside Glashaus** (in the Hausmeister system); Glashaus books the amount it is given, through the service API (`house_payout` scope) or the Kassa-Team page.
- The repo is `treibhausdonaufeld/glashaus`.

Still open:

- The Kassa-Team's Authentik group name (configure `GLASHAUS_ADMIN_GROUP`).
- The default overdraft limit (now −100 THC) and the House Bank's limit (now −500 THC), the levy threshold and target (set on the Kassa-Team page).
- Whether members who never logged in (provisioned by bubble or meldesystem) pay the levy. Today: yes, every active human account does; freeze an account to exclude it.
- Splits are not stopped by the payer-side overdraft limit of participants (the money was already spent; participants can dispute). Confirm this is wanted.

## Verification

- **Unit tests (pytest):**
  - Postings sum to zero.
  - Overdraft rejection.
  - Idempotency.
  - Reversal flow (ported from bubble's `ledger/tests/test_services.py` and `test_api.py`).
  - Canonical hashing is stable.
  - Each signature method verifies, and fails after a single byte is flipped.
  - Account types: a new system type (e.g. `foodcoop`) and an external account can be added at runtime with no migration, and can receive postings. A `human` account without `user_uid` is rejected, and `(provisioned_by, user_uid)` stays unique. First OIDC login from a mocked Authentik provisions a member with `provisioned_by="authentik"`.
- **Tamper test:** an `UPDATE` on `txn` is aborted by the trigger. After editing the raw SQLite file, `glashaus-verify` reports the first broken `seq`.
- **API tests:** service-signature auth, scope enforcement, replayed timestamp rejected.
- **E2E:** `docker run` the single image. Log in through a mock OIDC provider. Send, split and dispute, then take a Playwright screenshot of the dashboard and check that the badges and charts show.
- **Integration:** on a bubble dev stack, complete a booking, record a payment, then check that it appears in glashaus with the 🤖 service badge and that both balances agree.
