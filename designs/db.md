# DB Module

> Shared SQLAlchemy models, engine singleton, and FastAPI dependencies

## Intent

Provide the shared database layer that all flyfun apps connect to. Contains only cross-app tables (`users`, `api_tokens`). App-specific tables (flights, briefings, usage, etc.) live in each app and reference `users.id` via foreign key.

## Architecture

```
db/
├── models.py    # UserRow, ApiTokenRow, MagicLinkTokenRow, CostLedgerRow, DonationRow, …, Base
├── engine.py    # Singleton engine, init_shared_db, ensure_dev_user
└── deps.py      # get_db(), current_user_id() FastAPI dependencies
```

### Shared Tables

**`users`** — one row per person across all flyfun apps:

| Column | Type | Notes |
|--------|------|-------|
| `id` | String(64) PK | UUID |
| `provider` | String(32) | `google`, `local`, `api` |
| `provider_sub` | String(256) | OAuth subject ID |
| `email` | String(256) | From OAuth profile |
| `display_name` | String(256) | |
| `approved` | Boolean | Default True; admin can revoke |
| `created_at` | DateTime(tz) | |
| `last_login_at` | DateTime(tz) | Nullable |

**`api_tokens`** — programmatic access tokens (CLI, automation):

| Column | Type | Notes |
|--------|------|-------|
| `id` | Integer PK | Auto-increment |
| `user_id` | String(64) | References users.id (no FK constraint in model) |
| `token_hash` | String(64) | SHA256 of `ff_...` token, unique+indexed |
| `name` | String(256) | User-assigned label |
| `expires_at` | DateTime(tz) | Nullable (no expiry if null) |
| `last_used_at` | DateTime(tz) | Stamped at most once per 10 min per token, on its own connection (0.6.14) — see auth.md "Usage stamps" |
| `revoked` | Boolean | Soft revocation |

**`cost_ledger`** — cross-app cost tracking (all apps write here via `record_cost()`):

| Column | Type | Notes |
|--------|------|-------|
| `id` | Integer PK | Auto-increment |
| `user_id` | String(64) | Indexed, no FK (survives user deletion) |
| `service` | String(64) | `"flyfun-weather"`, `"flyfun-maps"`, `"flyfun-forms"` |
| `action` | String(64) | `"briefing"`, `"chat"`, `"generate"`, `"topup"` |
| `cost` | Float | Always positive USD. Topups have cost=0.0 |
| `metadata_json` | Text | Nullable — lightweight context |
| `created_at` | DateTime(tz) | Auto-set |
| `category` | String(32) | Nullable — `"briefing"`, `"topup"` |
| `description` | String(256) | Nullable — human-readable |
| `detail_json` | Text | Nullable — rich structured data (e.g. CostBreakdown) |
| `reference_id` | String(256) | Nullable — app-level FK as string. `record_cost()` clips a longer value to prefix + `-` + 8 hex of its SHA-1 (`clip_reference_id`), so a charge never fails on the length of what it points at (0.6.14; was 128, and a 183-char flight id failed every live-highlight charge) |

Helper utilities in `flyfun_common.costs`: `record_cost()`, `get_total_cost()`, `get_cost_since()`, `get_cost_breakdown()`.

**`donation_ledger`** — cross-app voluntary donations (money *in*), kept separate from `cost_ledger` because the shapes differ: donations carry a charged currency, a Stripe reference, and a refundable status, whereas the cost ledger's invariant is "always positive USD = cost". USD is canonical — `amount`/`currency` are what Stripe charged, `amount_usd` is converted once at webhook time so historical totals don't drift with FX.

| Column | Type | Notes |
|--------|------|-------|
| `id` | Integer PK | Auto-increment |
| `user_id` | String(64) | Nullable, indexed, no FK (anonymous donors; survives user deletion) |
| `service` | String(64) | App the donation came through (`"flyfun-weather"`) |
| `amount` | Float | Charged amount in `currency`, positive |
| `currency` | String(3) | ISO 4217 as charged (`"EUR"`, `"GBP"`, `"USD"`) |
| `amount_usd` | Float | Converted to USD at donation time (for aggregation) |
| `fx_rate` | Float | Rate used (units per USD), recorded for auditability |
| `net_usd` | Float | Nullable — `amount_usd` net of the Stripe fee, when known |
| `recurring` | Boolean | One-time vs subscription |
| `status` | String(32) | `"succeeded"`, `"refunded"` |
| `provider` | String(32) | `"stripe"` |
| `provider_ref` | String(191) | Stripe PaymentIntent / Session id — **unique** for webhook idempotency |
| `created_at` | DateTime(tz) | Indexed for yearly rollups |

Helper utilities in `flyfun_common.payments` (`donations`, `stripe_client`) and `flyfun_common.fx` — see the **payments** and **fx** module docs. App-facing endpoints, impact framing, and UI live in each consuming app (e.g. flyfun-weather), not here.

**`magic_link_tokens`** — short-lived sign-in tokens for the magic-link auth path. Consumer apps add the migration; flyfun-common ships only the model.

| Column | Type | Notes |
|--------|------|-------|
| `id` | String(64) PK | UUID |
| `email` | String(256) indexed | Lowercased on insert |
| `token_hash` | String(64) unique+indexed | SHA-256 of raw token |
| `otp_code_hash` | String(64) nullable | SHA-256 of 6-digit OTP (iOS path) |
| `created_at` | DateTime(tz) indexed | For sliding-window rate limits |
| `expires_at` | DateTime(tz) | created_at + 15 min |
| `used_at` | DateTime(tz) nullable | Single-use marker |
| `requested_ip` | String(64) nullable indexed | For per-IP rate limits |

**`magic_link_consume_attempts`** — per-IP attempt log used by the consume-side rate limit. Pruned by `purge_expired_magic_link_tokens`.

| Column | Type | Notes |
|--------|------|-------|
| `id` | Integer PK | Auto-increment |
| `ip` | String(64) indexed | |
| `attempted_at` | DateTime(tz) indexed | |

**`app_user_handles`** — a user as known to an app that signs in with app tickets ([app-ticket.md](./app-ticket.md), "Handles"). Created by the weather app's Alembic. Rows outlive their user: that is how the app learns of a deletion, so never purge them as orphans.

| Column | Type | Notes |
|--------|------|-------|
| `id` | Integer PK | Auto-increment |
| `handle` | String(64) unique | Random hex |
| `app` | String(32) | As in `APP_TICKET_AUDIENCES` |
| `user_id` | String(64) indexed | No FK, no unique key: a merge moves it |
| `created_at` | DateTime(tz) | |

**`signup_events`** — one row per new-account attempt (created or refused), counted by `auth.signup_guard`'s per-IP / per-domain limits and grouped for the admin digest. Created by the weather app's Alembic. Kept 90 days (`purge_old_signup_events`).

| Column | Type | Notes |
|--------|------|-------|
| `id` | Integer PK | Auto-increment |
| `created_at` | DateTime(tz) indexed | Sliding windows |
| `ip` | String(64) nullable indexed | Trusted client IP |
| `email` | String(256) | Lowercased; blanked when the account is deleted |
| `email_domain` | String(191) indexed | |
| `provider` | String(32) | email / google / apple |
| `outcome` | String(16) | created / refused |
| `reason` | String(32) nullable | ip_limit / domain_day / domain_week / disposable |
| `user_id` | String(64) nullable | No FK: outlives the user |

Consumer apps **must add an `ix_users_email` index** on `users.email` in their migration. The magic-link consume path reads users by lowercased email; without an index this is a full scan.

### No ORM Relationships on Shared Models

UserRow and ApiTokenRow deliberately have **no SQLAlchemy `relationship()` definitions**. This avoids coupling them to app-specific models. Each app adds its own relationships on its own models:

```python
# In flyfun-weather's models.py
class FlightRow(weather_Base):
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    user: Mapped[UserRow] = relationship()  # works because same DB
```

### Engine Singleton

- Dev: `sqlite:///{DATA_DIR}/flyfun.db` (WAL mode, foreign keys ON)
- Prod: `DATABASE_URL` env var (MySQL/PostgreSQL, pool_pre_ping not yet added)
- `SessionLocal` is configured when `get_engine()` is first called
- `reset_engine()` for testing

### App-Specific Tables

Each app has its own `Base` subclass for its tables. At startup:

```python
from flyfun_common.db import init_shared_db, get_engine
from myapp.db.models import AppBase

init_shared_db()                          # creates users, api_tokens
AppBase.metadata.create_all(get_engine()) # creates app-specific tables
```

Both sets of tables live in the same database.

## Usage Examples

```python
# App startup (e.g., in FastAPI lifespan)
from flyfun_common.db import init_shared_db, ensure_dev_user, SessionLocal

init_shared_db()
session = SessionLocal()
ensure_dev_user(session)
session.close()
```

```python
# FastAPI endpoint with auth
from flyfun_common.db import get_db, current_user_id

@app.post("/my-action")
def my_action(
    user_id: str = Depends(current_user_id),
    db: Session = Depends(get_db, scope="function"),
):
    # user_id is validated: exists in DB + approved
    db.add(MyAppModel(user_id=user_id, ...))
    # session auto-commits via get_db() generator, before the response is sent
```

```python
# In each app's test suite: no route may resolve get_db at request scope
from flyfun_common.db import find_request_scoped_db
assert find_request_scoped_db(app) == []
```

```python
# Record a cost in the shared ledger
from flyfun_common.costs import record_cost

record_cost(db, user_id, service="my-app", action="generate", cost=0.05,
            metadata={"model": "gpt-4"})
```

## Account Deletion & Orphaned Data Cleanup

When a user deletes their account via `DELETE /auth/account`, the endpoint
deletes shared-table rows (`user_preferences`, `api_tokens`, the OAuth grants,
`magic_link_tokens` for the user's email, `users`) but retains `cost_ledger` rows for audit and reporting purposes and calls the app's `on_delete_user` callback to clean up app-specific
data.  However, if the deletion is triggered from one service and another
service also holds app-specific data for that user, the second service's data
becomes orphaned.

A deletion made on weather therefore leaves forms' rows behind, and one made on
forms leaves weather's (files on disk included). The shared `users` table is the
source of truth: a `user_id` that is not in it belongs to a deleted account.

### Purging orphaned data (`purge_orphans`, 0.6.18)

Each app sweeps its own user-keyed tables, **at startup and from its periodic
retention loop** (daily is enough):

```python
from flyfun_common.db import SessionLocal, purge_orphans

def purge_deleted_users_data() -> None:
    db = SessionLocal()
    try:
        # Files first, per user, then the rows that point at them.
        purge_orphans(db, PackRow, on_orphan=lambda uid: shutil.rmtree(user_dir(uid), ignore_errors=True))
        for model in (UsageRow, FlightRow):          # every user-keyed table
            purge_orphans(db, model)                 # user_id_col="user_id" by default
        purge_orphans(db, live_delivery_table, "owner_id")   # Core Table works too
        db.commit()
    finally:
        db.close()
```

- Returns the purged user ids and logs the row count. The caller commits.
- `on_orphan(user_id)` runs before that user's rows are deleted, for what the
  database doesn't hold (files, caches). It must be idempotent: if it raises,
  the id is logged and its rows are kept so the next run retries; a rollback
  after it ran makes it run again.
- Rows with a NULL or empty user id are not orphans (anonymous rows).
- Refuses (warning, nothing deleted) when the `users` table is empty, so an app
  pointed at the wrong or a fresh database doesn't wipe its own tables.
- The table must be in the same database as `users` (a join decides). Tables with
  `ON DELETE CASCADE` to `users.id` don't need it on MySQL; sweep them anyway if
  the FK isn't verified on prod.
- Keep `on_delete_user` for the app's own deletions: it removes data at once,
  in the deletion's transaction. The sweep covers deletions made from other apps.

`find_orphaned_user_ids(db, Model, user_id_col="user_id")` is the read-only part
(which ids would go), for reports or a dry run.

### Guidelines

- **Each app owns its cleanup**: flyfun-common provides `purge_orphans`; each app
  lists its user-keyed tables and file locations.
- **Run at startup and periodically**: orphaned rows are unreachable (no user can
  authenticate as a deleted id), so the delay only matters for the privacy
  promise that deletion removes the data; a daily sweep keeps it.
- **List every new user-keyed table** in the sweep when it is added.
- **Not the shared tables**: `cost_ledger` and `signup_events` rows are kept on purpose after deletion (audit, signup limits); the library already cleans the other shared tables.

## Key Choices

- **No FK constraint on `api_tokens.user_id`, `cost_ledger.user_id`, or `donation_ledger.user_id`**: All plain `String(64)` with an index, no `ForeignKey`. For `api_tokens` this avoids table creation order issues between shared and app-specific `Base` classes. For `cost_ledger`/`donation_ledger` it ensures rows survive user deletion (audit/reporting data); `donation_ledger.user_id` is additionally nullable for anonymous donors.
- **Donations are a separate ledger, not `spending_limit`**: an earlier `spending_limit` column on `UserRow` (a dormant per-user spend balance) was **retired** — nothing read it to gate anything, and donations are a different shape entirely. Voluntary donations now live in `donation_ledger` (money in, with currency/refund/Stripe-ref). The column DROP migration is each consuming app's responsibility (flyfun-common ships no migrations).
- **`cost_ledger` extended columns** (`category`, `description`, `detail_json`, `reference_id`): All nullable so simple apps (maps, forms) can call `record_cost()` with just the positional args, while weather stores rich CostBreakdown data in `detail_json`.
- **Single `flyfun.db` in dev**: All apps share one SQLite file locally. Simulates the shared MySQL in production.
- **`get_db()` auto-commits**: The generator commits on success, rolls back on exception. Endpoints don't need explicit `db.commit()`.
- **`get_db` is always `Depends(get_db, scope="function")`** (since 0.6.12, needs FastAPI ≥ 0.121): the default "request" scope runs the commit *after the response is sent*, so an immediate follow-up request could read the pre-write state (flyfun-weather #784: MCP `create_flight` → refresh 404'd 14 ms later), and a failed commit returned 200. "function" scope commits after the endpoint and its response serialization, before the first byte goes out; a failed commit is a 500. Every library dependency (`current_user_id`, `optional_user_id`, the auth/OAuth/Autorouter/admin-hub routers) uses it.

## Gotchas

- `get_engine()` is a **singleton** — once created, changing env vars has no effect. Use `reset_engine()` in tests.
- `init_shared_db()` calls `Base.metadata.create_all()` which only creates tables from `flyfun_common.db.models`. App tables need their own `create_all()` call.
- In dev mode, `current_user_id()` always returns `"dev-user-001"` without touching the DB.
- **A handler that takes `get_db` is a plain `def`** (since 0.6.19). FastAPI runs it in a thread. In an `async def` the queries run on the event loop: while one waits for a row lock nothing else moves, the holder's commit included, so the server stops until the lock wait times out. A handler that must `await` (OAuth callbacks, webhooks) does its database part in `run_in_threadpool`. `find_event_loop_db(app)` lists the routes that take `get_db` in an `async def`; assert the list in each app's test suite.
- **"Check, then insert" needs `serialized(db)`** (`db/serial.py`) or a row lock: handlers run in parallel threads. `serialized` commits, takes a process-wide lock, runs the block on a fresh snapshot and commits it. Used for new accounts (`users` has no unique constraint on the identity), sign-in link requests and OAuth client registration. Don't nest it. Single-use tokens and attempt counters use an atomic `UPDATE ... WHERE` and its row count instead.
- **`MYSQL_LOCK_WAIT_TIMEOUT`** (seconds, optional) sets `innodb_lock_wait_timeout` on the engine's connections; unset keeps the server's (50 s by default). It also applies to an app's background jobs on that engine.
- **Never mix a bare `Depends(get_db)` into an app.** FastAPI caches a dependency per (callable, scope), so a request-scoped `get_db` next to the library's function-scoped one gives the request **two sessions**. Up to 0.6.13 the library's session also held `api_tokens.last_used_at`'s write lock until the function scope exited, which made the second session deadlock on SQLite; 0.6.14 moved that stamp onto its own connection, but two sessions still mean two pool checkouts and two transactions per request. **Migrate every `Depends(get_db)` in the same change that takes 0.6.12.** `find_request_scoped_db(app)` lists offending routes (nested dependencies included); assert it is empty. A request-scoped *yield* dependency that depends on the function-scoped `get_db` fails at import (`DependencyScopeError`) — give it `scope="function"` too.
- Session work after the endpoint returns (a `StreamingResponse` body, `BackgroundTasks`) runs after the session is closed: open a `SessionLocal()` there instead.
- `SessionLocal` must be configured (via `get_engine()` or `init_shared_db()`) before `get_db()` is called.

## Environment Variables

| Variable | Required | Default | Purpose |
|----------|----------|---------|---------|
| `ENVIRONMENT` | Yes (0.6.20) | none | Switches SQLite/MySQL |
| `DATABASE_URL` | Prod | — | MySQL/PostgreSQL connection string |
| `DATA_DIR` | No | `data` | SQLite file location (dev) |

## References

- Models: `src/flyfun_common/db/models.py`
- Engine: `src/flyfun_common/db/engine.py`
- Dependencies: `src/flyfun_common/db/deps.py`
- See [Auth design](./auth.md) for authentication flow
