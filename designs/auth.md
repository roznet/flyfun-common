# Auth Module

> Google/Apple OAuth, magic-link email, JWT sessions, and cross-subdomain SSO for all flyfun services

## Intent

Provide a single authentication layer shared by all flyfun FastAPI apps. A user who logs in on `weather.flyfun.aero` is automatically authenticated on `forms.flyfun.aero` (and any future service) without logging in again.

This module should NOT contain app-specific logic (welcome emails, credit provisioning). Apps hook into user creation via the `on_new_user` callback.

## Architecture

```
auth/
├── config.py      # COOKIE_NAME, JWT_SECRET, OAuth setup, dev mode
├── jwt_utils.py   # create_token / decode_session_token (HS256, configurable expiry)
├── keys.py        # derive_secret / session_middleware_secret (HKDF per-purpose keys)
├── middleware.py  # SlidingSessionMiddleware — rolling cookie refresh
├── router.py      # create_auth_router() → FastAPI APIRouter
├── magic_link.py  # email magic-link + OTP sub-router & helpers
├── users.py       # email-keyed user lookup shared by magic-link and OAuth linking
├── rate_limit.py  # DB-backed sliding-window limits for magic-link
├── client_ip.py   # trusted client IP (X-Real-IP, else rightmost XFF)
├── signup_guard.py # new-account limits per IP / email domain + admin digest grouping
├── app_ticket.py  # /auth/app-ticket + /redeem: sign-in for apps without JWT_SECRET
└── domain_lists/   # standard_email_domains.txt, disposable_email_domains.txt
```

### SSO Mechanism

Three things make cross-subdomain SSO work:

1. **Unified cookie name**: `flyfun_auth` (all apps read the same cookie)
2. **Shared JWT secret**: All apps use the same `JWT_SECRET` env var
3. **Cookie domain**: `.flyfun.aero` in production (browser sends cookie to all subdomains)

In dev mode, cookie domain is `None` (localhost only), and auth is bypassed entirely (returns `dev-user-001`).

### Auth Priority (in `deps.py`)

1. Dev mode → `DEV_USER_ID` (no validation)
2. `flyfun_auth` cookie → decode JWT, extract `sub` claim
3. `Authorization: Bearer <token>` → if no `ff_` prefix, decode as JWT; if `ff_` prefix, hash-lookup in `api_tokens` table
4. None of the above → 401

After extracting user ID, production mode also checks `users.approved` → 403 if suspended, and the session epoch (`users.tokens_valid_after`): a JWT whose `iat`, or an `ff_` token whose `created_at`, predates it is 401 (0.6.18 extended this to `ff_` tokens).

### Per-purpose keys (`derive_secret`, 0.6.18)

`JWT_SECRET` signs the session JWTs. Every other key an app needs comes from `derive_secret(purpose)` (`flyfun_common.auth`): HKDF-SHA256 (RFC 5869, stdlib) of `JWT_SECRET` with a fixed salt and the purpose string as `info`, returned as 64 hex chars. Deterministic across processes and apps, nothing new to configure, rotated with `JWT_SECRET`. A leaked derived key exposes neither `JWT_SECRET` nor the other purposes.

- Starlette's session cookie: `app.add_middleware(SessionMiddleware, secret_key=session_middleware_secret())` (purpose `"starlette-session"`), never the raw `JWT_SECRET`. Switching invalidates existing Starlette session cookies, so an OAuth sign-in in flight during the deploy fails once.
- App HMACs (approval links, file integrity): `derive_secret("<app>-<what>")`, one purpose per use. Changing a purpose string changes the key and invalidates what it signed.

Session decoding is typed as well: `decode_session_token` (used by `current_user_id`, `optional_user_id` and `SlidingSessionMiddleware`) refuses a JWT that carries a `purpose` claim (exchange codes, Autorouter link tickets and codes) or has no `sub`, with `InvalidTokenError` (401) instead of the old accidental `KeyError`. Session JWTs never carried `purpose`, so existing tokens keep working. `decode_token` is unchanged for apps that call it.

### First-party sessions (`require_first_party_session`, 0.6.18)

`current_user_id` accepts any credential, including `ff_` tokens that a user or an OAuth connector holds. `require_first_party_session` (and `optional_first_party_user_id`) accept only a signed-in session: the cookie, a Bearer session JWT (the native apps), or dev mode. Every `ff_` token is 403, whatever its scope. The library uses it on `DELETE /auth/account`, `POST /auth/logout-all`, the OAuth consent screen and its approval, and Autorouter link/unlink. Apps put it on admin routes, API-token minting, account export and anything that changes linked credentials. It has the same shape as `current_user_id`, so it can be called directly with an explicit `db` (the `require_admin` pattern).

### Revocation (`flyfun_common.tokens`, 0.6.18)

- `revoke_api_token(db, row)` — revoke one token and the refresh tokens issued with it. Use it wherever a user or admin revokes a single token; the refresh grant also refuses a refresh token whose access token is revoked, so an OAuth app stays disconnected either way.
- `revoke_oauth_grant(db, user_id, client_id)` — disconnect one OAuth client.
- `bump_session_epoch(user)` (`flyfun_common.db`) — the one way to set `users.tokens_valid_after`: the start of the next whole second. Credentials have second resolution (integer JWT `iat`; MySQL `DATETIME` without fsp rounds fractions), so an epoch of "now" could land at or before a token minted earlier in the same second and miss it. The checks compare whole seconds and round a stored epoch up, so a credential from the epoch's second always counts as before it (older fractional epochs included). Cost: a sign-in completed in the same second as the bump is refused once. Use it for logout-all, admin "revoke sessions" and suspension instead of assigning the column.
- `revoke_user_credentials(db, user_id)` — every refresh token, access token, pending authorization code and (by default) `ff_` token. `/auth/logout-all` calls it after bumping the epoch.
- `issue_api_token(db, user_id, name, ...)` — user API tokens with an expiry (`DEFAULT_API_TOKEN_TTL`, 365 days), a cap on live tokens (409) and on creations per 24 h (429), counted under a lock on the user row. OAuth access tokens do not count towards the cap.

### OAuth Flow

```
GET /auth/login/google → Google consent → GET /auth/callback/google
  ↓
  Lookup user by (provider, provider_sub)
  ↓ not found → provider-authoritative verified email matches a user from another provider? sign in as them
  ↓ still not found → create UserRow (auto-approved), call on_new_user
  ↓ found → update last_login_at, email, name
  ↓
  Issue JWT → set cookie (domain=.flyfun.aero) → redirect to /
```

Native variant (iOS and Android): `?platform=ios&scheme=<allowlisted>&state=<nonce>` on login, optionally with `code_challenge=<S256>&code_challenge_method=S256` (PKCE). The callback redirects to `<scheme>://auth/callback?code=...&state=...` instead of setting a cookie, and the app POSTs `code`, `state` (and `code_verifier`) to `/auth/exchange` for the session JWT. The code works once, and only on the process that minted it (`auth/single_use.py`). A native login without scheme and state is refused; see [oauth-deeplink-hardening.md](oauth-deeplink-hardening.md).

### Magic-link (email) flow

A third login provider alongside Google/Apple. Mints the same `flyfun_auth` JWT — only the identification path differs. Mounted by `create_auth_router()` only when a `send_magic_link_email` callback is wired:

```python
def send_magic_link_email(email, link, code, requesting_ip):
    # app-specific email infra (Resend / SMTP / SES …)
    ...

app.include_router(create_auth_router(
    send_magic_link_email=send_magic_link_email,
))
```

Endpoints (all prefixed `/auth`):

| Endpoint | Purpose |
|----------|---------|
| `POST /magic-link/request` | Body `{email, platform?, next?}`. Mints a 256-bit token + 6-digit OTP, stores SHA-256 hashes only, calls `send_magic_link_email`. **Always returns 200** (no account enumeration). 503 if no callback. 400 for Apple Private Relay addresses. 429 on rate-limit. |
| `GET  /verify?token=...&next=...` | Pass-through page. **Does NOT consume the token.** 302s to `/auth-verify.html?token=...&next=...`. Each consumer app owns that page. Defends against corporate email scanners (Outlook ATP, Proofpoint, Mimecast) that pre-click links. |
| `POST /magic-link/consume` | Web flow. Body `{token, next?}`. Validates, marks `used_at`, mints JWT, sets `flyfun_auth` cookie, redirects to `next` or `/`. Unapproved users → 302 `/login.html?status=pending`. |
| `POST /magic-link/consume-code` | iOS flow. Body `{email, code}`. Same validation logic, returns `{token, user_id}` JSON (no cookie). Mirrors `/auth/apple/token`. |

Account-linking rule: `_find_or_create_user_by_email` looks up by lowercased email. Existing rows keep their original `provider` (a Google user verifying via magic-link stays `provider="google"`). New rows are created with `provider="email"`, `provider_sub=<email>`, `approved=True`.

The OAuth side links too, more strictly: `_find_or_create_user` falls back to `auth.users.users_with_email` (the lookup magic-link uses) when `(provider, provider_sub)` has no row, so a magic-link user who later taps "Sign in with Google" lands on the same account instead of a new empty one.

- **Only on a provider-authoritative email** (`_linkable_email`). A provider's `email_verified` means "verified once", not "controls the mailbox now". A consumer Google/Apple ID on an address since reassigned (left the company, lapsed domain) would otherwise land on the new owner's magic-link account. So linking requires an explicit `email_verified` true *and* a mailbox the provider hosts: Google for `gmail.com`/`googlemail.com` or a Workspace account whose `hd` claim equals the domain; Apple for `icloud.com`/`me.com`/`mac.com`. ASCII only (no Unicode case-folding onto an ASCII row). Other domains still sign in, just as a separate account (e.g. an Apple ID on a yahoo/gmx/company address does not join that address's magic-link or Google account; merge by hand). This is deliberately stricter than `_email_if_verified`, which decides only what email is *stored*, and treats a missing claim as verified.
- **Never onto a row of the same provider** with a different sub (recreated account, recycled Workspace address). The guard is partial: the same "maybe another person" applies across providers, which is what the authoritative-domain rule covers.
- **Deterministic among duplicates:** exact-case first, then by `id`, the order magic-link has always picked in (on MySQL a `LOWER(email)` lookup is a full scan in primary-key order). Both sign-in paths use it, so they land on the same row. Not "oldest first": that would move magic-link users who have duplicate accounts onto a different account.
- **No identities table.** The matched row keeps its own `provider`/`provider_sub`; the new provider is re-found by email on every sign-in. If either side's email later changes (Google/Apple rewrite `users.email` on a returning sign-in), the other provider's next sign-in creates a new empty account. Merge by hand.
- **Approval carries over:** a suspended row 403s a newly linked provider too; `on_new_user` does not fire for a linked sign-in.
- Apple "Hide My Email" relay addresses never link. Those sign-ins create a separate account; merge by hand.

**Rate limits** (DB-backed sliding windows, skipped when `is_dev_mode()`):

- per email: 3 / hour on `/magic-link/request`
- per IP:   10 / hour on `/magic-link/request`
- per IP:    5 / minute on `/magic-link/consume*`

Counters run as `count(*)` over `magic_link_tokens.created_at` (for /request) and `magic_link_consume_attempts.attempted_at` (for /consume). No separate counter table. A consume attempt is committed before the token or code is checked (`_charge_consume_attempt`): `get_db` rolls back when the handler raises, so a failed attempt that was only flushed used to vanish with its 400 and the per-IP limit never saw failures (fixed for `/consume` in 0.6.18; `/consume-code` already committed).

**Signup limits** (`signup_guard.py`, new accounts only, skipped when `is_dev_mode()`). Added after a scanner opened 7 accounts in 3 h from one IP on one catch-all domain: magic-link verification proves nothing on a catch-all mailbox, and nothing capped *new accounts*.

- Called only on the branch that creates a user (`_find_or_create_user_by_email`, `_find_or_create_user`). Signing in to, or linking to, an existing account never touches it.
- Per IP: 2 email signups / 24 h; 5 Google/Apple signups / 24 h (counted separately; OAuth identities are costly to fake).
- Per email domain, email signups only, for a domain not in `domain_lists/standard_email_domains.txt` and not allowlisted: 2 / 24 h and 5 / 7 days across all IPs. Allowlist (clubs, companies): `FLYFUN_SIGNUP_ALLOWED_DOMAINS` (comma list) and/or `FLYFUN_SIGNUP_ALLOWED_DOMAINS_FILE` (one per line), read per call, subdomains included.
- Disposable domains (`domain_lists/disposable_email_domains.txt`, vendored snapshot of the disposable-email-domains project, parent-domain match): 400. Refresh with `python/scripts/refresh_disposable_domains.py` before a release.
- Over a limit: 429. The refusal is logged in `signup_events` and **committed before raising** (`get_db` rolls back on exceptions), then `on_signup_refused(refusal, db)` (a `create_auth_router` argument) fires at most once per IP / domain per 24 h, for the app's admin alert.
- Every refusal carries an `X-Signup-Refused: <reason>` response header (`SIGNUP_REFUSED_HEADER`), so clients show the `detail` text only for signup refusals and keep their own wording for other 400/429s on the same routes (expired link, wrong code, rate limit).
- On the magic-link path the check runs at consume time (account creation), not at `/request`: a pre-check there would answer differently for new vs existing emails (enumeration) and would block existing users on a newly-disposable domain.
- **Fails open**: the queries run in a savepoint; if `signup_events` is missing (migration not run yet) the signup goes through and an error is logged.
- `delete_account` blanks the email on the user's `signup_events` rows but keeps them, so create-delete-create can't reset the IP/domain counts.
- `signup_activity(db, since, until)` groups a window's events by IP (2+ attempts) and non-standard domain and flags new users that look scripted (a 10-digit Unix timestamp, or `probe`/`idor`/`race`/`test` not inside a longer word) for the app's admin digest. `purge_old_signup_events(db)` keeps 90 days; apps call it from their retention loop.

**Token cleanup**: `purge_expired_magic_link_tokens(db, older_than_hours=24)` deletes expired tokens and old consume-attempt rows. flyfun-common does NOT schedule — consumer apps call this from their own retention loop.

**Consumer-app responsibilities** (not in flyfun-common):

1. **Alembic migration** for `magic_link_tokens` + `magic_link_consume_attempts` (+ `signup_events`) tables, plus a `ix_users_email` index on `users.email` (every consume reads it).
2. **Email template** + `send_magic_link_email` callback wired into `create_auth_router`.
3. **`/login.html`** showing an email-input form that POSTs to `/auth/magic-link/request`.
4. **`/auth-verify.html`** confirmation page that POSTs to `/auth/magic-link/consume`.
5. **Retention loop** call to `purge_expired_magic_link_tokens`.

### Links built from `PUBLIC_BASE_URL` (0.6.18)

Links that leave the request are built from `PUBLIC_BASE_URL` (`public_url_for`), never from the `Host` header: the provider `redirect_uri` at `/auth/login`, Autorouter's callback and link-ticket URL. Without it they fall back to the request URL (https outside dev). Mailed links (`email_url_for`, the magic link) require it in production: `/auth/magic-link/request` answers 503 and sends nothing when it is unset. Apps should also run Starlette's `TrustedHostMiddleware` with their public host(s), so a request for an unknown host is refused before any handler runs.

### Origin check (`OriginCheckMiddleware`, 0.6.18)

The cookie is on `.flyfun.aero` with `SameSite=Lax`, so sibling subdomains are same-site and the browser attaches it to their requests. `OriginCheckMiddleware` refuses (403) a POST/PUT/PATCH/DELETE that carries the cookie when its `Origin` (or `Referer` when there is no `Origin`) is not the app's own host, `PUBLIC_BASE_URL`, `allowed_origins=` or `ALLOWED_ORIGINS`. Requests without the cookie (Bearer clients, webhooks, `/oauth/token`) and requests with neither header pass. `report_only=True` logs instead of refusing, for rollout. Apps opt in with `app.add_middleware(OriginCheckMiddleware)`.

### Native PKCE (0.6.18)

`/auth/login?platform=ios` without `code_challenge` is logged, and refused when `NATIVE_SIGNIN_REQUIRE_PKCE` is set. The Swift `FlyFunAuthService.signIn` sends S256 PKCE from 0.6.18; the Android client already did. Turn the flag on once no supported app build signs in without it (watch for the "Native sign-in without PKCE" log line).

### Native Apple nonce (0.6.18)

`POST /auth/apple/token` takes an optional raw `nonce` (16 to 256 characters). When sent, the identity token's `nonce` claim must equal `sha256(nonce).hexdigest()` (the app set that hash on `ASAuthorizationAppleIDRequest.nonce`), else 401; a token with no `nonce` claim passes only if Apple marks the platform `nonce_supported: false`. A leaked identity token (valid about 10 minutes) can then not be replayed without the raw nonce, which only the app had. Without a nonce the sign-in is accepted and logged, until `APPLE_SIGNIN_REQUIRE_NONCE` is set (then 400). Swift: `AppleSignInNonce` and `exchangeAppleCredential(_:nonce:)`, see [ios-auth.md](ios-auth.md). The web Apple flow (`/auth/login/apple`) is unchanged: authlib handles its own state.

### Post-login redirect (`?next=`)

`GET /auth/login/{provider}` accepts an optional `next=/path` query parameter. When a user follows a shared deep link (e.g. `/flight.html?id=abc`) and isn't logged in, the frontend can redirect to `/auth/login/google?next=/flight.html?id=abc` and the callback will land the user on that path after issuing the cookie.

- Validated in the login endpoint by `_is_safe_relative_path` — must start with `/`, must not start with `//` or `/\`, must have no scheme or netloc. Hostile values are silently dropped; login proceeds with fallback to `/`.
- Stashed under session key `post_login_redirect`. This is distinct from `oauth_next`, which is reserved for the MCP OAuth authorize flow (`/oauth/*`) — the callback checks `oauth_next` first, then `post_login_redirect`, then falls back to `/`.
- Ignored for `platform=ios` (iOS callback owns navigation via its custom URL scheme).

### Replacing `JWT_SECRET` (`JWT_SECRET_ACCEPTED`, 0.6.20)

Tokens are signed with `JWT_SECRET` and valid when signed with either secret (`get_jwt_secrets()`). `SlidingSessionMiddleware` renews a login signed with the accepted one on its next authenticated request, whatever its age, so people who use an app notice nothing. The apps share their logins, so the steps are done on **all** apps before the next one starts:

1. `JWT_SECRET_ACCEPTED` = the new secret. Nothing is signed with it yet.
2. Swap them: `JWT_SECRET` = new, `JWT_SECRET_ACCEPTED` = old. While some apps have swapped and others not, a login may be renewed back and forth; it stays valid everywhere.
3. After `JWT_EXPIRY_DAYS` (30), remove `JWT_SECRET_ACCEPTED`: every login signed with the old secret has expired by then.

Not for a secret known to be in use by someone else: until step 3 the old one still opens a session, and that session is renewed with the new secret. Then replace it in one step, which signs everyone out.

An app that decodes the cookie itself must use `decode_session_token(token, get_jwt_secrets())`. Keys from `derive_secret` follow `JWT_SECRET` only.

### Apps without `JWT_SECRET` (app tickets, 0.6.21)

Share `JWT_SECRET` (mount `create_auth_router`, read the cookie) only for an app that must read the shared session itself and is trusted like weather: forms and weather. Its compromise is everyone's compromise. Any other app, above all one on its own server (flyfunboarding), uses **app tickets** and holds neither `JWT_SECRET`, nor the shared database password, nor a FlyFun login: its iOS app asks `POST /auth/app-ticket {"app"}` with its FlyFun session for a 60-second, single-use ticket bound to that app; its server redeems it at `POST /auth/app-ticket/redeem` and gets `user_id`, `provider`, (Apple only) `provider_sub` and a `handle`, then runs its own session. With the handles it asks `POST /auth/app-ticket/users` now and then which accounts are signed out everywhere, suspended or deleted. Such an app is never listed in `APPLE_APP_IDS`. Off until `APP_TICKET_AUDIENCES` lists the app, and set it on **one** process only (weather): single use is kept in memory. Contract, choices and limits: [app-ticket.md](./app-ticket.md).

### Rolling sessions (`SlidingSessionMiddleware`)

Sessions slide forward on active use. Mount the middleware on any app that issues `flyfun_auth` cookies:

```python
from flyfun_common.auth import SlidingSessionMiddleware
app.add_middleware(SlidingSessionMiddleware)
```

Behavior:
- Reads the session JWT from the `flyfun_auth` cookie, or else from `Authorization: Bearer <jwt>`. If its remaining lifetime is below `JWT_REFRESH_THRESHOLD_DAYS` (default 15), it mints a successor: `Set-Cookie` for the cookie, `X-Renewed-Token` for Bearer (native apps store it). `ff_` API tokens are never renewed.
- **Only requests that authenticated with that token renew it.** `current_user_id` / `optional_user_id` call `mark_session_authenticated(request, user_id)` once every check has passed (user exists, approved, `iat` not before `tokens_valid_after`). The middleware renews only if the marked user is the token's `sub`, and only on a response below 400. Public routes (`/health`, `/privacy`, ...) never renew. Without this, a token revoked by "log out everywhere" could be reissued with a fresh `iat` on a public route and pass the epoch check again (fixed in 0.6.9). A route with its own auth should call `mark_session_authenticated` if it wants renewal.
- Users who make an authenticated request at least once every ~15 days stay logged in indefinitely; users silent for the full `JWT_EXPIRY_DAYS` window (default 30) must sign in again.
- Expired or malformed tokens are passed through unchanged (the auth dependency will 401).
- If the endpoint already sets `flyfun_auth` or `X-Renewed-Token` (login callback, logout, account delete), the middleware skips to avoid clobbering.
- Refreshing reissues a JWT with the same `sub`/`email`/`name` claims, new `iat`/`exp`, same HS256 secret. No refresh-token plumbing, no server-side denylist.
- Suspension and "log out everywhere" take effect immediately, because the dependencies re-check `approved` and the revocation epoch on every request, and a rejected request is never renewed.

### Last seen (`users.last_seen_at`, 0.6.13)

`current_user_id` stamps `users.last_seen_at` for **first-party sessions only** (JWT cookie or Bearer JWT — `token_iat` set), at most once per `LAST_SEEN_RESOLUTION` (10 min) per user. `ff_` API/OAuth tokens never touch it — they have `api_tokens.last_used_at`, stamped the same way (at most once per 10 min per token, `TOKEN_LAST_USED_RESOLUTION`) on any authenticated request, MCP protocol requests included, so it means "connector session", not "user looked". Apps register background endpoints with `register_passive_paths([(method, regex), ...])` (same shape as `register_scope_paths`, additive; a `GET` rule covers `HEAD`) so a silent-push badge sync or polling timer doesn't count as a visit. `optional_user_id` does not stamp.

How it writes, and why: a conditional `UPDATE users SET last_seen_at=now WHERE id=? AND (last_seen_at IS NULL OR last_seen_at < now-10min)` on a **connection of its own** (see "Usage stamps" below), committed at once, exceptions swallowed (one warning per process). Throttled first in-process (`_LAST_STAMP`), then by the SQL guard across processes. Doing it in the request's own transaction would hold an exclusive lock on the user row until the endpoint commits — serializing a user's parallel requests and deadlocking against a child-row INSERT (FK S-lock then X-lock) — and an analytics write could 500 a real request. The column is mapped `deferred=True`, so loading a `UserRow` never selects it: an app on 0.6.13 keeps authenticating against a DB the weather migration hasn't reached yet (the stamp just fails quietly), which makes publishing order-independent.

### Usage stamps (`_stamp_engine`, 0.6.14)

Both `users.last_seen_at` and `api_tokens.last_used_at` are written by a conditional UPDATE outside the request session. Before 0.6.14 the token stamp was set on the session's row and flushed, holding the row lock until the request committed: parallel requests on one token (an MCP connector's tool calls) queued behind each other (2.8 s of lock wait on one UPDATE in the weather slow log, 2026-12-07). The stamp now commits on its own connection, and a stamp that is committed stays committed even when the request is later rejected (403 on scope or suspension) or fails.

On a server database that connection comes from a dedicated pool per database URL (`pool_size=1`, `max_overflow=1`, `pool_timeout=STAMP_POOL_TIMEOUT_S` = 0.5 s), never from the app's pool. Borrowing from the app pool would make a request that already holds a connection wait for a second one, and when the pool is full (every token's first request after a restart) each such request would stall for the full `pool_timeout` before the stamp failed anyway. A stamp that cannot get a connection in 0.5 s is dropped and logged once. SQLite uses the session's own engine: an in-memory `StaticPool` database exists only there.

Under MySQL REPEATABLE READ a read of `api_tokens` later in the same request still sees the value from before the stamp, because the request's snapshot started at the auth SELECT.

It is a last-seen value: counting users per window is exact for windows ending now (today, last 7d) and undercounts a closed past window (yesterday) by the users also seen since. A request that fails after authentication is still stamped.

## Usage Examples

```python
# Mount the shared auth router in your FastAPI app
from flyfun_common.auth import create_auth_router

def on_new_user(user, request, db):
    send_welcome_email(user.email, user.display_name)

app.include_router(create_auth_router(on_new_user=on_new_user))
# Provides: /auth/login/google, /auth/callback/google, /auth/logout, /auth/me
```

```python
# Protect an endpoint with current_user_id
from flyfun_common.db import current_user_id, get_db

@app.get("/my-data")
def my_data(user_id: str = Depends(current_user_id), db=Depends(get_db)):
    return db.query(MyModel).filter_by(user_id=user_id).all()
```

## Key Choices

- **HS256 JWT** (symmetric): All apps share one secret. Simpler than RS256 for same-infrastructure services. If apps move to separate servers, consider switching to RS256.
- **30-day expiry with sliding refresh**: Default `JWT_EXPIRY_DAYS=30`, refresh when below `JWT_REFRESH_THRESHOLD_DAYS=15`. No refresh-token plumbing — we reissue the same kind of JWT with a fresh `exp`. Previously a flat 7-day expiry.
- **Auto-approve on signup**: New Google OAuth users get `approved=True`. Admin can revoke later.
- **API token prefix `ff_`**: Distinguishes hashed API tokens from JWTs in Bearer header. Previously `wb_` in weather — unified to `ff_` (flyfun).
- **`on_new_user` callback**: Avoids coupling the router to app-specific logic (emails, provisioning).
- **Magic-link provider gated by callback presence**: `/auth/providers` lists `"email"` iff `send_magic_link_email` was wired in `create_auth_router`. Mirrors how Google/Apple gate on env-var presence — one source of truth, no extra env var.
- **`GET /auth/verify` never consumes**: Corporate email scanners pre-click links. Only the explicit POST from `/auth-verify.html` burns the token. The verify endpoint is a thin 302 redirect.

## Gotchas

- `SessionMiddleware` is required on the FastAPI app for OAuth state to survive the Google redirect roundtrip. Each app must add it, with `secret_key=session_middleware_secret()`.
- In production behind Caddy, the callback replaces `http://` with `https://` in the redirect URI. This assumes the app sees the proxied scheme.
- The `COOKIE_DOMAIN` env var overrides the default `.flyfun.aero` if needed.
- `POST /auth/apple/token`: a token whose `kid` matches no Apple key is a 401 (PyJWT raises `PyJWKClientError`, which is not an `InvalidTokenError`, so catch both); Apple's JWKS unreachable (`PyJWKClientConnectionError`) is a 503. Each unknown kid would force a JWKS refetch: the client sets `cooldown_duration` (`_APPLE_JWKS_COOLDOWN_S`, needs PyJWT >= 2.14) so forged kids can refetch at most once a minute. A genuine Apple key rotation can wait up to that long.
- Dev mode JWT secret is hardcoded and insecure — `get_jwt_secret()` raises if you try to use it in production.

## Environment Variables

| Variable | Required | Default | Purpose |
|----------|----------|---------|---------|
| `ENVIRONMENT` | Yes (0.6.20) | none: the app refuses to start | `production` enables real auth; `development` has no login |
| `JWT_SECRET` | Prod | dev default | HS256 signing key (same across all apps) |
| `JWT_SECRET_ACCEPTED` | No | none | A second secret whose tokens are valid, while replacing `JWT_SECRET` |
| `JWT_EXPIRY_DAYS` | No | `30` | Absolute JWT / cookie lifetime (days) |
| `JWT_REFRESH_THRESHOLD_DAYS` | No | `15` | Sliding refresh kicks in below this remaining lifetime |
| `GOOGLE_CLIENT_ID` | Prod | `""` | Google OAuth |
| `GOOGLE_CLIENT_SECRET` | Prod | `""` | Google OAuth |
| `COOKIE_DOMAIN` | No | `.flyfun.aero` | Override SSO cookie domain |
| `PUBLIC_BASE_URL` | Prod (magic link) | unset | Public origin (`https://host`) for emailed links and redirect URIs |
| `ALLOWED_ORIGINS` | No | unset | Extra origins (comma-separated) allowed by `OriginCheckMiddleware` |
| `NATIVE_SIGNIN_REQUIRE_PKCE` | No | off | Refuse native sign-in without PKCE |
| `APPLE_SIGNIN_REQUIRE_NONCE` | No | off | Refuse `/auth/apple/token` without a nonce |
| `APP_TICKET_AUDIENCES` | No | empty (endpoints 404) | Apps that may get app tickets, comma separated (`boarding`). One server only |
| `APP_TICKET_REDEEM_PER_MINUTE` | No | `60` | Redeem calls per address per sliding minute |

## References

- Config: `src/flyfun_common/auth/config.py`
- JWT: `src/flyfun_common/auth/jwt_utils.py`
- Derived keys: `src/flyfun_common/auth/keys.py`
- Middleware: `src/flyfun_common/auth/middleware.py`
- Router: `src/flyfun_common/auth/router.py`
- Magic-link: `src/flyfun_common/auth/magic_link.py`
- App tickets: `src/flyfun_common/auth/app_ticket.py` ([app-ticket.md](./app-ticket.md))
- Rate limits: `src/flyfun_common/auth/rate_limit.py`
- Auth deps: `src/flyfun_common/db/deps.py`
- Origin check: `src/flyfun_common/auth/origin.py`
- OAuth resume (`oauth_next`): `src/flyfun_common/auth/oauth_resume.py`
- Token lifecycle: `src/flyfun_common/tokens.py`
- See [DB design](./db.md) for UserRow, ApiTokenRow, MagicLinkTokenRow models
