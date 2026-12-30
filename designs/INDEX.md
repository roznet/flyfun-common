# flyfun-common

> Shared user management, authentication, and cross-subdomain SSO for flyfun FastAPI services

Install: `pip install -e ~/Developer/public/flyfun-common`

Related: flyfun-weather, flyfun-customs

## Modules

### auth
Google/Apple OAuth login, JWT session cookies, rolling sessions, cross-subdomain SSO via `.flyfun.aero` cookie domain, and post-login `?next=` redirects. Provides a mountable FastAPI auth router, the `SlidingSessionMiddleware`, and configuration helpers.
Includes app tickets (`/auth/app-ticket`, `/redeem`, `/users`): a 60-second sign-in for an app whose server must not hold `JWT_SECRET` (→ app-ticket.md).
Key exports: `create_auth_router`, `signup_activity`, `app_ticket_audiences`, `derive_secret`, `session_middleware_secret`, `decode_session_token`, `SlidingSessionMiddleware`, `OriginCheckMiddleware`, `public_url_for`, `email_url_for`, `create_token`, `decode_token`, `COOKIE_NAME`, `get_jwt_secret`, `is_dev_mode`
→ Full doc: auth.md

### db
Shared SQLAlchemy models (UserRow, ApiTokenRow, CostLedgerRow, DonationRow), database engine singleton, and FastAPI dependencies for session management and authentication.
Key exports: `UserRow`, `ApiTokenRow`, `Base`, `get_db`, `current_user_id`, `require_first_party_session`, `init_shared_db`, `ensure_dev_user`, `SessionLocal`, `bump_session_epoch`, `purge_orphans`, `find_orphaned_user_ids`; token lifecycle in `flyfun_common.tokens` (`issue_api_token`, `revoke_api_token`, `revoke_user_credentials`)
→ Full doc: db.md

### payments
App-agnostic donation plumbing (Stripe): create Checkout Sessions (one-time + recurring), verify+parse webhooks, record donations idempotently, refunds, and aggregation. USD-canonical; the webhook is the source of truth. App-facing endpoints/UI/impact framing live in each consuming app.
Key exports: `create_checkout_session`, `verify_webhook_event`, `extract_donation_from_session`, `retrieve_net_ratio`, `record_donation`, `mark_refunded`, `get_user_total_usd`, `get_year_total_usd`
→ Full doc: payments.md

### fx
USD↔local currency conversion via the key-less Frankfurter (ECB) API, with an in-memory daily cache and stale-cache fallback on fetch failure. Powers at-webhook conversion to `amount_usd` and the display `fx` block.
Key exports: `to_usd`, `from_usd`, `get_rate`, `fx_block`, `clear_cache`, `FxUnavailable`
→ Full doc: fx.md

### autorouter
OAuth2 account linking for Autorouter API access (NOTAMs, flight plans, weather). Service-linking flow for already-authenticated users — not a login provider.
Key exports: `create_autorouter_router`, `get_autorouter_token`
→ Full doc: autorouter.md

### mcp-oauth
OAuth 2.1 authorization server for MCP connectors (claude.ai, Cowork). Dynamic client registration, PKCE, consent screen. Issues `api_tokens` tied to user accounts.
Key exports: `create_oauth_router`, `OAuthClientRow`, `OAuthAuthorizationCodeRow`
→ Full doc: mcp-oauth.md

## Client integration guides

### datetime
`ZonedWallClock`: a timezone-aware wall-clock over an absolute instant, used by the
iOS apps' flight date/time pickers. Switching zone preserves the instant; edits are
DST-correct for the displayed date and move the day when they cross midnight.
Key exports: `ZonedWallClock`, `ZonedTimeZoneOption`
→ Full doc: datetime.md

### flight
`FlyFunFlight`, the package's second Swift product (depends on RZFlight; `FlyFunCommon`
doesn't): the flight date/time/zone field and "Import from Weather" (service + picker
sheet), shared by forms and boarding. Takes timezone ids, a base URL and a
`RollingBearerSession`; texts in its own String Catalog.
Key exports: `FlightDateTimeField`, `FlightEnd`, `WeatherImportService`, `WeatherImportError`, `WeatherFlightList`, `WeatherFlightPickerView`
→ Full doc: flight.md

### ios-auth
How native iOS apps integrate Google/Apple/magic-link sign-in via the shared
`FlyFunCommon` Swift package (`FlyFunAuthService`, `KeychainBearerTokenStore`,
`RollingBearerSession`) and the hardened authorization-code callback flow.
→ Full doc: ios-auth.md

### oauth-deeplink-hardening
Rationale and migration for the H8 fix: native sign-in returns a short-TTL
`code`+`state` (not the JWT) and exchanges it over HTTPS, closing token-in-URL and
login-CSRF. Cross-repo (server router + Swift client + each app).
→ Full doc: oauth-deeplink-hardening.md
