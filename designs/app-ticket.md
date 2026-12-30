# App tickets

> A FlyFun sign-in for an app whose server must not hold `JWT_SECRET` (0.6.21, issue #21; first user: flyfunboarding)

## Intent

An app that validates `flyfun_auth` cookies or Bearer session JWTs needs `JWT_SECRET`, and that key also *signs* them: whoever breaks into that server can sign in as anyone on every app. Forms and weather need it. A small app on its own server shouldn't have it, nor the shared database password, nor any login that works on another app.

With a ticket, the small app's server learns "this request comes from FlyFun user X" from one https call, and then runs its own session. When to use this and when to share the secret: [auth.md](./auth.md), "Apps without `JWT_SECRET`".

## Flow

```
iOS app (signed in to FlyFun)          FlyFun (weather)                 App server (boarding)
  POST /auth/app-ticket {"app"} ───────▶ ticket, 60 s
  ticket ─────────────────────────────────────────────────────────────▶ POST /auth/app-ticket/redeem
                                         {"user_id","provider",...} ◀── {"app","ticket"}
                                                                         its own session for user_id
```

## Contract

This is what a fake FlyFun for an app's tests must reproduce.

### `POST /auth/app-ticket`

- Body `{"app": "boarding"}` (1 to 64 characters).
- Credential: a signed-in session, the `flyfun_auth` cookie or `Authorization: Bearer <session JWT>` (`require_first_party_session`). An `ff_` token of any scope is **403**; no credential, an expired or revoked session, or a token that isn't a session JWT is **401**; a suspended user is **403**.
- **200** `{"ticket": "<string>", "expires_in": 60}`, `Cache-Control: no-store`. Treat the ticket as opaque (today a JWT of about 250 characters, at most 2048).
- **404** `{"detail": "Not Found"}` when `APP_TICKET_AUDIENCES` is empty (checked before the credential) or doesn't list `app`: the two look the same.

### `POST /auth/app-ticket/redeem`

- Body `{"app": "boarding", "ticket": "<string>"}`. No credential: the ticket is the credential. Called by the app's **server**, over https.
- **200**, `Cache-Control: no-store`:
  ```json
  {"user_id": "3f2c...uuid", "provider": "apple", "provider_sub": "000123.abc...0042",
   "handle": "<64 hex characters>"}
  ```
  `provider` is `google`, `apple` or `email` (`local` for the dev user, `api_token` for agent accounts): the provider of the account row, which is the first one the person signed in with (a later Google sign-in linked by email keeps the Apple row's provider). `provider_sub` is the Apple subject when `provider` is `apple`, else `null`. No email, no name. `handle` names this user for this app in the next call: the same at every sign-in, so store it with the user.
- **401** `{"detail": "Invalid ticket"}` for every refusal: another app's ticket, expired, already redeemed, issued before the user's "log out everywhere", unknown, deleted or suspended user, not a ticket (a session JWT, an exchange code, junk), `app` not listed.
- **422** for a malformed body (missing field, ticket over 2048 characters).
- **429** past `APP_TICKET_REDEEM_PER_MINUTE` (default 60) redeem calls from one address in a sliding minute, malformed ones included (the limit runs before body validation). All of an app's users come from its server's address, so that is the app's whole sign-in rate.
- **404** when `APP_TICKET_AUDIENCES` is empty.

### `POST /auth/app-ticket/users`

What became of the app's users. Called by the app's **server**, over https, for all of them at once (hourly for boarding).

- Body `{"app": "boarding", "handles": ["<64 hex>", ...]}`, 1 to 500 handles (**422** otherwise). No other credential: a handle is random and only its app was given it.
- **200** `{"users": {"<handle>": {...}}}`, `Cache-Control: no-store`, with an entry for every handle sent:

  | `state` | Meaning | Also |
  |---|---|---|
  | `active` | The account exists and is approved | `user_id`, `valid_after` |
  | `suspended` | It exists and isn't approved | `user_id`, `valid_after` |
  | `deleted` | This app was given the handle, and the account is gone | |
  | `unknown` | Not a handle of this app. Says nothing about an account: **never delete on it** | |

  `valid_after` is the epoch second of the last "log out everywhere", or `null`: end every session of the app issued before it. `user_id` differs from the one at sign-in after two accounts were merged.
- **503** when the database holds no user at all (a wrong or half-restored one). **429** past the redeem limit, counted apart from redeems. **404** when `APP_TICKET_AUDIENCES` is empty or doesn't list `app`.

### What the app must do

- **Server:** call redeem at a fixed https URL with TLS checked and no redirects; treat any non-200 as "not signed in"; never log the ticket. Accept a ticket only in the body of its own app's sign-in call, never from a URL, deep link or web page: a ticket isn't tied to the device that asked for it, so an injected one would sign the victim in as the attacker.
- **Server:** FlyFun revocation doesn't reach the app's own session by itself. Ask `/auth/app-ticket/users` regularly, end the sessions it says are over, and delete a user's data only on `deleted`. Any other answer, or none, deletes nothing.
- **Server:** no access to FlyFun's database, not even to read: the two calls above are all it needs.
- **Apple sign-in:** an app that uses tickets is **never listed in `APPLE_APP_IDS`**. That list is for apps whose server is trusted with a FlyFun session. Its iOS app signs in to FlyFun with Apple through the web page, `signIn(provider: "apple")` ([ios-auth.md](./ios-auth.md), "Apple Sign-In").
- **iOS app:** `RollingBearerSession` adds the FlyFun Bearer token to *every* request it sends, whatever the host. Calls to the app's own server must go through a different `URLSession` (or session object), or every one of them hands the user's FlyFun session to that server, which is exactly what tickets exist to avoid.

## Ticket

A JWT (HS256) signed with `derive_secret("app-ticket")`, never the raw `JWT_SECRET`, with claims `purpose="app_ticket"`, `uid`, `aud=<app>`, `jti` (16 random bytes), `iat`, `exp=iat+60`. Two separate locks keep it from being anything else: a session decoder can't verify its signature and refuses any `purpose`; a ticket decoder can't verify a session JWT or exchange code (other key) and requires the purpose, the exact audience and every claim.

Redeem then checks, in order: the app is listed, signature and claims, single use, the user exists and is approved, `iat` is not before `tokens_valid_after` (whole seconds, `issued_before_epoch`: a ticket minted in the same second as a logout-all is refused).

## Handles

`app_user_handles` (`handle`, `app`, `user_id`) gets a row at the first redeem of a user by an app. Weather's Alembic creates the table, before `APP_TICKET_AUDIENCES` is set.

- A row whose user is gone means the account was deleted, whichever app the deletion came from. So rows outlive the user (no FK), and are not in `purge_orphans`.
- Merging two accounts moves every `user_id` to the surviving one and deletes the other in one transaction (weather's `scripts/ops/merge_users.py`, which finds the tables by their column). The absorbed account's handle then answers for the survivor. There is no unique key on `user_id` and `app`, so that both handles stay valid.

## Key choices

- **The app asks, in one call for all its users,** rather than on each of its requests: it keeps working on the last answer when FlyFun is down. "Log out everywhere" takes as long to reach it as the time between two calls.
- **A stored random handle, not a signed one:** a signed one would stop working when `JWT_SECRET` is replaced, and couldn't tell a deleted account from a merged one. It is stored in clear, since each sign-in returns the same one and it signs nobody in.

- **Single use and the rate limit are in process memory, no table.** The library has no migrations (weather's Alembic creates shared tables), and the issue asked for the simplest safe option. It is safe while **one process** answers redeem: weather runs a single uvicorn process. Hence the 404 default: set `APP_TICKET_AUDIENCES` on weather only, not on forms, so no second process redeems. A restart forgets used tickets: one redeemed in the 60 s before it could be redeemed once more, for the same app only. `UsedTickets` is `single_use.UsedIds`, shared with the sign-in exchange code. If weather ever runs several workers, move it and the limiter to a table (`jti` primary key, `expires_at`) created by weather's Alembic.
- **Redeem needs no app credential.** The ticket can only come from a signed-in session, names one app and lives 60 s. A client secret for boarding would add a secret to keep without closing a real gap (whoever holds the ticket in those 60 s is the app or the user).
- **The uid is readable in the ticket** (JWT payload). It travels only between the user's device and the app's server, which learns it anyway.
- **`JWT_SECRET_ACCEPTED` plays no part** (derived keys follow `JWT_SECRET` only): tickets in flight during a secret swap fail once, and the app asks for another.
- **No email or name** in the answer: the app asks the user if it needs them.

## Gotchas

- Unauthenticated requests to `/auth/app-ticket` get 404, not 401, while the feature is off: the on/off check is a route dependency that runs before the sign-in check.
- Tests reset the in-memory state with `reset_app_ticket_state()`.
- The rate limit is skipped in dev mode, like the other auth limits. In dev mode the session is always the dev user.

## Swift

`FlyFunAuthService.appTicket(for:session:)` returns `AppTicket` (`ticket`, `expiresIn`) through `RollingBearerSession`: [ios-auth.md](./ios-auth.md), "Tickets for another app's server".

## References

- `python/src/flyfun_common/auth/app_ticket.py` and `db/models.py` (`AppUserHandleRow`), mounted by `create_auth_router`
- Tests: `python/tests/test_app_ticket.py`
- `Sources/FlyFunCommon/Auth/FlyFunAuthService.swift` (`appTicket`)
