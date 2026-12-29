# FlyFunFlight (Swift)

> The flight screens the flyfun iOS apps share: the date/time/zone field and
> "Import from Weather". A second library product of this package (0.6.22),
> moved from flyfun-forms so flyfunboarding uses the same copy.

Related: [datetime.md](./datetime.md) (`ZonedWallClock`, which the field is
built on), [ios-auth.md](./ios-auth.md) (`RollingBearerSession`, which the
import goes through).

Key exports: `FlightDateTimeField`, `FlightEnd`, `WeatherImportService`,
`WeatherImportError`, `WeatherFlightSummary`, `WeatherFlightList`,
`WeatherFlightPickerView`

## Why a second product

It needs RZFlight (`FlightExchange`, the cross-app flight payload), and
`FlyFunCommon` must not: apps that only want sign-in shouldn't pull RZFlight,
FMDB and KDTree. So `FlyFunFlight` depends on `FlyFunCommon` and `RZFlight`;
an app adds the product it needs.

RZFlight is required **by version** (`from: "0.27.0"`), never by branch: an app
that pins this package to an exact version can't resolve a dependency on a
branch.

## FlightDateTimeField

Date, hour, minute and zone rows for one end of a flight (`FlightEnd`), bound
to a `Date`. Behaviour is `ZonedWallClock`'s (datetime.md): switching zone keeps
the instant, edits crossing midnight move the day, DST follows the flight's
date.

It takes **timezones, not airports**: `preferredTimeZoneId` (the field's own
airport's zone, adopted while the selection is the untouched UTC default) and
`timeZoneIds` (the zones offered after UTC, in route order). Each app finds an
airport's zone its own way: forms reverse-geocodes and caches
(`AirportTimezoneCache`, which stays in forms), boarding looks it up offline
from a shape file. Both lists may arrive late: the field follows them.

Dropped silently: empty ids, duplicates, ids `TimeZone` doesn't know. The
preferred zone is appended to the offered ones when missing, so the field's own
airport can always be picked (forms used to ignore a preferred zone that wasn't
in the list; in forms it always was).

Accessibility identifiers are forms' (`DepartureHourPicker`,
`ArrivalZonePicker`, ...), so its UI tests keep working.

## Import from Weather

`WeatherImportService(baseURL:session:)` calls weather with the app's
`RollingBearerSession`: the FlyFun account signed in to the app is the one
whose flights are listed, private ones included. No `AppState`, no
`APIConfig`: the app passes both in.

- `listFlights()` → `GET /api/flights`, decoded into `WeatherFlightSummary`
  (id, route name, waypoints, departure time, `section`), returned as a
  `WeatherFlightList`: `upcoming` soonest first, then `past` most recent first.
  Weather's `section` decides what is upcoming (`"future"` until the flight has
  ended, so a flight under way stays on top); without it, the departure time.
  Dates are ISO 8601 with a zone, `Z` or `+00:00`, with or without fractional
  seconds (Python writes six digits; cut to milliseconds before parsing).
  The export's own dates are decoded by RZFlight's `FlightExchange.decode`,
  which doesn't take fractional seconds: fine while weather's times are whole
  minutes (Python's `isoformat()` writes a fraction only when there is one).
- `exportFlight(id:)` → `GET /api/flights/{id}/export`, a `FlightExchange`.

Errors (`WeatherImportError`, worded for the pilot):

| Case | When | Note |
|---|---|---|
| `notSignedIn` | 401 | The session's own rule still runs first: the token is cleared and `onUnauthorized` fires, so **a 401 from weather signs the pilot out of the app** whose session was passed in. Right for forms (same account, same token). An app whose session is not a weather token must not pass that session. In forms the old 401 message was unreachable for that reason (the session threw `FlyFunAPIError.unauthorized` before it): it now shows. |
| `offline` | no network, host not found, timed out | A cancelled request or a bad certificate is not "offline": it stays the session's `FlyFunAPIError.networkError`. |
| `noRoute` | 422 on export | Weather answers 422 for a flight with fewer than two waypoints or an unresolvable route. |
| `serverError(code, body)` | any other status | The body is shown as weather sent it. |

`WeatherFlightPickerView(baseURL:session:onImport:)` is the sheet: loading,
failed with Retry, empty, or the list in "Upcoming" and "Past" sections. Cancel
is disabled while an import runs (the task isn't cancelled by a dismiss).
Times are shown in UTC, `d MMM yyyy HH:mm'Z'`, month in the device language.

## Texts

`Sources/FlyFunFlight/Resources/Localizable.xcstrings`, en/fr/de/es, looked up
with `bundle: .module` through `localized(_:)`. SwiftUI's literal initialisers
(`Text("Retry")`) look in the app's bundle, so the views pass plain strings.
Only the field's titles, Hour, Minute, Cancel, Import Failed and OK had
translations in forms' catalog: those are copied. The picker's other texts
(title, loading, empty, Retry, Upcoming, the error messages) were English-only
in forms and were translated for the move, so forms' picker will read in
French, German or Spanish once forms moves onto the package. Translations are
marked `needs_review`, like forms'.

## Tests

`Tests/FlyFunFlightTests`: list decoding and date shapes, ordering (sections,
fallback, ties), export decoding against RZFlight's shared `FlightExchange`
fixtures (copied from `Tests/fixtures/flight_exchange` at RZFlight v0.27.0),
401 / 422 / offline / other status, zone list rules, and that the catalog is
compiled into fr/de/es tables. The views themselves have no tests: forms' UI journeys cover them
once forms moves onto the package. `StubURLProtocol` is a copy of
`FlyFunCommonTests`' (test targets can't share sources).

## Consumers

- **flyfunboarding** — flight import and time fields (roznet/flyfunboarding#24).
- **flyfun-forms** — not yet: it still has its own copies. Moving it is a
  separate PR there, after this release.
- **flyfun-weather** — out of scope. Its `DepartureTimeModel` stays.
