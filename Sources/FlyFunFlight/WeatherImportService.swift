import FlyFunCommon
import Foundation
import RZFlight

/// Why reading flights from weather failed, worded for the pilot.
public enum WeatherImportError: LocalizedError, Equatable, Sendable {
    /// Weather refused the session (401): not signed in to a FlyFun account
    /// weather accepts.
    case notSignedIn
    /// No network, or weather can't be reached.
    case offline
    /// The flight has no route to import (weather answers 422).
    case noRoute
    /// Any other status, with the body weather sent.
    case serverError(Int, String)

    public var errorDescription: String? {
        switch self {
        case .notSignedIn:
            return localized("Sign in to the same FlyFun account to import your weather flights.")
        case .offline:
            return localized("Can't reach FlyFun Weather. Check your connection and try again.")
        case .noRoute:
            return localized("This flight has no route to import.")
        case .serverError(let code, let message):
            let detail = message.isEmpty ? "" : ": \(message)"
            return localized("Weather server error (\(code))\(detail)")
        }
    }
}

/// Reads the signed-in pilot's flights from flyfun-weather, so another FlyFun
/// app can import one.
///
/// Every call goes through the `RollingBearerSession` the app passes in, so the
/// FlyFun account signed in to the app authenticates against weather and the
/// pilot sees their own flights, private ones included. The base URL is passed
/// in too: the package holds no app configuration.
///
/// The session's own 401 handling applies: a 401 from weather clears the
/// session's token and calls its `onUnauthorized`, like any other FlyFun call.
public struct WeatherImportService: Sendable {
    public let baseURL: URL
    public let session: RollingBearerSession

    public init(baseURL: URL, session: RollingBearerSession) {
        self.baseURL = baseURL
        self.session = session
    }

    /// The current account's flights on weather: upcoming soonest first, then
    /// past most recent first.
    public func listFlights(now: Date = Date()) async throws -> WeatherFlightList {
        let url = baseURL.appendingPathComponent("api")
            .appendingPathComponent("flights")
        let (data, http) = try await send(URLRequest(url: url))
        guard http.statusCode == 200 else {
            throw WeatherImportError.serverError(http.statusCode, Self.body(data))
        }
        let flights = try Self.decodeFlights(data)
        return WeatherFlightList(ordering: flights, now: now)
    }

    /// Fetch one flight as a cross-app `FlightExchange` payload.
    public func exportFlight(id: String) async throws -> FlightExchange {
        let url = baseURL.appendingPathComponent("api")
            .appendingPathComponent("flights")
            .appendingPathComponent(id)
            .appendingPathComponent("export")
        let (data, http) = try await send(URLRequest(url: url))
        if http.statusCode == 422 { throw WeatherImportError.noRoute }
        guard http.statusCode == 200 else {
            throw WeatherImportError.serverError(http.statusCode, Self.body(data))
        }
        return try FlightExchange.decode(from: data)
    }

    /// Decode weather's flight list. Dates are ISO 8601 with a zone, with or
    /// without fractional seconds.
    static func decodeFlights(_ data: Data) throws -> [WeatherFlightSummary] {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let text = try container.decode(String.self)
            guard let date = WeatherImportService.parseISO8601(text) else {
                throw DecodingError.dataCorruptedError(
                    in: container, debugDescription: "Not an ISO 8601 date: \(text)")
            }
            return date
        }
        return try decoder.decode([WeatherFlightSummary].self, from: data)
    }

    /// `2026-06-01T09:00:00Z`, `...+00:00` (Python's `isoformat()`), with or
    /// without fractional seconds (Python writes six digits; they are cut to
    /// milliseconds, which `ISO8601DateFormatter` reads everywhere).
    /// Formatters are made per call: they aren't `Sendable`, and a flight list
    /// is a few dozen dates.
    static func parseISO8601(_ text: String) -> Date? {
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        if let date = plain.date(from: text) { return date }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractional.date(from: millisecondsOnly(text))
    }

    /// `09:00:00.250000+00:00` → `09:00:00.250+00:00`; anything else unchanged.
    static func millisecondsOnly(_ text: String) -> String {
        guard let dot = text.firstIndex(of: ".") else { return text }
        let afterDot = text.index(after: dot)
        let digitsEnd = text[afterDot...].firstIndex { !$0.isASCII || !$0.isNumber } ?? text.endIndex
        let digits = text[afterDot..<digitsEnd]
        guard !digits.isEmpty else { return text }
        let millis = String(digits.prefix(3)).padding(toLength: 3, withPad: "0", startingAt: 0)
        return String(text[..<afterDot]) + millis + String(text[digitsEnd...])
    }

    /// Send through the session, turning its sign-in and network failures into
    /// the import's own errors.
    private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            return try await session.data(for: request)
        } catch FlyFunAPIError.unauthorized {
            throw WeatherImportError.notSignedIn
        } catch FlyFunAPIError.networkError(let error) where Self.isOffline(error) {
            throw WeatherImportError.offline
        }
    }

    /// Network failures that mean "no connection" or "can't reach the server",
    /// as opposed to a cancelled request or a bad certificate.
    static func isOffline(_ error: any Error) -> Bool {
        guard let urlError = error as? URLError else { return false }
        switch urlError.code {
        case .notConnectedToInternet, .networkConnectionLost, .cannotFindHost,
             .cannotConnectToHost, .timedOut, .dnsLookupFailed,
             .dataNotAllowed, .internationalRoamingOff:
            return true
        default:
            return false
        }
    }

    private static func body(_ data: Data) -> String {
        String(data: data, encoding: .utf8) ?? ""
    }
}
