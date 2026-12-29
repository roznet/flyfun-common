import FlyFunCommon
import Foundation
import Testing
@testable import FlyFunFlight

@Suite("WeatherImportService", .serialized)
struct WeatherImportServiceTests {

    static let baseURL = URL(string: "https://weather.example.test")!

    private static func makeService(token: String? = "tok-1") -> (WeatherImportService, InMemoryBearerTokenStore) {
        let store = InMemoryBearerTokenStore(initialToken: token)
        let session = RollingBearerSession(store: store, session: URLSession.stubbed())
        return (WeatherImportService(baseURL: baseURL, session: session), store)
    }

    private static func respond(_ request: URLRequest, _ code: Int, _ body: Data) -> (HTTPURLResponse, Data) {
        let response = HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: "HTTP/1.1", headerFields: nil)!
        return (response, body)
    }

    /// RZFlight's shared FlightExchange fixtures, byte-identical copies of
    /// Tests/fixtures/flight_exchange/{full,minimal}.json in roznet/rzflight at
    /// v0.27.0, renamed export-full.json / export-minimal.json under Fixtures/.
    private static func fixture(_ name: String) throws -> Data {
        let url = try #require(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures"))
        return try Data(contentsOf: url)
    }

    // MARK: - Requests

    @Test func listCallsApiFlightsWithTheSessionToken() async throws {
        let (service, _) = Self.makeService()
        nonisolated(unsafe) var seenPath: String?
        nonisolated(unsafe) var seenAuth: String?
        StubURLProtocol.setHandler { req in
            seenPath = req.url?.path
            seenAuth = req.value(forHTTPHeaderField: "Authorization")
            return Self.respond(req, 200, Data(WeatherFlightListTests.listJSON.utf8))
        }
        defer { StubURLProtocol.setHandler(nil) }

        let list = try await service.listFlights(now: WeatherFlightListTests.now)
        #expect(seenPath == "/api/flights")
        #expect(seenAuth == "Bearer tok-1")
        #expect(list.upcoming.map(\.id) == ["f-next", "f-later"])
        #expect(list.past.map(\.id) == ["f-recent", "f-past-old"])
    }

    @Test func exportDecodesTheFullFixture() async throws {
        let (service, _) = Self.makeService()
        let body = try Self.fixture("export-full")
        nonisolated(unsafe) var seenPath: String?
        StubURLProtocol.setHandler { req in
            seenPath = req.url?.path
            return Self.respond(req, 200, body)
        }
        defer { StubURLProtocol.setHandler(nil) }

        let exchange = try await service.exportFlight(id: "egtk_lsgs-2026-06-01-a1b2")
        #expect(seenPath == "/api/flights/egtk_lsgs-2026-06-01-a1b2/export")
        #expect(exchange.name == "Oxford -> Sion")
        #expect(exchange.source?.app == "weather")
        #expect(exchange.aircraft?.registration == "HB-ABC")
        #expect(exchange.route.departure == "EGTK")
        #expect(exchange.route.destination == "LSGS")
        #expect(exchange.route.waypoints == ["BILGO", "XIDIL"])
        #expect(exchange.route.departureTime == ISO8601DateFormatter().date(from: "2026-06-01T09:00:00Z"))
    }

    @Test func exportDecodesTheMinimalFixture() async throws {
        let (service, _) = Self.makeService()
        let body = try Self.fixture("export-minimal")
        StubURLProtocol.setHandler { req in Self.respond(req, 200, body) }
        defer { StubURLProtocol.setHandler(nil) }

        let exchange = try await service.exportFlight(id: "x")
        #expect(exchange.route.departure == "EGTF")
        #expect(exchange.route.destination == "EGLL")
        #expect(exchange.route.departureTime == nil)
        #expect(exchange.name == nil)
    }

    // MARK: - Errors, as the pilot reads them

    @Test func unauthorizedAsksToSignIn() async throws {
        let (service, store) = Self.makeService()
        StubURLProtocol.setHandler { req in Self.respond(req, 401, Data()) }
        defer { StubURLProtocol.setHandler(nil) }

        let error = await #expect(throws: WeatherImportError.self) {
            _ = try await service.listFlights()
        }
        #expect(error == .notSignedIn)
        #expect(error?.errorDescription == "Sign in to the same FlyFun account to import your weather flights.")
        // The session's own 401 rule still applies.
        #expect(store.token == nil)
    }

    @Test func unprocessableIsNoRoute() async throws {
        let (service, _) = Self.makeService()
        StubURLProtocol.setHandler { req in
            Self.respond(req, 422, Data(#"{"detail": "Flight 'x' has no route to export"}"#.utf8))
        }
        defer { StubURLProtocol.setHandler(nil) }

        let error = await #expect(throws: WeatherImportError.self) {
            _ = try await service.exportFlight(id: "x")
        }
        #expect(error == .noRoute)
        #expect(error?.errorDescription == "This flight has no route to import.")
    }

    @Test(arguments: [URLError.Code.notConnectedToInternet, .networkConnectionLost, .timedOut, .cannotFindHost])
    func noNetworkIsOffline(_ code: URLError.Code) async throws {
        let (service, store) = Self.makeService()
        StubURLProtocol.setHandler { _ in throw URLError(code) }
        defer { StubURLProtocol.setHandler(nil) }

        let error = await #expect(throws: WeatherImportError.self) {
            _ = try await service.listFlights()
        }
        #expect(error == .offline)
        #expect(error?.errorDescription == "Can't reach FlyFun Weather. Check your connection and try again.")
        // Being offline doesn't sign the pilot out.
        #expect(store.token == "tok-1")
    }

    @Test func otherNetworkFailuresAreNotCalledOffline() {
        #expect(!WeatherImportService.isOffline(URLError(.cancelled)))
        #expect(!WeatherImportService.isOffline(URLError(.serverCertificateUntrusted)))
        #expect(WeatherImportService.isOffline(URLError(.notConnectedToInternet)))
    }

    @Test func otherStatusIsAServerError() async throws {
        let (service, _) = Self.makeService()
        StubURLProtocol.setHandler { req in Self.respond(req, 503, Data("Airport database unavailable".utf8)) }
        defer { StubURLProtocol.setHandler(nil) }

        let error = await #expect(throws: WeatherImportError.self) {
            _ = try await service.exportFlight(id: "x")
        }
        #expect(error == .serverError(503, "Airport database unavailable"))
        #expect(error?.errorDescription == "Weather server error (503): Airport database unavailable")
    }

    @Test func serverErrorWithoutBody() {
        #expect(WeatherImportError.serverError(500, "").errorDescription == "Weather server error (500)")
    }
}
