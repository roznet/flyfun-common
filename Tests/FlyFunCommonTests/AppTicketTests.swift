import Foundation
import Testing
@testable import FlyFunCommon

// In the RollingBearerSession suite (serialized) because both use the one
// global StubURLProtocol handler.
extension RollingBearerSessionTests {

    @MainActor
    private static func ticketService() -> FlyFunAuthService {
        FlyFunAuthService(config: .init(
            baseURL: URL(string: "https://weather.example.com")!,
            callbackScheme: "flyfuntest"
        ))
    }

    private static func ticketSession(token: String?) -> (RollingBearerSession, InMemoryBearerTokenStore) {
        let store = InMemoryBearerTokenStore(initialToken: token)
        return (RollingBearerSession(store: store, session: URLSession.stubbed()), store)
    }

    private static func reply(_ code: Int, _ request: URLRequest, body: String) -> (HTTPURLResponse, Data) {
        let response = HTTPURLResponse(
            url: request.url!, statusCode: code, httpVersion: "HTTP/1.1", headerFields: nil
        )!
        return (response, Data(body.utf8))
    }

    /// URLProtocol sees the body as a stream, not `httpBody`.
    private static func body(of request: URLRequest) -> [String: Any]? {
        var data = request.httpBody ?? Data()
        if data.isEmpty, let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var buffer = [UInt8](repeating: 0, count: 1024)
            while stream.hasBytesAvailable {
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                data.append(buffer, count: n)
            }
        }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }

    @MainActor
    @Test func appTicketPostsAppWithBearerAndDecodes() async throws {
        let (rolling, _) = Self.ticketSession(token: "session-jwt")
        nonisolated(unsafe) var seen: (method: String?, path: String?, auth: String?, app: String?)
        StubURLProtocol.setHandler { req in
            seen = (req.httpMethod, req.url?.path, req.value(forHTTPHeaderField: "Authorization"),
                    Self.body(of: req)?["app"] as? String)
            return Self.reply(200, req, body: #"{"ticket": "tkt-abc", "expires_in": 60}"#)
        }
        defer { StubURLProtocol.setHandler(nil) }

        let ticket = try await Self.ticketService().appTicket(for: "boarding", session: rolling)
        #expect(ticket == AppTicket(ticket: "tkt-abc", expiresIn: 60))
        #expect(seen.method == "POST")
        #expect(seen.path == "/auth/app-ticket")
        #expect(seen.auth == "Bearer session-jwt")
        #expect(seen.app == "boarding")
    }

    @MainActor
    @Test func appTicketUnauthorizedClearsToken() async throws {
        let (rolling, store) = Self.ticketSession(token: "session-jwt")
        StubURLProtocol.setHandler { req in Self.reply(401, req, body: #"{"detail": "Session revoked"}"#) }
        defer { StubURLProtocol.setHandler(nil) }

        do {
            _ = try await Self.ticketService().appTicket(for: "boarding", session: rolling)
            Issue.record("expected unauthorized")
        } catch FlyFunAPIError.unauthorized {
        }
        #expect(store.token == nil)
    }

    @MainActor
    @Test func appTicketMapsForbiddenAndNotFound() async throws {
        let (rolling, store) = Self.ticketSession(token: "session-jwt")
        defer { StubURLProtocol.setHandler(nil) }

        StubURLProtocol.setHandler { req in Self.reply(403, req, body: #"{"detail": "Account suspended"}"#) }
        do {
            _ = try await Self.ticketService().appTicket(for: "boarding", session: rolling)
            Issue.record("expected forbidden")
        } catch FlyFunAPIError.forbidden(let detail) {
            #expect(detail == "Account suspended")
        }

        StubURLProtocol.setHandler { req in Self.reply(404, req, body: #"{"detail": "Not Found"}"#) }
        do {
            _ = try await Self.ticketService().appTicket(for: "boarding", session: rolling)
            Issue.record("expected notFound")
        } catch FlyFunAPIError.notFound {
        }
        // Neither clears the FlyFun session.
        #expect(store.token == "session-jwt")
    }

    @MainActor
    @Test func appTicketBadBodyIsDecodingError() async throws {
        let (rolling, _) = Self.ticketSession(token: "session-jwt")
        StubURLProtocol.setHandler { req in Self.reply(200, req, body: #"{"token": "x"}"#) }
        defer { StubURLProtocol.setHandler(nil) }

        do {
            _ = try await Self.ticketService().appTicket(for: "boarding", session: rolling)
            Issue.record("expected decodingError")
        } catch FlyFunAPIError.decodingError {
        }
    }
}
