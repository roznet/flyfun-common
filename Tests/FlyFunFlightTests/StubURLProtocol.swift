// Copy of FlyFunCommonTests/StubURLProtocol.swift: test targets cannot share
// sources, and a test-support target for one small class is not worth it.

import Foundation

/// URLProtocol stub for unit tests. Set `Stub.handler` to a closure that
/// inspects the incoming `URLRequest` and returns the desired response.
final class StubURLProtocol: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest) throws -> (HTTPURLResponse, Data)

    nonisolated(unsafe) static var handler: Handler?
    static let lock = NSLock()

    static func setHandler(_ handler: Handler?) {
        lock.lock(); defer { lock.unlock() }
        Self.handler = handler
    }

    static func currentHandler() -> Handler? {
        lock.lock(); defer { lock.unlock() }
        return Self.handler
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.currentHandler() else {
            client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL))
            return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

extension URLSession {
    static func stubbed() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [StubURLProtocol.self]
        return URLSession(configuration: config)
    }
}
