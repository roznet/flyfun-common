import Foundation
import Testing
@testable import FlyFunCommon

@Suite("AppleSignInNonce")
struct AppleSignInNonceTests {
    @Test func hashedIsSHA256Hex() {
        // sha256("abc"), FIPS 180-2 test vector; the server compares hashlib's hexdigest().
        let nonce = AppleSignInNonce(raw: "abc")
        #expect(nonce.hashed == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    @Test func generatedNonceIsServerShaped() throws {
        let nonce = try AppleSignInNonce.generate()
        #expect(nonce.raw.count == 43)
        #expect(nonce.hashed.count == 64)
        #expect(nonce.hashed == AppleSignInNonce(raw: nonce.raw).hashed)
        #expect(try AppleSignInNonce.generate().raw != nonce.raw)
    }
}
