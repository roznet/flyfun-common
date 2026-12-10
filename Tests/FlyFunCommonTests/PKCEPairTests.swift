import Foundation
import Testing
@testable import FlyFunCommon

@Suite("PKCEPair")
struct PKCEPairTests {
    /// RFC 7636 Appendix B test vector.
    @Test func challengeMatchesRFCVector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        #expect(PKCEPair.challenge(for: verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test func generatedPairIsServerShaped() throws {
        let pair = try PKCEPair.generate()
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        #expect(pair.verifier.count == 43)
        #expect(pair.challenge.count == 43)
        #expect(pair.challenge.unicodeScalars.allSatisfy { allowed.contains($0) })
        #expect(pair.challenge == PKCEPair.challenge(for: pair.verifier))
        #expect(try PKCEPair.generate().verifier != pair.verifier)
    }
}
