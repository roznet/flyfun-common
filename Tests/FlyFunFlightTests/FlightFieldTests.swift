import Foundation
import Testing
@testable import FlyFunFlight

@Suite("FlightDateTimeField zones")
struct FlightDateTimeFieldZoneTests {
    @Test func keepsOrderDropsDuplicatesEmptyAndUnknown() {
        let ids = FlightDateTimeField.availableZoneIds(
            ["Europe/London", "", "Europe/Zurich", "Europe/London", "Not/AZone"],
            preferred: "Europe/Zurich")
        #expect(ids == ["Europe/London", "Europe/Zurich"])
    }

    @Test func addsThePreferredZoneWhenMissing() {
        let ids = FlightDateTimeField.availableZoneIds(["Europe/London"], preferred: "Europe/Paris")
        #expect(ids == ["Europe/London", "Europe/Paris"])
    }

    @Test func nothingKnownYet() {
        #expect(FlightDateTimeField.availableZoneIds([], preferred: nil).isEmpty)
    }
}

@Suite("Texts")
struct LocalizationTests {
    @Test func englishTitles() {
        #expect(FlightEnd.departure.dateTitle == "Departure Date")
        #expect(FlightEnd.arrival.zoneTitle == "Arrival Zone")
        #expect(FlightEnd.departure.identifier == "Departure")
    }

    /// The catalog is compiled into the package's bundle, one table per
    /// language, so the apps get the texts without copying them.
    @Test(arguments: [
        ("fr", "Heure de départ"),
        ("de", "Abflugzeit"),
        ("es", "Hora de salida"),
    ])
    func translated(_ language: String, _ expected: String) throws {
        let path = try #require(FlyFunFlightResources.bundle.path(forResource: language, ofType: "lproj"))
        let bundle = try #require(Bundle(path: path))
        #expect(bundle.localizedString(forKey: "Departure Time", value: nil, table: nil) == expected)
    }
}
