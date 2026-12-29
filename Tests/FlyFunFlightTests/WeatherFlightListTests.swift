import Foundation
import Testing
@testable import FlyFunFlight

@Suite("Weather flight list")
struct WeatherFlightListTests {

    /// A subset of weather's `GET /api/flights` answer, with the date shapes it
    /// produces (`isoformat()` gives `+00:00`) and a key the summary ignores.
    static let listJSON = """
    [
      {"id": "f-past-old", "route_name": "EGTK LFAT", "waypoints": ["EGTK", "LFAT"],
       "departure_time": "2026-03-01T09:00:00+00:00", "section": "past", "briefing_status": "ok"},
      {"id": "f-next", "route_name": "EGTK LSGS", "waypoints": ["EGTK", "BILGO", "LSGS"],
       "departure_time": "2027-01-02T08:30:00Z", "section": "future"},
      {"id": "f-later", "route_name": "LFMD LFML", "waypoints": ["LFMD", "LFML"],
       "departure_time": "2027-02-10T10:00:00.250000+00:00", "section": "future"},
      {"id": "f-recent", "route_name": "Local", "waypoints": ["EGTK"],
       "departure_time": "2026-12-20T14:00:00+00:00", "section": "recent"}
    ]
    """

    static let now = ISO8601DateFormatter().date(from: "2026-12-29T12:00:00Z")!

    @Test func decodesWeatherDateShapes() throws {
        let flights = try WeatherImportService.decodeFlights(Data(Self.listJSON.utf8))
        #expect(flights.count == 4)
        let byId = Dictionary(uniqueKeysWithValues: flights.map { ($0.id, $0) })
        #expect(byId["f-past-old"]?.departureTime == ISO8601DateFormatter().date(from: "2026-03-01T09:00:00Z"))
        #expect(byId["f-next"]?.departureTime == ISO8601DateFormatter().date(from: "2027-01-02T08:30:00Z"))
        let later = try #require(byId["f-later"]?.departureTime)
        #expect(abs(later.timeIntervalSince(ISO8601DateFormatter().date(from: "2027-02-10T10:00:00Z")!) - 0.25) < 0.001)
        #expect(byId["f-next"]?.section == "future")
    }

    @Test func rejectsADateWithoutZone() {
        let json = """
        [{"id": "x", "route_name": "x", "waypoints": [], "departure_time": "2026-03-01T09:00:00"}]
        """
        #expect(throws: DecodingError.self) {
            _ = try WeatherImportService.decodeFlights(Data(json.utf8))
        }
    }

    @Test func routeLabel() throws {
        let flights = try WeatherImportService.decodeFlights(Data(Self.listJSON.utf8))
        let byId = Dictionary(uniqueKeysWithValues: flights.map { ($0.id, $0) })
        #expect(byId["f-next"]?.routeLabel == "EGTK → LSGS")
        // One waypoint: no endpoints, so the flight's name.
        #expect(byId["f-recent"]?.routeLabel == "Local")
    }

    @Test func upcomingSoonestFirstThenPastMostRecentFirst() throws {
        let flights = try WeatherImportService.decodeFlights(Data(Self.listJSON.utf8))
        let list = WeatherFlightList(ordering: flights, now: Self.now)
        #expect(list.upcoming.map(\.id) == ["f-next", "f-later"])
        #expect(list.past.map(\.id) == ["f-recent", "f-past-old"])
        #expect(list.all.map(\.id) == ["f-next", "f-later", "f-recent", "f-past-old"])
        #expect(!list.isEmpty)
    }

    /// The server's section wins over the clock: a flight under way has
    /// departed but is still "future" until it has ended.
    @Test func serverSectionDecides() {
        let departed = WeatherFlightSummary(
            id: "airborne", routeName: "", waypoints: [],
            departureTime: Self.now.addingTimeInterval(-1800), section: "future")
        let endedEarly = WeatherFlightSummary(
            id: "ended", routeName: "", waypoints: [],
            departureTime: Self.now.addingTimeInterval(3600), section: "past")
        #expect(departed.isUpcoming(now: Self.now))
        #expect(!endedEarly.isUpcoming(now: Self.now))
    }

    @Test func withoutSectionTheDepartureTimeDecides() {
        let soon = WeatherFlightSummary(id: "soon", routeName: "", waypoints: [],
                                        departureTime: Self.now.addingTimeInterval(60))
        let gone = WeatherFlightSummary(id: "gone", routeName: "", waypoints: [],
                                        departureTime: Self.now.addingTimeInterval(-60))
        let list = WeatherFlightList(ordering: [gone, soon], now: Self.now)
        #expect(list.upcoming.map(\.id) == ["soon"])
        #expect(list.past.map(\.id) == ["gone"])
    }

    @Test func tiesKeepServerOrder() {
        let t = Self.now.addingTimeInterval(3600)
        let a = WeatherFlightSummary(id: "a", routeName: "", waypoints: [], departureTime: t)
        let b = WeatherFlightSummary(id: "b", routeName: "", waypoints: [], departureTime: t)
        let p = Self.now.addingTimeInterval(-3600)
        let c = WeatherFlightSummary(id: "c", routeName: "", waypoints: [], departureTime: p)
        let d = WeatherFlightSummary(id: "d", routeName: "", waypoints: [], departureTime: p)
        let list = WeatherFlightList(ordering: [b, a, d, c], now: Self.now)
        #expect(list.upcoming.map(\.id) == ["b", "a"])
        #expect(list.past.map(\.id) == ["d", "c"])
    }

    @Test func emptyList() throws {
        let list = WeatherFlightList(ordering: try WeatherImportService.decodeFlights(Data("[]".utf8)), now: Self.now)
        #expect(list.isEmpty)
        #expect(list.all.isEmpty)
    }
}

@Suite("ISO 8601 parsing")
struct ISO8601ParsingTests {
    @Test func millisecondsOnly() {
        #expect(WeatherImportService.millisecondsOnly("2027-02-10T10:00:00.250000+00:00") == "2027-02-10T10:00:00.250+00:00")
        #expect(WeatherImportService.millisecondsOnly("2027-02-10T10:00:00.5Z") == "2027-02-10T10:00:00.500Z")
        #expect(WeatherImportService.millisecondsOnly("2027-02-10T10:00:00Z") == "2027-02-10T10:00:00Z")
    }

    @Test func parsesEachShape() {
        let expected = ISO8601DateFormatter().date(from: "2027-02-10T10:00:00Z")!
        #expect(WeatherImportService.parseISO8601("2027-02-10T10:00:00Z") == expected)
        #expect(WeatherImportService.parseISO8601("2027-02-10T11:00:00+01:00") == expected)
        #expect(WeatherImportService.parseISO8601("2027-02-10T10:00:00.000000+00:00") == expected)
        #expect(WeatherImportService.parseISO8601("not a date") == nil)
    }
}
