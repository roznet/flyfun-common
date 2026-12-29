import Foundation

/// A lightweight summary of a weather flight, for the import picker. Decodes a
/// subset of weather's `FlightResponse` (`GET /api/flights`); `JSONDecoder`
/// ignores the many other keys the full response carries.
public struct WeatherFlightSummary: Identifiable, Decodable, Hashable, Sendable {
    public let id: String
    public let routeName: String
    public let waypoints: [String]
    public let departureTime: Date
    /// Weather's own list section: `"future"` until the flight has ended, then
    /// `"recent"` or `"past"`. Optional so an older or newer server that leaves
    /// it out still decodes.
    public let section: String?

    enum CodingKeys: String, CodingKey {
        case id
        case routeName = "route_name"
        case waypoints
        case departureTime = "departure_time"
        case section
    }

    public init(
        id: String,
        routeName: String,
        waypoints: [String],
        departureTime: Date,
        section: String? = nil
    ) {
        self.id = id
        self.routeName = routeName
        self.waypoints = waypoints
        self.departureTime = departureTime
        self.section = section
    }

    /// "EGTK → LSGS" when endpoints are known, else the flight's name.
    public var routeLabel: String {
        if let first = waypoints.first, let last = waypoints.last, waypoints.count >= 2 {
            return "\(first) → \(last)"
        }
        return routeName
    }

    /// Whether the flight is still to come (or under way).
    ///
    /// Weather's `section` decides when present: the server knows when a flight
    /// has ended, which a departure time alone doesn't tell. Without it, a
    /// flight is upcoming until its departure time.
    public func isUpcoming(now: Date) -> Bool {
        if let section { return section == "future" }
        return departureTime >= now
    }
}

/// The pilot's weather flights, split for the picker.
public struct WeatherFlightList: Sendable, Hashable {
    /// Upcoming flights, soonest first.
    public let upcoming: [WeatherFlightSummary]
    /// Past flights, most recent first.
    public let past: [WeatherFlightSummary]

    public init(upcoming: [WeatherFlightSummary], past: [WeatherFlightSummary]) {
        self.upcoming = upcoming
        self.past = past
    }

    /// Split and order `flights`: upcoming soonest first, then past most
    /// recent first. Ties keep the server's order.
    public init(ordering flights: [WeatherFlightSummary], now: Date) {
        let indexed = Array(flights.enumerated())
        let upcoming = indexed.filter { $0.element.isUpcoming(now: now) }
        let past = indexed.filter { !$0.element.isUpcoming(now: now) }
        self.upcoming = upcoming.sorted {
            ($0.element.departureTime, $0.offset) < ($1.element.departureTime, $1.offset)
        }.map(\.element)
        self.past = past.sorted {
            $0.element.departureTime != $1.element.departureTime
                ? $0.element.departureTime > $1.element.departureTime
                : $0.offset < $1.offset
        }.map(\.element)
    }

    /// Every flight, in display order.
    public var all: [WeatherFlightSummary] { upcoming + past }

    public var isEmpty: Bool { upcoming.isEmpty && past.isEmpty }
}
